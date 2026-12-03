#!/usr/bin/env python3
"""Compile the four priority own cases before running all 16 analyzers."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from zkhydra.core import precompile_circuit
from zkhydra.corpus.manifest import load_manifest
from zkhydra.corpus.stage import stage_variant

CASES = (
    "zellic-dkim-nine-digit-timestamp",
    "least-authority-issue-d-quadratic-residue-zero",
    "least-authority-issue-c-babyjubjub-two-torsion",
    "SignFp-nonunique-sign",
)
GOLDILOCKS = "18446744069414584321"


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--manifest", type=Path,
        default=Path("corpora/circom-security/manifest.toml"),
    )
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit(f"Output already exists: {args.output}")
    if args.timeout < 1:
        raise SystemExit("Timeout must be positive")
    manifest = load_manifest(args.manifest)
    cache = args.manifest.parent / "cache/manifest-sources"
    by_name = {case.name: case for case in manifest.cases}
    runtime = subprocess.run(
        ["circom", "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    args.output.mkdir(parents=True)
    rows = []
    for name in CASES:
        case = by_name[name]
        paths = stage_variant(manifest, cache, case, case.direct, "direct")
        scratch = args.output / name / "scratch"
        compiled = precompile_circuit(
            paths, scratch, args.timeout, compiler_flags=tuple(case.flags)
        )
        row = {
            "target_id": case.direct.target_id,
            "case": name,
            "expected_compiler": case.compiler,
            "runtime_circom": runtime,
            "prime": case.prime,
            "flags": case.flags,
            "circuit_file": paths.circuit_file,
            "compile_log": str(scratch / "compile.log"),
            "compiled": compiled is not None,
        }
        if compiled is not None:
            row["r1cs_sha256"] = sha256(compiled.r1cs_file)
            row["sym_sha256"] = sha256(compiled.sym_file)
            if name == "SignFp-nonunique-sign":
                info = subprocess.run(
                    ["snarkjs", "r1cs", "info", compiled.r1cs_file],
                    capture_output=True, text=True, check=False, timeout=30,
                )
                row["r1cs_info"] = info.stdout + info.stderr
                row["goldilocks_confirmed"] = (
                    info.returncode == 0 and GOLDILOCKS in row["r1cs_info"]
                )
        rows.append(row)
        print(f"{name}: {'compiled' if compiled else 'compile_failed'}", flush=True)
    (args.output / "summary.json").write_text(json.dumps(rows, indent=2) + "\n")
    if not all(row["compiled"] for row in rows):
        raise SystemExit("At least one priority own case did not compile")
    if not rows[-1].get("goldilocks_confirmed"):
        raise SystemExit("SignFp R1CS field is not confirmed as Goldilocks")
    print(f"Compiled 4/4 priority own cases, including Goldilocks: {args.output}")


if __name__ == "__main__":
    main()
