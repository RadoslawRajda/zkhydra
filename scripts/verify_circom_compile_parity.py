#!/usr/bin/env python3
"""Recompile shared direct cases and compare R1CS/SYM with zkbugs.

Run inside the same zkHydra image used by the benchmark, after preparing the
corpus. The historical output is read only; temporary artifacts are removed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from zkhydra.core import precompile_circuit
from zkhydra.corpus.manifest import load_manifest
from zkhydra.corpus.stage import stage_variant


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("corpora/circom-security/manifest.toml"))
    parser.add_argument("--cache", type=Path, default=Path("corpora/circom-security/cache/manifest-sources"))
    parser.add_argument("--reference", type=Path, default=Path("output/zkbugs-run"))
    parser.add_argument("--out", type=Path, default=Path("output/circom-security-comparison-new/compile_parity"))
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()
    manifest = load_manifest(args.manifest)
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for case in manifest.cases:
        old = args.reference / case.name / "scratch"
        if not (old / "circuit.r1cs").is_file():
            continue
        print(f"Compiling {case.direct.target_id} {case.name}", flush=True)
        row = {"target_id": case.direct.target_id, "case": case.name}
        try:
            staged = stage_variant(manifest, args.cache, case, case.direct, "direct")
            with tempfile.TemporaryDirectory(prefix="compile-parity-") as temporary:
                scratch = Path(temporary)
                compiled = precompile_circuit(
                    staged, scratch, args.timeout, compiler_flags=case.flags
                )
                shutil.copy2(scratch / "compile.log", args.out / f"{case.direct.target_id}.log")
                if compiled is None:
                    row["status"] = "compile_failed"
                else:
                    digests = {
                        name: {
                            "reference": sha256(old / f"circuit.{name}"),
                            "corpus": sha256(Path(getattr(compiled, f"{name}_file"))),
                        }
                        for name in ("r1cs", "sym")
                    }
                    row["sha256"] = digests
                    row["status"] = (
                        "byte_identical"
                        if all(pair["reference"] == pair["corpus"] for pair in digests.values())
                        else "artifact_mismatch"
                    )
        except Exception as exc:
            row["status"] = "error"
            row["error"] = f"{type(exc).__name__}: {exc}"
        rows.append(row)
        print(f"  {row['status']}", flush=True)
    result = {
        "reference": str(args.reference),
        "manifest_sha256": sha256(args.manifest),
        "total": len(rows),
        "byte_identical": sum(row["status"] == "byte_identical" for row in rows),
        "targets": rows,
    }
    (args.out / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{result['byte_identical']}/{result['total']} byte-identical R1CS and SYM", flush=True)
    if result["byte_identical"] != result["total"] or result["total"] != 30:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
