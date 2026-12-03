#!/usr/bin/env python3
"""Audit the staged source bytes and compiled artifacts of a controlled run."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tomllib
from collections import defaultdict
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def code_lines(path: Path) -> tuple[str, ...]:
    """A review aid for comment-only differences, not semantic equivalence."""
    return tuple(
        line.strip()
        for line in path.read_text(errors="replace").splitlines()
        if line.strip() and not line.lstrip().startswith("//")
    )


def logged_commands(path: Path) -> list[str]:
    return re.findall(r"Running: '(.*)'", path.read_text(errors="replace"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=Path("corpora/circom-security/manifest.toml"))
    parser.add_argument("--dataset", type=Path, default=Path("../zkbugs/dataset"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--allow-partial", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    out = args.out or args.run / "source_audit"
    ref = args.run / "zkbugs"
    direct = args.run / "corpus"
    if not args.allow_partial:
        for path in (ref / "summary.json", direct / "summary.json"):
            if not path.is_file():
                raise SystemExit(f"Controlled run is incomplete: {path}")
            summary = json.loads(path.read_text())
            if summary.get("processed") != 30 or summary.get("errors") != 0:
                raise SystemExit(f"Expected 30 processed cases without runner errors: {path}")
            if path.parent == direct and summary.get("run", {}).get("manifest_sha256") != sha256(args.manifest):
                raise SystemExit("Corpus run used a different manifest")

    manifest = tomllib.loads(args.manifest.read_text())
    shared = [case for case in manifest["cases"]
              if case["direct"]["entrypoint"].startswith("zkbugs:")]
    if len(shared) != 30:
        raise SystemExit(f"Expected 30 shared cases, found {len(shared)}")
    if args.allow_partial:
        shared = [case for case in shared
                  if len(list((direct / case["name"]).glob("direct/*/tool_output.json"))) == 6]
        if not shared:
            raise SystemExit("No completed cases to audit")
    reference_by_hash: dict[str, list[Path]] = defaultdict(list)
    reference_by_name: dict[str, list[Path]] = defaultdict(list)
    for source in args.dataset.rglob("*.circom"):
        if not source.is_file():
            continue
        reference_by_hash[sha256(source)].append(source)
        reference_by_name[source.name].append(source)

    cases = []
    for case in shared:
        name = case["name"]
        direct_dir = direct / name / "direct"
        ref_dir = ref / name
        direct_log = direct_dir / "run.log"
        ref_log = ref_dir / "run.log"
        if not direct_log.is_file() or not ref_log.is_file():
            raise SystemExit(f"Missing execution log for {name}")
        prepared_parent = Path("corpora/circom-security/cache/manifest-sources/prepared") / name / "direct"
        match = re.search(re.escape(str(prepared_parent)) + r"/([0-9a-f]{20})/", direct_log.read_text())
        if not match:
            raise SystemExit(f"Cannot identify the staged tree used by {name}")
        prepared = prepared_parent / match.group(1)
        inventory_path = prepared / "sources.json"
        inventory = json.loads(inventory_path.read_text())
        nonidentical = []
        for relative, provenance in inventory.items():
            staged = prepared / relative
            expected = provenance["sha256"]
            if not staged.is_file() or sha256(staged) != expected:
                raise SystemExit(f"Staged file differs from its inventory: {staged}")
            if expected in reference_by_hash:
                continue
            candidates = reference_by_name.get(staged.name, [])
            same_code = [str(candidate) for candidate in candidates
                         if code_lines(candidate) == code_lines(staged)]
            nonidentical.append({
                "file": str(staged), "sha256": expected,
                "source": provenance["source"],
                "same_noncomment_lines": same_code,
                "same_basename_reference_files": [str(candidate) for candidate in candidates],
            })
        artifacts = {}
        for extension in ("r1cs", "sym"):
            reference = ref_dir / "scratch" / f"circuit.{extension}"
            staged = direct_dir / "scratch" / f"circuit.{extension}"
            if not reference.is_file() or not staged.is_file():
                raise SystemExit(f"Missing {extension} for {name}")
            reference_hash, staged_hash = sha256(reference), sha256(staged)
            artifacts[extension] = {
                "zkbugs_sha256": reference_hash,
                "corpus_sha256": staged_hash,
                "identical": reference_hash == staged_hash,
            }
        cases.append({
            "target_id": case["direct"]["target_id"],
            "case": name,
            "staged_tree": str(prepared),
            "staged_files": len(inventory),
            "byte_identical_to_some_zkbugs_dataset_file": len(inventory) - len(nonidentical),
            "nonidentical_files": nonidentical,
            "artifacts": artifacts,
            "zkbugs_commands": logged_commands(ref_log),
            "corpus_commands": logged_commands(direct_log),
            "zkbugs_log": str(ref_log),
            "corpus_log": str(direct_log),
        })

    out.mkdir(parents=True, exist_ok=True)
    (out / "sources.json").write_text(json.dumps(cases, indent=2, ensure_ascii=False) + "\n")
    files = sum(case["staged_files"] for case in cases)
    exact = sum(case["byte_identical_to_some_zkbugs_dataset_file"] for case in cases)
    artifacts_equal = sum(all(item["identical"] for item in case["artifacts"].values()) for case in cases)
    scope = " (partial)" if args.allow_partial else ""
    lines = [
        "# Controlled source audit", "",
        f"Cases: {len(cases)}{scope}; staged Circom files: {files}; "
        f"byte matches against the prepared zkbugs dataset: {exact}.",
        f"Cases with byte-identical R1CS and SYM: {artifacts_equal}/{len(cases)}.",
        "A byte match may refer to another path with identical contents; sources.json lists every path and SHA-256.",
        "Matching noncomment lines are a review aid and do not establish semantic equivalence.",
        "The JSON includes actual logged commands for both execution paths.", "",
    ]
    for case in cases:
        for item in case["nonidentical_files"]:
            lines.append(f"- `{case['case']}`: `{item['file']}`; same noncomment lines in {len(item['same_noncomment_lines'])} reference file(s).")
    (out / "README.md").write_text("\n".join(lines) + "\n")
    print(f"Audited {len(cases)} cases, {exact}/{files} byte-matching source files, {artifacts_equal} artifact pairs")


if __name__ == "__main__":
    main()
