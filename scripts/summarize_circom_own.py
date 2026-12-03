#!/usr/bin/env python3
"""Account for all 16 own direct cases and their 96 tool outcomes."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import tomllib
from collections import Counter
from pathlib import Path

TOOLS = ("circomspect", "circom_civer", "conscs", "picus", "ecneproject", "zkfuzz")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument(
        "--manifest", type=Path,
        default=Path("corpora/circom-security/manifest.toml"),
    )
    parser.add_argument(
        "--historical", type=Path,
        help="Earlier direct run for artifact comparison",
    )
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    out = args.out or args.run / "own_analysis"
    manifest = tomllib.loads(args.manifest.read_text(encoding="utf-8"))
    own = [
        case for case in manifest["cases"]
        if not case["direct"]["entrypoint"].startswith("zkbugs:")
    ]
    if len(own) != 16:
        raise SystemExit(f"Expected 16 own cases, found {len(own)}")
    summary = load_json(args.run / "summary.json")
    manifest_sha256 = sha256(args.manifest)
    recorded_manifest_sha256 = summary.get("run", {}).get("manifest_sha256")
    if not recorded_manifest_sha256 or recorded_manifest_sha256 != manifest_sha256:
        raise SystemExit("Own direct run manifest hash is missing or differs")
    expected_names = {case["name"] for case in own}
    observed_targets = summary.get("targets", [])
    observed_names = [target.get("case") for target in observed_targets]
    if (
        summary.get("mode") != "direct"
        or summary.get("processed") != 16
        or summary.get("errors") != 0
        or len(observed_targets) != 16
        or set(observed_names) != expected_names
    ):
        raise SystemExit(
            "Own direct run is incomplete or does not contain exactly "
            "the 16 expected cases"
        )
    missing_tools = [
        (target["case"], tool)
        for target in observed_targets
        for tool in TOOLS
        if tool not in target.get("tools", {})
    ]
    if missing_tools:
        raise SystemExit(f"Own direct run lacks tool results: {missing_tools}")
    targets = {target.get("case"): target for target in summary.get("targets", [])}
    historical_summary = (
        load_json(args.historical / "summary.json") if args.historical else {}
    )
    historical_targets = {
        target.get("case"): target
        for target in historical_summary.get("targets", [])
    }
    rows = []
    artifact_comparisons = Counter()
    for case in own:
        name = case["name"]
        target = targets.get(name, {})
        target_dir = args.run / name / "direct"
        scratch = target_dir / "scratch"
        artifacts = {
            ext: sha256(
                next(iter(scratch.glob(f"*.{ext}")), scratch / f"absent.{ext}")
            )
            for ext in ("r1cs", "sym")
        }
        old_target = historical_targets.get(name)
        old_scratch = (
            args.historical / name / "direct" / "scratch"
            if args.historical else None
        )
        old_artifacts = (
            {
                ext: sha256(
                    next(
                        iter(old_scratch.glob(f"*.{ext}")),
                        old_scratch / f"absent.{ext}",
                    )
                )
                for ext in ("r1cs", "sym")
            }
            if old_target and old_scratch
            else {"r1cs": None, "sym": None}
        )
        if not args.historical:
            comparison = "not_requested"
            artifact_equal = None
        elif not old_target:
            comparison = "historical_target_missing"
            artifact_equal = None
        elif (
            not summary.get("runtime_circom")
            or not historical_summary.get("runtime_circom")
            or not target.get("compiler")
            or not old_target.get("compiler")
        ):
            comparison = "compiler_profile_unverified"
            artifact_equal = None
        elif (
            historical_summary.get("runtime_circom") != summary.get("runtime_circom")
            or old_target.get("compiler") != target.get("compiler")
        ):
            comparison = "compiler_profile_differs"
            artifact_equal = None
        elif not all((*artifacts.values(), *old_artifacts.values())):
            comparison = "artifact_missing"
            artifact_equal = None
        else:
            comparison = "comparable"
            artifact_equal = artifacts == old_artifacts
        label = (
            "identical" if artifact_equal is True
            else "different" if artifact_equal is False
            else comparison
        )
        artifact_comparisons[label] += 1
        for tool in TOOLS:
            details = target.get("tools", {}).get(tool, {})
            result = load_json(target_dir / tool / "results.json")
            rows.append(
                {
                    "target_id": case["direct"]["target_id"],
                    "case": name,
                    "report": case.get("report"),
                    "repository": case["repo"],
                    "commit": case["commit"],
                    "entrypoint": case["direct"]["entrypoint"],
                    "prime": case.get("prime", "bn128"),
                    "expected_compiler": case.get("compiler", "2.1.6"),
                    "runtime_circom": summary.get("runtime_circom"),
                    "precompile": target.get("precompile", "missing"),
                    "tool": tool,
                    "status": details.get("status", "missing"),
                    "outcome": details.get(
                        "outcome", details.get("status", "missing")
                    ),
                    "findings_count": details.get("findings_count", 0),
                    "findings": result.get("findings", []),
                    "raw_log": str(target_dir / tool / "raw.txt"),
                    "r1cs_sha256": artifacts["r1cs"],
                    "sym_sha256": artifacts["sym"],
                    "historical_r1cs_sha256": old_artifacts["r1cs"],
                    "historical_sym_sha256": old_artifacts["sym"],
                    "artifact_comparison": comparison,
                    "artifact_equal": artifact_equal,
                }
            )
    if len(rows) != 96:
        raise SystemExit(f"Expected 96 cells, found {len(rows)}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "cells.json").write_text(
        json.dumps(rows, indent=2, ensure_ascii=False) + "\n"
    )
    fieldnames = [key for key in rows[0] if key != "findings"]
    with (out / "cells.csv").open("w", newline="", encoding="utf-8") as source:
        writer = csv.DictWriter(source, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(
            {key: value for key, value in row.items() if key != "findings"}
            for row in rows
        )
    counts = Counter(row["outcome"] for row in rows)
    compiled = sum(
        targets[case["name"]].get("precompile") in {"compiled", "verified"}
        for case in own
    )
    report = {
        "cases": len(own),
        "cells": len(rows),
        "compiled": compiled,
        "runtime_circom": summary.get("runtime_circom"),
        "outcomes": dict(sorted(counts.items())),
        "historical_artifacts": dict(sorted(artifact_comparisons.items())),
        "run": summary.get("run", {}),
        "summary": str(args.run / "summary.json"),
    }
    (out / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
