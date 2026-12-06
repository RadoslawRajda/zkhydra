#!/usr/bin/env python3
"""Replay the frozen thesis inputs and produce the derived analysis.

No analyzer, compiler, network client, or Docker command is invoked. Human and
agent review decisions are inputs: this script verifies but never rewrites them.
The external full raw snapshot remains read-only. Checkout-local raw files are
verified symlinks to its selected members.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from hydrate_raw import INVENTORY, sha256, verify

ROOT = Path(__file__).resolve().parents[2]


def command(*args):
    print("+", " ".join(map(str, args)), flush=True)
    subprocess.run(args, cwd=ROOT, check=True)


def same_bytes(produced, committed):
    if not committed.is_file():
        raise ValueError(f"Missing committed artifact: {committed.relative_to(ROOT)}")
    if produced.read_bytes() != committed.read_bytes():
        raise ValueError(
            f"Replayed artifact differs from committed input: {committed.relative_to(ROOT)}"
        )
    print(f"Verified byte-identical {committed.relative_to(ROOT)}", flush=True)


def full_snapshot(raw_source, inventory):
    source = raw_source.expanduser().resolve(strict=True)
    snapshot = source if (source / "output").is_dir() else source.parent
    checks = snapshot / "SHA256SUMS"
    if not checks.is_file() or sha256(checks) != inventory["snapshot_inventory_sha256"]:
        raise ValueError("RAW_SOURCE lacks the pinned full SHA256SUMS inventory")
    if not (snapshot / "output").is_dir():
        raise ValueError("RAW_SOURCE does not contain output/")
    return snapshot


def prepare_links(snapshot, inventory):
    destination = ROOT / "data/raw"
    if not destination.exists() and not destination.is_symlink():
        verified, _ = verify(snapshot, inventory)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.symlink_to(snapshot, target_is_directory=True)
        print(
            f"Linked full read-only snapshot after verifying {len(verified)} pinned inputs",
            flush=True,
        )
    else:
        verified, _ = verify(destination, inventory)
        if sha256(destination / "SHA256SUMS") != inventory["snapshot_inventory_sha256"]:
            raise ValueError("Existing data/raw links refer to a different snapshot inventory")
        print(f"Verified {len(verified)} existing raw links", flush=True)


def refresh_derived(produced, destination):
    """Publish a regenerated non-decision artifact after successful replay."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            stream.write(produced.read_bytes())
        except BaseException:
            staging.unlink(missing_ok=True)
            raise
    staging.replace(destination)


def replay(raw_source, cases, runs_final, analysis_out, verify_only=False):
    # Keep the frozen-hypotheses guard first even when called without Make.
    command("sh", "scripts/check_prereg.sh")
    if cases.resolve() != ROOT / "data/cases_meta.csv":
        raise ValueError("Replay requires the committed data/cases_meta.csv")
    if runs_final.resolve() != ROOT / "results/runs_final.csv":
        raise ValueError("Replay requires the committed results/runs_final.csv")
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    snapshot = full_snapshot(raw_source, inventory)
    prepare_links(snapshot, inventory)
    py = sys.executable
    with tempfile.TemporaryDirectory(prefix="thesis-replay-") as temporary:
        stage = Path(temporary)
        normalized = stage / "runs.csv"
        command(py, "scripts/detection_gap/parse_runs.py", "--output", normalized)
        same_bytes(normalized, ROOT / "results/runs.csv")
        command(py, "scripts/detection_gap/validate_runs.py", "--input", normalized)

        ledger, queue = stage / "run_ledger.csv", stage / "review_queue.csv"
        command(
            py, "scripts/detection_gap/build_review_ledger.py", "--runs", normalized,
            "--ledger-output", ledger, "--queue-output", queue,
        )
        same_bytes(ledger, ROOT / "review/run_ledger.csv")
        same_bytes(queue, ROOT / "review/review_queue.csv")
        command(py, "scripts/detection_gap/adjudicate_labels.py", "--check")
        command(py, "review/check_label_agreement.py")
        command(
            py, "scripts/detection_gap/finalize_detection_review.py",
            "--snapshot", snapshot, "--check",
        )

        operations = stage / "operability"
        command(
            py, "scripts/detection_gap/operability_endpoints.py",
            "--runs", normalized, "--raw-root", snapshot / "output",
            "--output-dir", operations,
        )
        for name in ("endpoints.json", "paired_ledger.csv", "static_audit.csv"):
            same_bytes(operations / name, ROOT / "results/operability" / name)

        science = stage / "scientific"
        command(
            py, "scripts/detection_gap/scientific_endpoints.py",
            "--runs-final", runs_final, "--raw-root", snapshot / "output",
            "--output-dir", science,
        )
        if verify_only:
            for name in ("endpoints.json", "evidence_ledger.csv"):
                same_bytes(science / name, ROOT / "results/scientific" / name)
        else:
            for name in ("endpoints.json", "evidence_ledger.csv"):
                refresh_derived(science / name, ROOT / "results/scientific" / name)

    if not verify_only:
        command(
            py, "scripts/analyze.py", "--cases", cases, "--runs", runs_final,
            "--manifest", ROOT / "data/cases_manifest.csv", "--output-dir", analysis_out,
            "--figure-dir", ROOT / "figures/phase5",
        )
        command(
            py, "scripts/detection_gap/generate_report.py",
            "--analysis-dir", analysis_out, "--write",
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-source", required=True, type=Path)
    parser.add_argument("--cases", type=Path, default=ROOT / "data/cases_meta.csv")
    parser.add_argument("--runs-final", type=Path, default=ROOT / "results/runs_final.csv")
    parser.add_argument("--analysis-out", type=Path, default=ROOT / "results/phase5")
    parser.add_argument("--verify-only", action="store_true", help="replay inputs and endpoints without publishing derived outputs or running analysis")
    args = parser.parse_args()
    try:
        replay(args.raw_source, args.cases, args.runs_final, args.analysis_out, args.verify_only)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Thesis replay failed: {error}\n")


if __name__ == "__main__":
    main()
