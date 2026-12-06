#!/usr/bin/env python3
"""Prepare a preliminary Phase 4 ledger without semantic adjudication."""

import argparse
import csv
from pathlib import Path

from parse_runs import ROOT
from validate_runs import validate

KEY = ("case_id", "tool", "mode", "version")
REVIEW_FIELDS = (
    "ledger_status",
    "review_status",
    "review_reason",
    "review_prompts",
)
COMMON_PROMPT = (
    "Establish the focal obligation from independent case evidence; verify "
    "entrypoint reachability, field, dependencies and affected interface. "
    "Apply docs/04_detection_criteria.md and the frozen family_tool row only "
    "after independently establishing the manifestation. Do not infer scope "
    "or a miss from an empty finding list. Record evidence pointers and "
    "justification; retain unresolved attribution as unknown. "
)
TOOL_PROMPTS = {
    "circomspect": (
        "Check the native rule and full source location, including possible "
        "adapter parse errors; severity or a generic lint is insufficient."
    ),
    "circom_civer": (
        "Match the weak-safety obligation, component and parameters; verify "
        "that the affected interface was checked and retain component timeouts."
    ),
    "conscs": (
        "Inspect native UNDER/OVER/NOT SURE evidence and designated outputs; "
        "verify any completeness claim and preserve indeterminate verdicts."
    ),
    "ecneproject": (
        "Distinguish successful uniqueness proof from unsuccessful proof; "
        "a proof failure alone establishes neither ambiguity nor attribution. "
        "Independently corroborated, attributed proof failure is at most loose."
    ),
    "picus": (
        "Check common inputs, differing outputs and affected signal at the "
        "actual interface; inspect raw evidence for missing parsed outputs "
        "and retain cannot-determine verdicts."
    ),
    "zkfuzz": (
        "Check the native counterexample type, assignments, field and input "
        "validity; distinguish rejected generated witnesses from accepted "
        "inconsistent witnesses and retain the bounded search limitation."
    ),
}


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames
        if not fields or len(fields) != len(set(fields)):
            raise ValueError(f"Missing or duplicate CSV columns: {path}")
        rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError(f"Malformed CSV row: {path}")
    return fields, rows


def build_ledger(runs_path, manifest_path):
    """Preserve normalized fields; assign only recorded failure/unrun outcomes.

    No case labels, metadata, raw findings, or family coverage are read. Input
    validation deliberately requires blank normalized adjudications, so this
    builder cannot overwrite a human-reviewed ledger.
    """
    fields, rows = read_csv(runs_path)
    if set(fields) & set(REVIEW_FIELDS):
        raise ValueError("Input already contains preliminary review columns")
    manifest_fields, cases = read_csv(manifest_path)
    if "case_id" not in manifest_fields:
        raise ValueError("Case manifest requires case_id")
    validate(rows, [case["case_id"] for case in cases])
    ledger = []
    for source in sorted(rows, key=lambda row: tuple(row[k] for k in KEY)):
        row = dict(source)
        row["ledger_status"] = "preliminary"
        outcome = row["raw_outcome"]
        row["review_prompts"] = ""
        if outcome in ("tool_failure", "not_run"):
            row["adjudicated_outcome"] = outcome
            row["review_status"] = "mechanical"
            if outcome == "not_run":
                row["review_reason"] = (
                    "Recorded not_run: " + row["not_run_reason"]
                )
            elif row["completeness"] == "shared_compile_short_circuit":
                row["review_reason"] = (
                    "Recorded shared compilation short circuit; analyzer not "
                    "invoked; failure_type=" + row["failure_type"]
                )
            else:
                row["review_reason"] = (
                    "Recorded tool_failure; failure_type=" + row["failure_type"]
                )
        else:
            row["review_status"] = "pending"
            row["review_reason"] = (
                "Reported findings require focal-defect attribution and validity review"
                if outcome == "reported"
                else "Completed no_report requires interface, scope and usable-analysis review"
            )
            row["review_prompts"] = COMMON_PROMPT + TOOL_PROMPTS[row["tool"]]
        ledger.append(row)
    queue = [row.copy() for row in ledger if row["review_status"] == "pending"]
    return fields + list(REVIEW_FIELDS), ledger, queue


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=ROOT / "results/runs.csv")
    parser.add_argument(
        "--manifest", type=Path, default=ROOT / "data/cases_manifest.csv"
    )
    parser.add_argument(
        "--ledger-output", type=Path, default=ROOT / "review/run_ledger.csv"
    )
    parser.add_argument(
        "--queue-output", type=Path, default=ROOT / "review/review_queue.csv"
    )
    args = parser.parse_args()
    inputs = {args.runs.resolve(), args.manifest.resolve()}
    outputs = {args.ledger_output.resolve(), args.queue_output.resolve()}
    if inputs & outputs or len(outputs) != 2:
        parser.error("Output paths must differ from each other and the inputs")
    if any(path.name == "runs_final.csv" for path in outputs):
        parser.error("This preliminary builder cannot write runs_final.csv")
    fields, ledger, queue = build_ledger(args.runs, args.manifest)
    write_csv(args.ledger_output, fields, ledger)
    write_csv(args.queue_output, fields, queue)
    print(f"Wrote {len(ledger)} preliminary rows; {len(queue)} pending review")


if __name__ == "__main__":
    main()
