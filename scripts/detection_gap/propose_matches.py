#!/usr/bin/env python3
"""Prepare evidence pointers and optional match candidates for human review."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[2]
RUN_KEY = ("case_id", "tool", "mode", "version")
RUN_CONTEXT = (
    "run_id",
    "raw_outcome",
    "input_scope",
    "n_findings",
    "raw_findings_path",
    "provenance",
    "notes",
)
ANCHOR_FIELDS = (
    *RUN_KEY,
    "bug_title",
    "file",
    "line",
    "component",
    "params",
    "signal",
    "evidence_ref",
)
OUTPUT_FIELDS = (
    *RUN_KEY,
    *RUN_CONTEXT,
    "case_evidence",
    "results_path",
    "candidate",
    "reason",
    "finding_evidence",
    "review_status",
)
STATIC_RULES = {
    "ConstantBranchCondition",
    "FieldElementArithmetic",
    "FieldElementComparison",
    "NonStrictBinaryConversion",
    "UnconstrainedDivision",
    "UnconstrainedLessThan",
    "UnconstrainedSignal",
    "UnderConstrainedSignal",
    "UnusedOutputSignal",
}
LOCATOR_FIELDS = {
    "circomspect": ("file", "line"),
    "circom_civer": ("component", "params"),
    "conscs": ("file", "component"),
    "picus": ("signal",),
    "zkfuzz": ("signal",),
}
LOOSE_RULES = {
    "circom_civer": {"Weak-Safety-Violation"},
    "conscs": {"UnderConstrained"},
    "picus": {"Under-Constrained Signal"},
    "zkfuzz": {"Under-Constrained", "Over-Constrained"},
}


def read_csv(path, required):
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        columns = reader.fieldnames or []
        missing = set(required) - set(columns)
        if missing or len(set(columns)) != len(columns):
            raise ValueError(
                f"{path}: missing columns {sorted(missing)} or duplicate headers"
            )
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path}:{reader.line_num}: malformed CSV row")
            yield row


def keyed_rows(path, key, required):
    indexed = {}
    for row in read_csv(path, required):
        identity = tuple(row[field] for field in key)
        if not all(identity) or identity in indexed:
            raise ValueError(f"{path}: empty or duplicate key {identity}")
        indexed[identity] = row
    return indexed


def load_anchors(path):
    anchors = defaultdict(list)
    if path is None:
        return anchors
    for row in read_csv(path, ANCHOR_FIELDS):
        key = tuple(row[field] for field in RUN_KEY)
        if (
            not all(key)
            or not row["bug_title"]
            or not row["evidence_ref"].strip()
        ):
            raise ValueError(
                f"{path}: anchor requires run key, title and evidence reference"
            )
        try:
            fields = LOCATOR_FIELDS.get(row["tool"])
            if fields is None or any(
                not row[field].strip() for field in fields
            ):
                raise ValueError("missing locator values for tool")
            if "line" in fields:
                row["line"] = int(row["line"])
                if row["line"] < 1:
                    raise ValueError("line must be positive")
            if "params" in fields:
                row["params"] = json.loads(row["params"])
                if not isinstance(row["params"], list) or not all(
                    type(value) is int for value in row["params"]
                ):
                    raise ValueError("params must be a JSON list of integers")
        except ValueError as error:
            raise ValueError(f"{path}: anchor {key}: {error}") from error
        anchors[key].append(row)
    return anchors


def results_path(run):
    raw = PurePosixPath(run["raw_findings_path"])
    expected_suffix = (
        run["run_id"],
        run["case_id"],
        run["mode"],
        run["tool"],
        "raw.txt",
    )
    if (
        raw.parts == ("data", "raw", "output", *expected_suffix)
        and ".." not in raw.parts
    ):
        return raw.with_name("results.json")
    return None


def load_findings(path, expected_count):
    try:
        with path.open(encoding="utf-8") as stream:
            findings = json.load(stream)["findings"]
        if (
            not isinstance(findings, list)
            or len(findings) != int(expected_count)
            or not findings
        ):
            return None
        if all(isinstance(item, dict) for item in findings):
            return findings
    except (OSError, ValueError, TypeError, KeyError):
        return None
    return None


def matches_anchor(tool, finding, anchor):
    rules = STATIC_RULES if tool == "circomspect" else LOOSE_RULES.get(tool, ())
    title = finding.get("bug_title")
    if title != anchor["bug_title"] or title not in rules:
        return False
    position = finding.get("position", {})
    metadata = finding.get("metadata", {})
    if not isinstance(position, dict) or not isinstance(metadata, dict):
        return False
    locator = {
        "file": finding.get("file"),
        "line": position.get("line"),
        "component": position.get("component"),
        "params": metadata.get("params"),
        "signal": position.get("signal"),
    }
    return all(
        locator[field] == anchor[field] for field in LOCATOR_FIELDS[tool]
    )


def propose(run, case, anchors, repo_root):
    path = results_path(run)
    proposal = {field: run[field] for field in (*RUN_KEY, *RUN_CONTEXT)}
    proposal.update(
        case_evidence=case.get("provenance_evidence", "")
        if case is not None
        else "",
        results_path=path.as_posix() if path is not None else "",
        candidate="unknown",
        finding_evidence="[]",
        review_status="review",
    )
    if case is None:
        reason = "missing_case_metadata"
    elif run["version"] != "vulnerable":
        reason = "control_requires_review"
    elif run["tool"] == "ecneproject":
        reason = "ecne_proof_failure_requires_review"
    elif path is None:
        reason = "missing_results_pointer"
    else:
        findings = load_findings(repo_root / path, run["n_findings"])
        if findings is None:
            reason = "results_missing_or_inconsistent"
        elif not anchors:
            reason = "no_case_anchor_for_run"
        else:
            evidence = {
                (index, anchor["evidence_ref"])
                for index, finding in enumerate(findings)
                for anchor in anchors
                if matches_anchor(run["tool"], finding, anchor)
            }
            if evidence:
                proposal["finding_evidence"] = json.dumps(
                    [
                        {
                            "finding": f"{path}#/findings/{index}",
                            "anchor": reference,
                        }
                        for index, reference in sorted(evidence)
                    ],
                    ensure_ascii=False,
                )
                proposal["candidate"] = (
                    "candidate_strict"
                    if run["tool"] == "circomspect"
                    else "candidate_loose"
                )
                reason = "exact_anchor_review_required"
            else:
                reason = "no_matching_native_finding"
    proposal["reason"] = reason
    return proposal


def generate(runs_path, cases_path, anchors_path, repo_root):
    runs = keyed_rows(runs_path, RUN_KEY, (*RUN_KEY, *RUN_CONTEXT))
    cases = keyed_rows(cases_path, ("case_id",), ("case_id",))
    anchors = load_anchors(anchors_path)
    return [
        propose(
            runs[key], cases.get((key[0],)), anchors.get(key, ()), repo_root
        )
        for key in sorted(runs)
        if runs[key]["raw_outcome"] == "reported"
    ]


def write_proposals(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
    ) as stream:
        staging = Path(stream.name)
        try:
            writer = csv.DictWriter(
                stream, fieldnames=OUTPUT_FIELDS, lineterminator="\n"
            )
            writer.writeheader()
            writer.writerows(rows)
            stream.close()
            staging.replace(path)
        finally:
            staging.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=ROOT / "results/runs.csv")
    parser.add_argument(
        "--cases-meta", type=Path, default=ROOT / "data/cases_meta.csv"
    )
    parser.add_argument("--anchors", type=Path)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument(
        "--output", type=Path, default=ROOT / "review/proposals.csv"
    )
    args = parser.parse_args()
    try:
        inputs = {
            path.resolve()
            for path in (args.runs, args.cases_meta, args.anchors)
            if path is not None
        }
        if args.output.resolve() in inputs:
            raise ValueError("output must differ from each input")
        rows = generate(
            args.runs, args.cases_meta, args.anchors, args.repo_root
        )
        write_proposals(args.output, rows)
    except (OSError, ValueError, csv.Error) as error:
        parser.exit(1, f"Could not write proposals: {error}\n")
    print(f"Wrote review proposals to {args.output}")


if __name__ == "__main__":
    main()
