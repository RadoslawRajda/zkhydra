"""Freeze or validate the independent detection sample without reading other decisions."""

import argparse
import csv
import hashlib
import json
import math
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEY = ("case_id", "tool", "mode", "version")
SEED = 20261206
SAMPLE_SHA256 = "e545876d56b536b7ec3c26c8d9f91f26f95f3ee8fa85ecc05fae036592c36066"
FIELDS = KEY + (
    "adjudicated_outcome", "strict_match", "loose_match", "review_status",
    "confidence", "raw_findings_path", "native_line", "native_marker",
    "native_observation", "target_path", "entrypoint", "entrypoint_source",
    "case_evidence", "source_index", "indexed_source", "component_source",
    "corroborating_native_path", "review_reason",
)
OUTCOMES = {
    "", "detected_strict", "detected_loose", "in_scope_missed",
    "out_of_scope_by_design", "tool_failure", "not_run", "false_alarm",
}


def read_rows(path, expected=None):
    with path.open(newline="") as stream:
        reader = csv.DictReader(stream)
        if expected is not None and tuple(reader.fieldnames or ()) != expected:
            raise ValueError(f"{path}: unexpected CSV header")
        rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError(f"{path}: malformed CSV row")
    return rows


def key(row):
    return tuple(row[name] for name in KEY)


def sample_keys(queue):
    keys = sorted(map(key, queue))
    if len(keys) != 331 or len(set(keys)) != len(keys):
        raise ValueError("Expected 331 unique queue keys")
    if any(row["review_status"] != "pending" for row in queue):
        raise ValueError("All queue rows must be pending")
    return sorted(random.Random(SEED).sample(keys, math.ceil(len(keys) / 4)))


def freeze(root):
    path = root / "review/independent_sample.csv"
    sampled = sample_keys(read_rows(root / "review/review_queue.csv"))
    with path.open("x", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(KEY)
        writer.writerows(sampled)


def check_judgment(row):
    outcome = row["adjudicated_outcome"]
    if outcome not in OUTCOMES:
        raise ValueError(f"Unknown D8 outcome {outcome!r}")
    flags = {
        "detected_strict": ("yes", "yes"),
        "detected_loose": ("no", "yes"),
        "": ("", ""),
    }.get(outcome, ("no", "no"))
    if (row["strict_match"], row["loose_match"]) != flags:
        raise ValueError("Thresholds disagree with D8 outcome")
    if row["review_status"] != ("adjudicated" if outcome else "unresolved"):
        raise ValueError("Review status disagrees with D8 outcome")
    if row["confidence"] not in {"low", "medium", "high"}:
        raise ValueError("Missing or invalid confidence")
    for field in ("native_marker", "native_observation", "entrypoint_source", "review_reason"):
        if not row[field].strip():
            raise ValueError(f"Empty {field}")


def check_evidence(root, row, queued, meta, source):
    case = row["case_id"]
    for field, expected in (
        ("case_evidence", f"data/cases_meta.csv#case_id={case}"),
        ("source_index", f"labels/primary_source_index.csv#case_id={case}"),
        ("raw_findings_path", queued["raw_findings_path"]),
        ("target_path", queued["provenance"]),
        ("indexed_source", source["direct_primary_url"] or source["source_code_url"]),
    ):
        if row[field] != expected:
            raise ValueError(f"Invalid {field}")
    if meta["family"] == "UNVERIFIED" and row["adjudicated_outcome"]:
        raise ValueError("Unverified case attribution was treated as resolved")
    for field in ("raw_findings_path", "target_path", "corroborating_native_path"):
        if not row[field] and field == "corroborating_native_path":
            continue
        path = Path(row[field])
        if path.parts[:3] != ("data", "raw", "output") or ".." in path.parts:
            raise ValueError(f"Path outside the native output snapshot: {path}")
        if not (root / path).is_file():
            raise ValueError(f"Missing native evidence: {path}")

    raw_path = root / row["raw_findings_path"]
    target_path = root / row["target_path"]
    if raw_path.parent != target_path.parent / row["tool"]:
        raise ValueError("Raw evidence belongs to another target or tool")
    if row["corroborating_native_path"]:
        path = root / row["corroborating_native_path"]
        if path.parent.parent != target_path.parent:
            raise ValueError("Corroboration belongs to another target")
    with target_path.open() as stream:
        target = json.load(stream)
    if (target["case"], target["mode"], target["source"]["entrypoint"]) != (
        case, row["mode"], row["entrypoint"]
    ):
        raise ValueError("Case, mode or source does not match target provenance")

    if row["entrypoint"].startswith("local:"):
        local = Path("corpora/circom-security") / row["entrypoint"].split(":", 1)[1]
        if (
            row["entrypoint_source"] != str(local)
            or ".." in local.parts
            or not (root / local).is_file()
        ):
            raise ValueError("Invalid local source pointer")
    elif not row["entrypoint_source"].startswith("https://"):
        raise ValueError("Missing pinned source link")

    component = row["component_source"]
    if component and not component.startswith("https://"):
        local = Path(component)
        if (
            local.parts[:2] != ("corpora", "circom-security")
            or ".." in local.parts
            or not (root / local).is_file()
        ):
            raise ValueError("Invalid local component source")

    line_number = int(row["native_line"])
    if line_number < 1:
        raise ValueError("Invalid native line")
    with raw_path.open() as stream:
        line = next((line for i, line in enumerate(stream, 1) if i == line_number), "")
    if row["native_marker"] not in line:
        raise ValueError(f"Native marker missing at {raw_path}:{line_number}")


def validate(root):
    queue = read_rows(root / "review/review_queue.csv")
    sampled = sample_keys(queue)
    sample_path = root / "review/independent_sample.csv"
    if list(map(key, read_rows(sample_path, KEY))) != sampled:
        raise ValueError("Frozen keys differ from the deterministic draw")
    if hashlib.sha256(sample_path.read_bytes()).hexdigest() != SAMPLE_SHA256:
        raise ValueError("Frozen sample bytes changed")
    decisions = read_rows(root / "review/independent_adjudication.csv", FIELDS)
    if list(map(key, decisions)) != sampled:
        raise ValueError("Decision keys or order differ from the frozen sample")
    queue_index = {key(row): row for row in queue}
    cases = {row["case_id"]: row for row in read_rows(root / "data/cases_meta.csv")}
    sources = {
        row["case_id"]: row
        for row in read_rows(root / "labels/primary_source_index.csv")
    }
    for row in decisions:
        case = row["case_id"]
        try:
            check_judgment(row)
            check_evidence(root, row, queue_index[key(row)], cases[case], sources[case])
        except (ValueError, KeyError) as error:
            raise ValueError(f"{key(row)}: {error}") from error
    return len(decisions)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["freeze", "validate"])
    args = parser.parse_args()
    if args.command == "freeze":
        freeze(ROOT)
    else:
        print(f"Validated {validate(ROOT)} independently sampled judgments.")
