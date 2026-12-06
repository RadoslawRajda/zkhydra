"""Verify the case-study tables against the run ledger, review log and hydrated evidence."""

import argparse
import csv
import json
import re
from itertools import islice
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOSSIERS = ROOT / "docs/case_studies"
OUTPUT = Path("data/raw/output")
ROW = re.compile(
    r"\| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \| `([^`]+)` \| "
    r"\[([^\]]+)\]\(\.\./\.\./([^#]+)#L(\d+)\).* \|"
)


def read_rows(path, cases):
    rows = {}
    with path.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["case_id"] in cases and row["version"] == "vulnerable":
                key = (row["case_id"], row["tool"], row["mode"])
                if key in rows:
                    raise ValueError(f"{path}: duplicate {key}")
                rows[key] = row
    return rows


def check(evidence_root):
    selection = (DOSSIERS / "SELECTION.md").read_text(encoding="utf-8")
    cases = {
        Path(name).stem
        for name in re.findall(
            r"^\| [A-F] \| \[[^\]]+\]\(([^)]+\.md)\)", selection, re.M
        )
    }
    if not cases:
        raise ValueError("No dossiers found in the selection table")
    runs = read_rows(ROOT / "results/runs_final.csv", cases)
    reviews = read_rows(ROOT / "review/adjudication_log.csv", cases)
    seen = set()
    for case in sorted(cases):
        dossier = (DOSSIERS / f"{case}.md").read_text(encoding="utf-8")
        targets = re.findall(r"\[Wejście (\w+)\]\(\.\./\.\./([^)]+)\)", dossier)
        expected = {
            (r["mode"], r["provenance"])
            for r in runs.values()
            if r["case_id"] == case
        }
        if set(targets) != expected:
            raise ValueError(f"{case}: target links differ from the ledger")
        for mode, path in targets:
            target = json.loads(
                (evidence_root / Path(path).relative_to(OUTPUT)).read_bytes()
            )
            if (target["case"], target["mode"]) != (case, mode):
                raise ValueError(
                    f"{case}/{mode}: target metadata belongs to another run"
                )
        for line in dossier.splitlines():
            if not line.startswith("| `"):
                continue
            match = ROW.fullmatch(line)
            if not match:
                raise ValueError(f"{case}: malformed table row: {line}")
            tool, mode, raw, decision, excerpt, path, number = match.groups()
            key = (case, tool, mode)
            row = runs[key]
            if (
                key in seen
                or raw != row["raw_outcome"]
                or path != row["raw_findings_path"]
            ):
                raise ValueError(
                    f"{key}: duplicate key, raw outcome or evidence path mismatch"
                )
            if decision != (row["adjudicated_outcome"] or row["review_status"]):
                raise ValueError(f"{key}: decision differs from the ledger")
            if row["review_status"] != "mechanical":
                review = reviews[key]
                if (
                    review["decision"],
                    review["review_status"],
                    review["native_evidence"],
                ) != (row["adjudicated_outcome"], row["review_status"], path):
                    raise ValueError(f"{key}: review differs from the ledger")
            with (evidence_root / Path(path).relative_to(OUTPUT)).open(
                encoding="utf-8"
            ) as native:
                cited = next(islice(native, int(number) - 1, None), "")
            if excerpt not in cited:
                raise ValueError(
                    f"{key}: {excerpt!r} missing from {path}:{number}"
                )
            seen.add(key)
    if {key[0] for key in seen} != cases or seen != set(runs):
        raise ValueError(
            f"Incomplete tables. Missing ledger keys: {sorted(runs.keys() - seen)}"
        )
    print(
        f"Verified {len(seen)} vulnerable run citations across {len(cases)} preselected dossiers."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence-root",
        type=Path,
        default=ROOT / OUTPUT,
        help="hydrated data/raw/output directory",
    )
    check(parser.parse_args().evidence_root)
