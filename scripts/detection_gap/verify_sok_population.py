"""Compare the committed SoK reference counts with the authors' CSV export."""

import argparse
import csv
import hashlib
from collections import Counter
from pathlib import Path

REFERENCE = Path(__file__).resolve().parents[2] / "data" / "sok_population.csv"
LAYERS = ("Circuit", "Integration", "Frontend", "Backend")
IMPACTS = ("Soundness", "Completeness", "Zero Knowledge")
DISPLAY_NAMES = {
    "Application": "Integration",
    "Computational Error": "Computational/Hints Error",
    "Incorrect Contraint Compilation": "Incorrect Constraint Compilation",
    "Circuit Design Errors": "Bad Circuit/Protocol Design",
    "Application Design Error": "Integration Design Error",
    "Zero-Knowledge": "Zero Knowledge",
}


def clean(value):
    return value.replace("\u200b", "").strip()


def display_name(value):
    return DISPLAY_NAMES.get(value, value)


def count_export(path):
    counts = Counter()
    seen_ids = set()
    unclassified = 0

    with path.open(encoding="utf-8-sig", newline="") as stream:
        for record in csv.DictReader(stream):
            finding_id = clean(record["ID"])
            if not finding_id or finding_id in seen_ids:
                raise ValueError(f"Missing or duplicate ID at export row {len(seen_ids) + 2}")
            seen_ids.add(finding_id)

            layer = display_name(clean(record["Layer"]))
            kind = clean(record["Vulnerability"])
            cause = clean(record["Root Cause"])
            impact = display_name(clean(record["Impact"]))
            if not any((layer, kind, cause, impact)):
                unclassified += 1
                continue
            if layer not in LAYERS or impact not in IMPACTS or not kind or not cause:
                raise ValueError(f"Unknown or incomplete classification for SoK ID {finding_id}")

            counts["population", "All", "All classified vulnerabilities"] += 1
            counts["layer", layer, layer] += 1
            counts["vulnerability_type", layer, display_name(kind)] += 1
            counts["impact", "All", impact] += 1
            counts["impact", layer, impact] += 1

            if layer in ("Circuit", "Integration"):
                counts["root_cause", layer, display_name(cause.split("/", 1)[-1])] += 1
            if layer == "Circuit":
                framework = clean(record["ZK Framework (Circuit only)"]) or "(blank)"
                counts["circuit_framework", layer, framework] += 1

    for layer in ("All", *LAYERS):
        for impact in IMPACTS:
            counts.setdefault(("impact", layer, impact), 0)

    return counts, len(seen_ids), unclassified


def read_reference():
    counts = {}
    with REFERENCE.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            key = row["dimension"], row["layer"], row["source_category"]
            if key in counts or row["count_status"] != "exact":
                raise ValueError(f"Expected a unique exact reference row for {key}")
            counts[key] = int(row["count"])

    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path, help="Local CSV export of the authors' public sheet")
    args = parser.parse_args()
    try:
        actual, row_count, unclassified = count_export(args.export)
        expected = read_reference()
    except (OSError, KeyError, ValueError) as error:
        parser.exit(1, f"{error}\n")

    print(f"Export SHA-256 {hashlib.sha256(args.export.read_bytes()).hexdigest()}")
    print(f"{row_count} unique IDs, {row_count - unclassified} classified, {unclassified} unclassified")
    mismatches = [
        f"{' / '.join(key)}: reference={expected.get(key)} export={actual.get(key)}"
        for key in sorted(expected.keys() | actual.keys())
        if expected.get(key) != actual.get(key)
    ]
    if mismatches:
        parser.exit(1, "\n".join(mismatches) + "\n")

    print(f"All {len(expected)} reference counts match.")


if __name__ == "__main__":
    main()
