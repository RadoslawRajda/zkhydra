"""Rebuild v5 label metadata and paired-rater agreement from the screened inputs."""

import argparse
import csv
import hashlib
import io
import json
import random
import tomllib
from collections import Counter
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
UNKNOWN = "UNVERIFIED"
AXES = ("family", "sok_category", "layer")
REVIEW_FIELDS = (*AXES, "confidence")
SEED = 20261206
DRAWS = 10_000
META_FIELDS = (
    "case_id", "source", "provenance_evidence", "dsl", "project", "layer",
    "sok_category", "family", "impact", "root_cause_summary", "disclosure_date",
    "funds_at_risk", "patched_version_available", "label_source", "label_confidence",
    "label_rationale", "adjudication_basis",
)
RATER_PATHS = ("labels/rater_a_labels.csv", "labels/rater_b_labels.csv")
INDEX_PATH = "labels/primary_source_index.csv"
REVIEW_PATH = "review/label_disagreements.csv"
META_PATH = "data/cases_meta.csv"
SUMMARY_PATH = "review/kappa_summary.json"


def by_id(rows, source, key="case_id"):
    result = {}
    for row in rows:
        case_id = row[key]
        if not case_id or case_id in result:
            raise ValueError(f"{source}: duplicate or empty {key} {case_id!r}")
        result[case_id] = row
    return result


def read_table(root, path):
    with (root / path).open(encoding="utf-8", newline="") as stream:
        return by_id(csv.DictReader(stream), path)


def same_ids(expected, actual, source):
    missing = set(expected) - set(actual)
    extra = set(actual) - set(expected)
    if missing or extra:
        raise ValueError(f"{source}: missing {sorted(missing)}, extra {sorted(extra)}")


def observed_expected(pairs):
    n = len(pairs)
    left = Counter(a for a, _ in pairs)
    right = Counter(b for _, b in pairs)
    same = sum(a == b for a, b in pairs)
    chance = sum(count * right[value] for value, count in left.items())
    # Integer arithmetic distinguishes exact degeneracy from rounding near one.
    denom = n * n - chance
    kappa = (n * same - chance) / denom if denom else None
    return same, chance, kappa


def percentile(ordered, fraction):
    pos = fraction * (len(ordered) - 1)
    lower = int(pos)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (pos - lower) * (ordered[upper] - ordered[lower])


def agreement(pairs, draws=DRAWS):
    n = len(pairs)
    same, chance, kappa = observed_expected(pairs)
    rng = random.Random(SEED)
    values = []
    for _ in range(draws):
        sample = rng.choices(pairs, k=n)
        estimate = observed_expected(sample)[2]
        if estimate is not None:
            values.append(estimate)
    values.sort()
    limits = [percentile(values, q) for q in (0.025, 0.975)] if values else None
    return {
        "n": n, "agreements": same, "disagreements": n - same,
        "observed_agreement": same / n if n else None,
        "chance_agreement": chance / (n * n) if n else None,
        "kappa": kappa, "bootstrap_percentile_95_ci": limits,
        "bootstrap_defined": len(values), "bootstrap_undefined": draws - len(values),
    }


def agreement_summary(a, b, draws=DRAWS):
    ids = sorted(a)
    same_ids(ids, b, "rater B")
    classifiable = [k for k in ids if all(r[k][x] != UNKNOWN for r in (a, b) for x in AXES)]
    summary = {}
    abstentions = {}
    for scope, cohort in (("all_cases", ids), ("mutually_classifiable", classifiable)):
        summary[scope] = {axis: agreement([(a[k][axis], b[k][axis]) for k in cohort], draws)
                          for axis in AXES}
    for axis in AXES:
        counts = Counter((a[k][axis] == UNKNOWN, b[k][axis] == UNKNOWN) for k in ids)
        both, only_a, only_b = counts[True, True], counts[True, False], counts[False, True]
        abstentions[axis] = {
            "both_unverified": both, "only_a_unverified": only_a, "only_b_unverified": only_b,
            "both_classified": counts[False, False],
            "both_unverified_fraction_all": both / len(ids) if ids else None,
        }
    return {
        "rater_version": "v5", "bootstrap": {
            "method": "paired case-level percentile, linearly interpolated, defined draws only",
            "seed": SEED, "draws_per_estimate": draws, "case_order": "case_id ascending",
        },
        "unverified": abstentions, **summary,
    }


def validate_label(labels, category_layers, families, case_id):
    family, category, layer = (labels[x] for x in AXES)
    if all(value == UNKNOWN for value in (family, category, layer)):
        if labels["confidence"] != UNKNOWN:
            raise ValueError(f"{case_id}: confidence on a fully unverified label")
        return
    if family not in families or category_layers.get(category) != layer:
        raise ValueError(f"{case_id}: invalid taxonomy combination {family}, {category}, {layer}")
    if labels["confidence"] not in {"low", "medium", "high"}:
        raise ValueError(f"{case_id}: invalid confidence")


def validate_review(a, b, decisions):
    differences = {k: [x for x in REVIEW_FIELDS if a[k][x] != b[k][x]] for k in a}
    same_ids([k for k, diff in differences.items() if diff], decisions, REVIEW_PATH)
    for k, row in decisions.items():
        if row["disagreement_fields"].split("|") != differences[k]:
            raise ValueError(f"{k}: review fields differ from rater files")
        for rater, label in (("a", a[k]), ("b", b[k])):
            if any(row[f"rater_{rater}_{x}"] != label[x] for x in REVIEW_FIELDS):
                raise ValueError(f"{k}: stale rater {rater} values in review")
        if not row["adjudication_basis"].strip() or not row["primary_evidence"].strip():
            raise ValueError(f"{k}: missing adjudication evidence")
    return differences


def metadata_row(k, b, decision, index, manifest, provenance, patch):
    labels = {x: decision[f"final_{x}"] if decision else b[x] for x in AXES}
    classified = labels["family"] != UNKNOWN
    if classified:
        evidence = decision["primary_evidence"] if decision else b["evidence_refs"]
        if not evidence.startswith("https://"):
            raise ValueError(f"{k}: missing primary finding citation")
        basis = decision["adjudication_basis"] if decision else "Both v5 raters assign the same categorical labels and confidence."
        basis += f" Primary finding: {evidence}."
        provenance_note = "The cited auditor or project finding documents a historical issue."
    else:
        evidence = index["source_code_url"] or f"{INDEX_PATH}, row {k}"
        basis = f"Both v5 raters abstained. {b['notes']} Screened evidence: {evidence}."
        provenance_note = "Historical mechanism and independent authorship are UNVERIFIED."
    if provenance["source"] == "manual" and classified:
        provenance_note += " Independent authorship of the local case is UNVERIFIED."

    disclosure = UNKNOWN
    if k == "openzeppelin_non_determinism_of_some_inputs":
        disclosure = "2025-05-15"
        basis += " Disclosure date is the publication date on the cited OpenZeppelin audit."
    else:
        basis += " The screened evidence does not establish a day of public disclosure."
    basis += " The screened evidence supplies no verified case-specific monetary exposure."

    return {
        "case_id": k, "source": provenance["source"],
        "provenance_evidence": f"{provenance['provenance_evidence']} {provenance_note}",
        "dsl": manifest["dsl"], "project": manifest["project"], **labels,
        "impact": b["impact"] if classified else UNKNOWN,
        "root_cause_summary": b["root_cause_summary"] if classified else UNKNOWN,
        "disclosure_date": disclosure, "funds_at_risk": UNKNOWN,
        "patched_version_available": patch["patched_available"],
        "label_source": "primary_source" if classified else UNKNOWN,
        "label_confidence": decision["label_confidence"] if decision else b["confidence"],
        "label_rationale": b["label_rationale"] if classified else b["notes"],
        "adjudication_basis": basis,
    }


def rebuild(root, draws=DRAWS):
    a, b = [read_table(root, path) for path in RATER_PATHS]
    manifest = read_table(root, "data/cases_manifest.csv")
    provenance = read_table(root, "data/case_provenance.csv")
    patches = read_table(root, "data/patched_map.csv")
    index = read_table(root, INDEX_PATH)
    decisions = read_table(root, REVIEW_PATH)
    with (root / "corpora/circom-security/manifest.toml").open("rb") as stream:
        corpus = by_id(tomllib.load(stream)["cases"], "corpus manifest", "name")
    if len(manifest) != 46:
        raise ValueError("the v5 release requires exactly 46 manifest cases")
    for name, table in (("corpus", corpus), ("rater A", a), ("rater B", b),
                        ("provenance", provenance), ("patches", patches), ("index", index)):
        same_ids(manifest, table, name)
    diff = validate_review(a, b, decisions)
    taxonomy = yaml.safe_load((root / "taxonomy/sok_taxonomy.yaml").read_text())
    category_layers = {x["name"]: x["layer"] for x in taxonomy["vulnerability_types"]}
    families = yaml.safe_load((root / "taxonomy/families.yaml").read_text())["families"]
    rows = []
    for k, m in manifest.items():
        p = patches[k]
        if (m["project"] != corpus[k]["repo"] or m["source"] != provenance[k]["source"]
                or m["patched_available"] != p["patched_available"]
                or p["patched_available"] not in {"yes", "no"}
                or (p["patched_available"] == "yes") != bool(p["fix_ref"])):
            raise ValueError(f"{k}: inconsistent project, source or candidate fix reference")
        row = metadata_row(k, b[k], decisions.get(k), index[k], m, provenance[k], p)
        for label in (a[k], b[k], {**row, "confidence": row["label_confidence"]}):
            validate_label(label, category_layers, families, k)
        rows.append(row)
    summary = agreement_summary(a, b, draws)
    summary["review_counts"] = {
        "categorical_disagreements": sum(any(x in AXES for x in d) for d in diff.values()),
        "categorical_disagreements_resolved": sum(
            any(x in AXES for x in diff[r["case_id"]]) and r["family"] != UNKNOWN for r in rows),
        "confidence_only_disagreements": sum(d == ["confidence"] for d in diff.values()),
        "final_classified": sum(r["family"] != UNKNOWN for r in rows),
        "final_unverified": sum(r["family"] == UNKNOWN for r in rows),
    }
    summary["input_sha256"] = {p: hashlib.sha256((root / p).read_bytes()).hexdigest()
                               for p in (*RATER_PATHS, INDEX_PATH, REVIEW_PATH)}
    return rows, summary


def serialized_outputs(root):
    rows, summary = rebuild(root)
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=META_FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return {META_PATH: stream.getvalue(), SUMMARY_PATH: json.dumps(summary, indent=2) + "\n"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the committed outputs byte for byte")
    args = parser.parse_args()
    outputs = serialized_outputs(ROOT)
    for path, content in outputs.items():
        target = ROOT / path
        if args.check:
            if not target.is_file() or target.read_bytes() != content.encode("utf-8"):
                parser.exit(1, f"Stale or missing output: {path}\n")
        else:
            target.write_bytes(content.encode("utf-8"))


if __name__ == "__main__":
    main()
