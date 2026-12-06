"""Verify Phase 2 labels and agreement without opening analyzer results."""

import argparse
import csv
import hashlib
import json
import math
import random
import re
from collections import Counter
from pathlib import Path

import yaml

DIMENSIONS = ("family", "sok_category", "layer")
ABSTAIN = "UNVERIFIED"
SEED = 20261206
DRAWS = 10_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_cases(root, path):
    cases = {}
    with (root / path).open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            case_id = row["case_id"]
            require(
                case_id and case_id == case_id.strip(),
                f"{path}: invalid case ID",
            )
            require(case_id not in cases, f"{path}: duplicate {case_id}")
            cases[case_id] = row
    return cases


def read_yaml(root, filename):
    return yaml.safe_load(
        (root / "taxonomy" / filename).read_text(encoding="utf-8")
    )


def agreement(pairs):
    n = len(pairs)
    matches = sum(a == b for a, b in pairs)
    a_counts = Counter(a for a, _ in pairs)
    b_counts = Counter(b for _, b in pairs)
    marginal_products = sum(
        count * b_counts[label] for label, count in a_counts.items()
    )
    denominator = n * n - marginal_products
    kappa = (
        (n * matches - marginal_products) / denominator if denominator else None
    )
    return matches, matches / n, marginal_products / (n * n), kappa


def quantile(sorted_values, probability):
    position = probability * (len(sorted_values) - 1)
    lower = math.floor(position)
    upper = math.ceil(position)
    return sorted_values[lower] + (position - lower) * (
        sorted_values[upper] - sorted_values[lower]
    )


def summarize(pairs):
    rng = random.Random(SEED)
    defined = []
    for _ in range(DRAWS):
        sample = rng.choices(pairs, k=len(pairs))
        _, _, _, kappa = agreement(sample)
        if kappa is not None:
            defined.append(kappa)
    defined.sort()
    matches, observed, chance, kappa = agreement(pairs)
    return {
        "n": len(pairs),
        "agreements": matches,
        "disagreements": len(pairs) - matches,
        "observed_agreement": observed,
        "chance_agreement": chance,
        "kappa": kappa,
        "bootstrap_percentile_95_ci": [
            quantile(defined, p) for p in (0.025, 0.975)
        ],
        "bootstrap_defined": len(defined),
        "bootstrap_undefined": DRAWS - len(defined),
    }


def match_value(actual, expected, location):
    if isinstance(actual, float):
        require(
            math.isclose(actual, expected, rel_tol=0, abs_tol=1e-12),
            f"{location}: computed {actual}, recorded {expected}",
        )
    elif isinstance(actual, list):
        require(len(actual) == len(expected), f"{location}: unequal lengths")
        for index, (item, reference) in enumerate(
            zip(actual, expected, strict=True)
        ):
            match_value(item, reference, f"{location}[{index}]")
    elif isinstance(actual, dict):
        require(actual.keys() == expected.keys(), f"{location}: unequal keys")
        for key, value in actual.items():
            match_value(value, expected[key], f"{location}.{key}")
    else:
        require(
            actual == expected,
            f"{location}: computed {actual}, recorded {expected}",
        )


def check(root):
    a_path = "labels/rater_a_labels.csv"
    b_path = "labels/rater_b_labels.csv"
    index_path = "labels/primary_source_index.csv"
    review_path = "review/label_disagreements.csv"
    raters = [read_cases(root, path) for path in (a_path, b_path)]
    metadata = read_cases(root, "data/cases_meta.csv")
    manifest = read_cases(root, "data/cases_manifest.csv")
    provenance = read_cases(root, "data/case_provenance.csv")
    patches = read_cases(root, "data/patched_map.csv")
    source_index = read_cases(root, index_path)
    reviewed = read_cases(root, review_path)
    reference = json.loads(
        (root / "review/kappa_summary.json").read_text(encoding="utf-8")
    )
    input_paths = (a_path, b_path, index_path, review_path)
    match_value(
        {
            path: hashlib.sha256((root / path).read_bytes()).hexdigest()
            for path in input_paths
        },
        reference["input_sha256"],
        "input_sha256",
    )
    match_value("v5", reference["rater_version"], "rater_version")
    match_value(
        {
            "seed": SEED,
            "draws_per_estimate": DRAWS,
            "case_order": "case_id ascending",
            "method": "paired case-level percentile, linearly interpolated, defined draws only",
        },
        reference["bootstrap"],
        "bootstrap",
    )

    cases = sorted(metadata)
    require(len(cases) == 46, "expected 46 unique metadata cases")
    for joined in (*raters, manifest, provenance, patches, source_index):
        require(joined.keys() == metadata.keys(), "case-ID join mismatch")
    require(
        reviewed.keys() <= metadata.keys(),
        "unknown case in disagreement ledger",
    )

    sok = read_yaml(root, "sok_taxonomy.yaml")
    layers = {row["name"] for row in sok["layers"]}
    categories = {
        entry["name"]: entry["layer"] for entry in sok["vulnerability_types"]
    }
    families = read_yaml(root, "families.yaml")["families"]
    require(
        not read_yaml(root, "extensions.yaml")["extensions"],
        "unexpected taxonomy extension",
    )

    disagreement_fields = (*DIMENSIONS, "confidence")
    confidence_only, categorical, unverified, classified = (
        set(),
        set(),
        set(),
        set(),
    )
    for case in cases:
        a, b = [rows[case] for rows in raters]
        final = metadata[case]
        for entry in (a, b, final):
            if any(entry[key] == ABSTAIN for key in DIMENSIONS):
                require(
                    all(entry[key] == ABSTAIN for key in DIMENSIONS),
                    f"{case}: partial abstention",
                )
                require(
                    entry["label_source"] == ABSTAIN,
                    f"{case}: expected unverified label source",
                )
                confidence_key = (
                    "label_confidence" if entry is final else "confidence"
                )
                require(
                    entry[confidence_key] == ABSTAIN,
                    f"{case}: expected unverified confidence",
                )
                continue
            require(
                entry["layer"] in layers
                and categories.get(entry["sok_category"]) == entry["layer"],
                f"{case}: invalid SoK category/layer pair",
            )
            require(
                entry["family"] in families, f"{case}: invalid analyst family"
            )
            require(
                entry["label_source"] == "primary_source",
                f"{case}: unexpected label source",
            )
        if a["family"] == ABSTAIN or b["family"] == ABSTAIN:
            require(
                a["family"] == b["family"] == final["family"] == ABSTAIN,
                f"{case}: asymmetric or overridden abstention",
            )
            require(
                all(entry["notes"].strip() for entry in (a, b)),
                f"{case}: missing abstention reason",
            )
            unverified.add(case)
        else:
            require(
                final["family"] != ABSTAIN,
                f"{case}: classified case lost in adjudication",
            )
            classified.add(case)

        differences = {
            field for field in disagreement_fields if a[field] != b[field]
        }
        require(
            bool(differences) == (case in reviewed),
            f"{case}: disagreement coverage mismatch",
        )
        if differences == {"confidence"}:
            confidence_only.add(case)
        elif differences:
            categorical.add(case)
        if differences:
            decision = reviewed[case]
            require(
                set(decision["disagreement_fields"].split("|")) == differences,
                f"{case}: disagreed fields mismatch",
            )
            for field in disagreement_fields:
                for name, row in (("a", a), ("b", b)):
                    require(
                        decision[f"rater_{name}_{field}"] == row[field],
                        f"{case}: ledger misstates rater {name}'s {field}",
                    )
            for field in DIMENSIONS:
                require(
                    final[field] == decision[f"final_{field}"],
                    f"{case}: final {field} mismatch",
                )
            require(
                final["label_confidence"] == decision["label_confidence"],
                f"{case}: final confidence mismatch",
            )
            require(
                decision["primary_evidence"] and decision["adjudication_basis"],
                f"{case}: undocumented adjudication",
            )
            require(
                decision["primary_evidence"] in final["adjudication_basis"],
                f"{case}: final metadata omits the adjudication citation",
            )
        else:
            for field in DIMENSIONS:
                require(
                    final[field] == a[field],
                    f"{case}: consensus {field} changed",
                )
            require(
                final["label_confidence"] == a["confidence"],
                f"{case}: consensus confidence changed",
            )

        origin, patch = provenance[case], patches[case]
        require(
            final["source"] == origin["source"] == manifest[case]["source"],
            f"{case}: source changed",
        )
        require(
            origin["provenance_evidence"].strip()
            and final["provenance_evidence"].startswith(
                origin["provenance_evidence"]
            ),
            f"{case}: provenance evidence missing or changed",
        )
        flag = patch["patched_available"]
        require(
            flag
            == final["patched_version_available"]
            == manifest[case]["patched_available"]
            and flag in {"yes", "no"},
            f"{case}: candidate fix flags disagree",
        )
        require(
            patch["evidence"].strip(), f"{case}: missing candidate-fix evidence"
        )
        if flag == "yes":
            require(
                re.fullmatch(
                    r"https://github\.com/[^/]+/[^/]+/(commit/[0-9a-f]{7,40}|pull/\d+)",
                    patch["fix_ref"],
                ),
                f"{case}: no commit or pull request reference",
            )
        else:
            require(
                not patch["fix_ref"].strip(),
                f"{case}: negative candidate flag carries a reference",
            )

    source_counts = Counter(row["source"] for row in provenance.values())
    require(
        source_counts == {"zkbugs": 30, "manual": 16},
        "the source split changed",
    )
    require(
        (
            len(categorical),
            len(confidence_only),
            len(classified),
            len(unverified),
        )
        == (6, 4, 29, 17),
        "dispute, classification or abstention counts changed",
    )
    match_value(
        {
            "categorical_disagreements": len(categorical),
            "categorical_disagreements_resolved": len(categorical),
            "confidence_only_disagreements": len(confidence_only),
            "final_classified": len(classified),
            "final_unverified": len(unverified),
        },
        reference["review_counts"],
        "review_counts",
    )
    cohorts = {"all_cases": cases, "mutually_classifiable": sorted(classified)}
    for field in DIMENSIONS:
        match_value(
            {
                "both_unverified": len(unverified),
                "only_a_unverified": 0,
                "only_b_unverified": 0,
                "both_classified": len(classified),
                "both_unverified_fraction_all": len(unverified) / len(cases),
            },
            reference["unverified"][field],
            f"unverified.{field}",
        )
    for cohort, ids in cohorts.items():
        for field in DIMENSIONS:
            pairs = [
                (raters[0][case][field], raters[1][case][field]) for case in ids
            ]
            estimate = summarize(pairs)
            match_value(estimate, reference[cohort][field], f"{cohort}.{field}")
            low, high = estimate["bootstrap_percentile_95_ci"]
            print(
                f"{cohort:22} {field:12} κ={estimate['kappa']:.9f} "
                f"CI=[{low:.9f}, {high:.9f}], undefined={estimate['bootstrap_undefined']}"
            )
    patch_counts = Counter(row["patched_available"] for row in patches.values())
    print(
        f"46 joined case IDs, {len(categorical)} resolved categorical disagreements, "
        f"{len(unverified)} shared abstentions, 30 zkbugs / 16 manual, "
        f"{patch_counts['yes']} candidate fix references / {patch_counts['no']} without."
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    args = parser.parse_args()
    try:
        check(args.root)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Phase 2 check failed: {error}\n")


if __name__ == "__main__":
    main()
