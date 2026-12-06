"""Agreement arithmetic, abstention handling and release join checks."""

import csv
import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "adjudicate_labels", ROOT / "scripts/detection_gap/adjudicate_labels.py"
)
labels = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(labels)


class AgreementTests(unittest.TestCase):
    def test_kappa_uses_each_raters_marginals(self):
        # Counts AA=3, AB=1, BA=2, BB=4. Chance agreement = .4*.5 + .6*.5.
        pairs = [("a", "a")] * 3 + [("a", "b")] + [("b", "a")] * 2 + [("b", "b")] * 4
        stats = labels.agreement(pairs, draws=100)
        self.assertEqual(stats["agreements"], 7)
        self.assertEqual(stats["chance_agreement"], 0.5)
        self.assertAlmostEqual(stats["kappa"], 0.4)
        self.assertEqual(stats, labels.agreement(pairs, draws=100))

    def test_constant_marginals_and_no_rows_are_undefined(self):
        for pairs in ([], [("one", "one")] * 5):
            stats = labels.agreement(pairs, draws=10)
            self.assertIsNone(stats["kappa"])
            self.assertIsNone(stats["bootstrap_percentile_95_ci"])
            self.assertEqual(stats["bootstrap_undefined"], 10)

    def test_percentile_interpolation(self):
        self.assertAlmostEqual(labels.percentile([0, 0.5, 1], 0.975), 0.975)

    def test_one_sided_abstention_excluded_from_mutual_cohort(self):
        def row(value):
            return dict.fromkeys(labels.AXES, value)
        a = {"1": row("x"), "2": row("y"), "3": row(labels.UNKNOWN), "4": row(labels.UNKNOWN)}
        b = {"1": row("x"), "2": row("y"), "3": row("x"), "4": row(labels.UNKNOWN)}
        summary = labels.agreement_summary(a, b, draws=20)
        for axis in labels.AXES:
            self.assertEqual(summary["all_cases"][axis]["n"], 4)
            self.assertEqual(summary["mutually_classifiable"][axis]["n"], 2)
            self.assertEqual(summary["unverified"][axis]["only_a_unverified"], 1)
            self.assertEqual(summary["unverified"][axis]["both_unverified"], 1)


class ReleaseTests(unittest.TestCase):
    def test_rejects_bad_joins(self):
        for rows in ([{"case_id": ""}], [{"case_id": "a"}] * 2):
            with self.assertRaises(ValueError):
                labels.by_id(rows, "fixture")
        with self.assertRaises(ValueError):
            labels.same_ids(["a", "b"], ["a", "c"], "fixture")

    def test_rejects_stale_or_incomplete_adjudication(self):
        a, b = [labels.read_table(ROOT, path) for path in labels.RATER_PATHS]
        decisions = labels.read_table(ROOT, labels.REVIEW_PATH)
        first = next(iter(decisions))
        current = decisions.pop(first)
        with self.assertRaisesRegex(ValueError, "missing"):
            labels.validate_review(a, b, decisions)
        decisions[first] = {**current, "rater_a_family": "stale"}
        with self.assertRaisesRegex(ValueError, "stale rater"):
            labels.validate_review(a, b, decisions)

    def test_release_schema_joins_and_counts(self):
        rows, summary = labels.rebuild(ROOT, draws=30)
        manifest = labels.read_table(ROOT, "data/cases_manifest.csv")
        self.assertEqual(len(rows), len({r["case_id"] for r in rows}))
        self.assertEqual(len(rows), 46)
        self.assertEqual(set(manifest), {r["case_id"] for r in rows})
        for row in rows:
            self.assertEqual(set(row), set(labels.META_FIELDS))
            self.assertTrue(all(row.values()))
            self.assertEqual(row["source"], manifest[row["case_id"]]["source"])
            self.assertEqual(row["patched_version_available"], manifest[row["case_id"]]["patched_available"])
        self.assertEqual(summary["review_counts"], {
            "categorical_disagreements": 6, "categorical_disagreements_resolved": 6,
            "confidence_only_disagreements": 4, "final_classified": 29, "final_unverified": 17,
        })
        for axis, agreements in zip(labels.AXES, (41, 45, 46)):
            self.assertEqual(summary["all_cases"][axis]["agreements"], agreements)
            self.assertEqual(summary["mutually_classifiable"][axis]["agreements"], agreements - 17)
            self.assertEqual(summary["unverified"][axis]["both_unverified"], 17)

    def test_versioned_outputs_match_rebuild(self):
        for path, content in labels.serialized_outputs(ROOT).items():
            self.assertEqual((ROOT / path).read_bytes(), content.encode("utf-8"), path)
        with (ROOT / labels.META_PATH).open(newline="", encoding="utf-8") as fd:
            self.assertEqual(tuple(csv.DictReader(fd).fieldnames), labels.META_FIELDS)


if __name__ == "__main__":
    unittest.main()
