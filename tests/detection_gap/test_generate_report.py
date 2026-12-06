"""Checks for numeric report provenance and stale-input rejection."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "generate_report", ROOT / "scripts/detection_gap/generate_report.py"
)
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)


class ReportTests(unittest.TestCase):
    def test_numeric_and_table_formatters(self):
        self.assertEqual(report.pct("0.125"), "12,5%")
        self.assertEqual(report.interval(0.1, 0.9), "10,0%–90,0%")
        self.assertEqual(report.kappa_interval(0.541125, 0.947935), "0,541–0,948")
        self.assertEqual(report.md_table(["a", "b"], [["x|y", "z"]]),
                         "| a | b |\n| --- | --- |\n| x\\|y | z |\n")

    def _minimal_root(self, temporary):
        root = Path(temporary)
        paths = (
            "data/cases_meta.csv", "data/cases_manifest.csv", "data/patched_map.csv",
            "results/runs_final.csv", "results/operability/endpoints.json",
            "review/kappa_summary.json", "review/independent_sample.csv",
            "review/independent_adjudication.csv", "review/adjudication_log.csv",
            "review/disagreement_resolution.csv",
            "hypotheses/hypotheses.yaml",
            "data/sok_population.csv",
        )
        for name in paths:
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(ROOT / name)
        science = json.loads((ROOT / "results/scientific/endpoints.json").read_text())
        science["baseline"]["runs_final_sha256"] = report.sha256(root / "results/runs_final.csv")
        science["P8"]["finalization"] = "joined_runs_final"
        science_path = root / "science.json"
        science_path.write_text(json.dumps(science))
        return root, science_path

    def test_stale_scientific_join_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, science = self._minimal_root(temporary)
            analysis = root / "analysis"
            analysis.mkdir()
            (analysis / "prediction_endpoints.csv").write_text(
                "id,status\n" + "".join(f"P{i}_fixture,inconclusive\n" for i in range(1, 9))
            )
            good = report.validate_inputs(root, analysis, science)
            self.assertEqual(len(good["runs"]), 1104)
            contents = json.loads(science.read_text())
            contents["baseline"]["runs_final_sha256"] = "0" * 64
            science.write_text(json.dumps(contents))
            with self.assertRaisesRegex(ValueError, "stale"):
                report.validate_inputs(root, analysis, science)

    def test_report_regenerates_from_final_tables(self):
        analysis = ROOT / "results/phase5"
        science = ROOT / "results/scientific/endpoints.json"
        if not (analysis / "sok_extrapolation.csv").is_file():
            self.skipTest("Final Phase 5 tables are not merged yet")
        if "runs_final_sha256" not in json.loads(science.read_text())["baseline"]:
            self.skipTest("Final scientific join is not merged yet")
        inputs = report.validate_inputs(ROOT, analysis, science)
        content = report.render(inputs)
        self.assertIn("# Luka detekcji", content)
        self.assertIn(inputs["runs_hash"], content)
        self.assertIn("nie estymator częstości w populacji", content)
        self.assertEqual((ROOT / "REPORT.md").read_bytes(), content.encode())

    def test_published_phase5_tables_are_current(self):
        analysis = ROOT / "results/phase5"
        if not (analysis / "sok_extrapolation.csv").is_file():
            self.skipTest("Final Phase 5 tables are not merged yet")
        report.verify_analysis(ROOT, analysis)


if __name__ == "__main__":
    unittest.main()
