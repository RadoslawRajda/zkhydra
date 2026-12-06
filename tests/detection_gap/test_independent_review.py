import csv
import hashlib
import json
import random
import tempfile
import unittest
from pathlib import Path

from scripts.detection_gap.independent_review import (
    KEY, ROOT, SAMPLE_SHA256, check_evidence, check_judgment, key, read_rows,
    sample_keys,
)


class IndependentSampleTests(unittest.TestCase):
    def test_draw_survives_queue_reordering(self):
        queue = read_rows(ROOT / "review/review_queue.csv")
        random.Random(12).shuffle(queue)
        path = ROOT / "review/independent_sample.csv"
        expected = list(map(key, read_rows(path, KEY)))
        self.assertEqual(len(set(expected)), 83)
        self.assertEqual(sample_keys(queue), expected)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), SAMPLE_SHA256)

    def test_duplicate_queue_key_is_rejected(self):
        queue = read_rows(ROOT / "review/review_queue.csv")
        queue[-1] = queue[0]
        with self.assertRaisesRegex(ValueError, "unique"):
            sample_keys(queue)

    def test_bad_csv_schema_and_malformed_records(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.csv"
            with path.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(("case", *KEY[1:]))
            with self.assertRaisesRegex(ValueError, "header"):
                read_rows(path, KEY)
            path.write_text(",".join(KEY) + "\nonly_one_column\n")
            with self.assertRaisesRegex(ValueError, "malformed"):
                read_rows(path, KEY)


class IndependentDecisionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        folder = Path("data/raw/output/run/case/direct")
        (self.root / folder / "conscs").mkdir(parents=True)
        self.raw = folder / "conscs/raw.txt"
        self.target = folder / "target.json"
        (self.root / self.raw).write_text("first line\n** result: UNDER\n")
        (self.root / self.target).write_text(json.dumps({
            "case": "case", "mode": "direct", "source": {"entrypoint": "project:test.circom"}
        }))
        self.row = {
            "case_id": "case", "mode": "direct", "tool": "conscs",
            "raw_findings_path": str(self.raw), "target_path": str(self.target),
            "entrypoint": "project:test.circom", "entrypoint_source": "https://example.test/code",
            "case_evidence": "data/cases_meta.csv#case_id=case",
            "source_index": "labels/primary_source_index.csv#case_id=case",
            "indexed_source": "", "component_source": "", "corroborating_native_path": "",
            "native_marker": "** result:", "native_line": "2",
            "native_observation": "Native verdict.", "adjudicated_outcome": "",
            "strict_match": "", "loose_match": "", "confidence": "low",
            "review_reason": "No established focal obligation.", "review_status": "unresolved",
        }
        self.queued = {"raw_findings_path": str(self.raw), "provenance": str(self.target)}

    def validate_evidence(self):
        check_evidence(
            self.root, self.row, self.queued, {"family": "UNVERIFIED"},
            {"direct_primary_url": "", "source_code_url": ""},
        )

    def test_marker_and_path_attached_to_the_correct_target(self):
        self.validate_evidence()
        self.row["native_line"] = "1"
        with self.assertRaisesRegex(ValueError, "marker"):
            self.validate_evidence()
        self.row["native_line"] = "2"
        self.row["entrypoint"] = "project:other.circom"
        with self.assertRaisesRegex(ValueError, "target provenance"):
            self.validate_evidence()

    def test_traversal_and_missing_paths_rejected(self):
        self.row["corroborating_native_path"] = "data/raw/output/../../outside.csv"
        with self.assertRaisesRegex(ValueError, "outside"):
            self.validate_evidence()
        self.row["corroborating_native_path"] = "data/raw/output/missing/raw.txt"
        with self.assertRaisesRegex(ValueError, "Missing"):
            self.validate_evidence()

    def test_unresolved_reason_and_inclusive_thresholds(self):
        check_judgment(self.row)
        self.row["review_reason"] = " "
        with self.assertRaisesRegex(ValueError, "review_reason"):
            check_judgment(self.row)
        self.row.update(review_reason="Named proxy.", adjudicated_outcome="detected_loose",
                        strict_match="no", loose_match="yes", review_status="adjudicated")
        check_judgment(self.row)
        self.row["adjudicated_outcome"] = "detected_strict"
        with self.assertRaisesRegex(ValueError, "Thresholds"):
            check_judgment(self.row)
        self.row["strict_match"] = "yes"
        check_judgment(self.row)
        with self.assertRaisesRegex(ValueError, "Unverified"):
            self.validate_evidence()
