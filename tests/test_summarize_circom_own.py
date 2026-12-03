"""The 16-case report must not turn a partial benchmark into 96 results."""

import json
import hashlib
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts.summarize_circom_own import main


class OwnSummaryTests(unittest.TestCase):
    def test_requires_all_cases_and_tools_before_reporting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = root / "manifest.toml"
            run = root / "run"
            run.mkdir()
            names = [f"own-{index:02d}" for index in range(16)]
            manifest.write_text(
                "\n".join(
                    f'''[[cases]]
name = "{name}"
repo = "https://example.invalid/{name}.git"
commit = "{'a' * 40}"
[cases.direct]
target_id = "target-{index + 1:03d}"
entrypoint = "local:cases/{name}/direct.circom"
'''
                    for index, name in enumerate(names)
                )
            )
            targets = [
                {
                    "case": name,
                    "precompile": "compiled",
                    "compiler": {"version": "2.1.6", "prime": "bn128", "flags": ["--r1cs"]},
                    "tools": {
                        tool: {
                            "status": "success",
                            "outcome": "completed_without_findings",
                            "findings_count": 0,
                        }
                        for tool in (
                            "circomspect", "circom_civer", "conscs", "picus",
                            "ecneproject", "zkfuzz",
                        )
                    },
                }
                for name in names
            ]
            summary = {
                "mode": "direct", "processed": 16, "errors": 0,
                "runtime_circom": "circom compiler 2.2.3", "targets": targets,
                "run": {
                    "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                    "image_id": "sha256:test-image",
                    "jobs": 2,
                    "timeout_seconds": 600,
                },
            }
            summary_path = run / "summary.json"
            summary_path.write_text(json.dumps({**summary, "processed": 15}))
            argv = ["summarize", "--run", str(run), "--manifest", str(manifest)]
            with patch("sys.argv", argv), self.assertRaisesRegex(SystemExit, "incomplete"):
                main()
            self.assertFalse((run / "own_analysis").exists())

            summary_path.write_text(json.dumps(summary))
            with patch("sys.argv", argv), redirect_stdout(io.StringIO()):
                main()
            cells = json.loads((run / "own_analysis/cells.json").read_text())
            self.assertEqual(len(cells), 96)
            self.assertTrue(all(row["runtime_circom"] == "circom compiler 2.2.3" for row in cells))

            historical = root / "historical"
            historical.mkdir()
            (historical / "summary.json").write_text(json.dumps(summary))
            for directory in (run, historical):
                scratch = directory / names[0] / "direct/scratch"
                scratch.mkdir(parents=True)
                (scratch / "circuit.r1cs").write_bytes(b"same r1cs")
                (scratch / "circuit.sym").write_bytes(b"same sym")
            with patch("sys.argv", argv + ["--historical", str(historical)]), redirect_stdout(io.StringIO()):
                main()
            cells = json.loads((run / "own_analysis/cells.json").read_text())
            first = [row for row in cells if row["case"] == names[0]]
            self.assertTrue(all(row["artifact_equal"] is True for row in first))
            report = json.loads((run / "own_analysis/summary.json").read_text())
            self.assertEqual(report["historical_artifacts"]["identical"], 1)
            self.assertEqual(report["historical_artifacts"]["artifact_missing"], 15)
            self.assertEqual(report["run"]["image_id"], "sha256:test-image")

            old_summary = json.loads((historical / "summary.json").read_text())
            old_summary["targets"][0]["compiler"]["version"] = "2.2.3"
            (historical / "summary.json").write_text(json.dumps(old_summary))
            with patch("sys.argv", argv + ["--historical", str(historical)]), redirect_stdout(io.StringIO()):
                main()
            cells = json.loads((run / "own_analysis/cells.json").read_text())
            first = [row for row in cells if row["case"] == names[0]]
            self.assertTrue(all(row["artifact_equal"] is None for row in first))
            self.assertTrue(all(row["artifact_comparison"] == "compiler_profile_differs" for row in first))

            manifest.write_text(manifest.read_text() + "\n# changed after run\n")
            with patch("sys.argv", argv), self.assertRaisesRegex(SystemExit, "manifest hash"):
                main()


if __name__ == "__main__":
    unittest.main()
