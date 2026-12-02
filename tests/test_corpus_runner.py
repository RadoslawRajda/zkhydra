"""Regressions for preserving usable benchmark results after tool failures."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zkhydra.core import execute_tools
from zkhydra.corpus.run import _process_target
from zkhydra.tools.base import Input, ToolResult, ToolStatus


class _BrokenTool:
    def execute(self, *_args):
        raise RuntimeError("parser crashed")


class _WorkingTool:
    def execute(self, *_args):
        return object()

    def process_output(self, _output):
        return ToolResult(
            status=ToolStatus.SUCCESS,
            message="done",
            execution_time=0.1,
        )


class CorpusRunnerTests(unittest.TestCase):
    def test_adapter_exception_preserves_other_tool_result(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            result = execute_tools(
                {"broken": _BrokenTool(), "working": _WorkingTool()},
                Input(circuit_dir=temp, circuit_file=f"{temp}/circuit.circom"),
                output,
                1,
            )
            self.assertEqual(result["broken"].status, ToolStatus.FAILED)
            self.assertEqual(result["working"].status, ToolStatus.SUCCESS)
            self.assertIn("parser crashed", (output / "broken/raw.txt").read_text())

    def test_failed_shared_compile_does_not_recompile_in_artifact_tools(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            unit = {
                "case": "example",
                "mode": "direct",
                "bug_name": "example/direct",
                "target_id": "target-001",
                "input": Input(circuit_dir=temp, circuit_file=f"{temp}/circuit.circom"),
                "compiler": {"version": "2.2.3", "flags": ["--r1cs"]},
                "source": {},
            }
            source_result = ToolResult(
                status=ToolStatus.SUCCESS,
                message="done",
                execution_time=0.1,
            )

            def fake_execute(registry, _input, _directory, _timeout):
                self.assertEqual(list(registry), ["circomspect"])
                return {"circomspect": source_result}

            with (
                patch("zkhydra.corpus.run.precompile_circuit", return_value=None),
                patch("zkhydra.corpus.run.resolve_tools", side_effect=lambda names: {names[0]: object()}),
                patch("zkhydra.corpus.run.execute_tools", side_effect=fake_execute),
            ):
                row = _process_target(
                    unit,
                    tools=["circomspect", "picus", "ecneproject", "conscs"],
                    timeout=1,
                    output=output,
                    log_level="INFO",
                    in_worker=False,
                )
            self.assertEqual(row["precompile"], "failed")
            self.assertEqual(row["tools"]["circomspect"]["outcome"], "completed_without_findings")
            for name in ("picus", "ecneproject", "conscs"):
                self.assertEqual(row["tools"][name]["outcome"], "input_error")
                self.assertEqual(row["tools"][name]["findings_count"], 0)
            saved = json.loads((output / "example/direct/target.json").read_text())
            self.assertEqual(saved["tools"]["picus"]["outcome"], "input_error")


if __name__ == "__main__":
    unittest.main()
