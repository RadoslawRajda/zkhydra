"""Regressions for preserving usable benchmark results after tool failures."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zkhydra.core import execute_tools, precompile_circuit
from zkhydra.corpus.run import _process_target, _tool_row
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


class _ChdirBrokenTool:
    def __init__(self, directory):
        self.directory = directory

    def execute(self, *_args):
        os.chdir(self.directory)
        raise RuntimeError("failed after chdir")


class CorpusRunnerTests(unittest.TestCase):
    def test_precompile_records_actual_command_at_info(self):
        with tempfile.TemporaryDirectory() as temp:
            scratch = Path(temp) / "scratch"
            circuit = Path(temp) / "circuit.circom"
            circuit.write_text("pragma circom 2.1.6;\n")
            with patch("zkhydra.core.subprocess.run", return_value=subprocess.CompletedProcess(
                ["circom"], 1, "", "compile error"
            )):
                self.assertIsNone(precompile_circuit(
                    Input(circuit_dir=temp, circuit_file=str(circuit)), scratch, 17,
                    compiler_flags=("--r1cs", "--sym"),
                ))
            record = json.loads((scratch / "compile.json").read_text())
            self.assertEqual(record["command"][:4], ["circom", str(circuit), "--r1cs", "--sym"])
            self.assertEqual(record["status"], "failed")
            self.assertEqual(record["return_code"], 1)

    def test_outcome_keeps_partial_and_indeterminate_results_distinct(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "raw.txt"

            def result(status, count=0):
                return ToolResult(
                    status=status,
                    message="",
                    execution_time=0.1,
                    findings_count=count,
                    raw_output_file=str(raw),
                )

            raw.write_text("Number of timeout components (weak-safety): 1\n")
            self.assertEqual(
                _tool_row(result(ToolStatus.SUCCESS, 1))["outcome"],
                "partial_with_findings",
            )
            raw.write_text("Number of timeout components (weak-safety): 0\n")
            self.assertEqual(
                _tool_row(result(ToolStatus.SUCCESS, 1))["outcome"],
                "completed_with_findings",
            )
            raw.write_text("Cannot determine whether the circuit is properly constrained\n")
            self.assertEqual(
                _tool_row(result(ToolStatus.FAILED))["outcome"],
                "indeterminate",
            )
            raw.write_text("error[P1000]: failed to open file\n")
            self.assertEqual(
                _tool_row(result(ToolStatus.SUCCESS))["outcome"],
                "diagnostic_only",
            )
            self.assertEqual(
                _tool_row(result(ToolStatus.FAILED), precompiled=True)["outcome"],
                "input_error",
            )
            raw.write_text("error[P1000]: Unrecognized token `p` found.\n")
            self.assertEqual(
                _tool_row(result(ToolStatus.FAILED), precompiled=True)["outcome"],
                "unsupported_profile",
            )
            raw.write_text("error[P1012]: illegal expression\n")
            self.assertEqual(
                _tool_row(result(ToolStatus.FAILED), precompiled=True)["outcome"],
                "unsupported_profile",
            )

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

    def test_adapter_exception_writes_log_after_chdir_with_relative_output(self):
        start = Path.cwd()
        with tempfile.TemporaryDirectory(dir=start) as temp:
            changed_dir = Path(temp) / "elsewhere"
            changed_dir.mkdir()
            output = Path(temp).relative_to(start) / "results"
            result = execute_tools(
                {"broken": _ChdirBrokenTool(changed_dir), "working": _WorkingTool()},
                Input(circuit_dir=temp, circuit_file=f"{temp}/circuit.circom"),
                output,
                1,
            )
            self.assertEqual(Path.cwd(), start)
            self.assertEqual(result["broken"].status, ToolStatus.FAILED)
            self.assertEqual(result["working"].status, ToolStatus.SUCCESS)
            self.assertIn(
                "failed after chdir", (output / "broken/raw.txt").read_text()
            )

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
