"""Parser diagnostics are not security findings."""

import tempfile
import unittest
from pathlib import Path

from zkhydra.tools.base import AnalysisStatus, Input, OutputStatus, ToolOutput
from zkhydra.tools.circomspect import Circomspect


class CircomspectParserTests(unittest.TestCase):
    def test_scratch_preserves_wrapper_sibling_includes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            wrapper_dir = root / "wrapper"
            wrapper_dir.mkdir()
            wrapper = wrapper_dir / "circuit.circom"
            dependency = wrapper_dir / "binary-merkle-root.circom"
            wrapper.write_text('include "./binary-merkle-root.circom";\n')
            dependency.write_text("template Merkle() {}\n")
            library = root / "library"
            library.mkdir()
            scratch = root / "scratch"
            scratch.mkdir()
            tool = Circomspect.__new__(Circomspect)
            inp = Input(
                circuit_dir=str(wrapper_dir),
                circuit_file=str(wrapper),
                codebase=str(library),
                link_flags=["-l", str(library)],
            )
            prepared = tool._prepare_circuit_for_circomspect(inp, wrapper, scratch)
            self.assertEqual(prepared, scratch.resolve() / "src/a/b/c/d/e/circuit.circom")
            self.assertEqual(
                (prepared.parent / dependency.name).read_bytes(),
                dependency.read_bytes(),
            )

    def test_include_falls_through_colliding_link_root_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            wrapper = root / "wrapper.circom"
            wrapper.write_text('include "circuits/comparators.circom";\n')
            first = root / "first/circuits"
            second = root / "second/circuits"
            first.mkdir(parents=True)
            second.mkdir(parents=True)
            (first / "unrelated.circom").write_text("template Unrelated() {}\n")
            (second / "comparators.circom").write_text(
                'include "../utils/bits.circom";\n'
                "template Comparator() {}\n"
            )
            (root / "second/utils").mkdir()
            (root / "second/utils/bits.circom").write_text(
                "template Bits() {}\n"
            )
            inp = Input(
                circuit_dir=str(root), circuit_file=str(wrapper),
                link_flags=["-l", str(first.parent), "-l", str(second.parent)],
            )
            scratch = root / "scratch"
            scratch.mkdir()
            tool = Circomspect.__new__(Circomspect)
            prepared = tool._prepare_circuit_for_circomspect(inp, wrapper, scratch)
            self.assertIn(
                "template Comparator",
                (prepared.parent / "circuits/comparators.circom").read_text(),
            )
            self.assertIn(
                "template Bits",
                (prepared.parent / "utils/bits.circom").read_text(),
            )

    def test_parser_error_is_not_a_finding(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "raw.txt"
            raw.write_text(
                'error[P1000]: Could not open include\n'
                '  /tmp/circuit.circom:4:2\n',
                encoding="utf-8",
            )
            tool = Circomspect.__new__(Circomspect)
            parsed = tool._helper_parse_output(raw)
            status, findings = tool._helper_generate_uniform_results(
                parsed,
                ToolOutput(
                    status=OutputStatus.SUCCESS,
                    stdout="",
                    stderr="",
                    return_code=1,
                    msg=raw.read_text(),
                ),
            )
            self.assertEqual(parsed.status, "error")
            self.assertEqual(status, AnalysisStatus.ERROR)
            self.assertEqual(findings, [])
            self.assertEqual(parsed.issues[0].code, "P1000")


if __name__ == "__main__":
    unittest.main()
