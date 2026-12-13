"""An indeterminate Picus exit is not a negative detector result."""

import tempfile
import unittest
from pathlib import Path

from zkhydra.tools.base import AnalysisStatus, OutputStatus, ToolOutput
from zkhydra.tools.picus import Picus


class PicusIndeterminateTests(unittest.TestCase):
    def test_exit_zero_cannot_determine_is_error(self):
        with tempfile.TemporaryDirectory() as temp:
            raw = Path(temp) / "raw.txt"
            raw.write_text(
                "stdout:\n"
                "Cannot determine whether the circuit is properly constrained\n"
                "Exiting Picus with the code 0\n"
                "stderr:\n",
                encoding="utf-8",
            )
            picus = object.__new__(Picus)
            parsed = picus._helper_parse_output(raw)
            status, findings = picus._helper_generate_uniform_results(
                parsed,
                ToolOutput(
                    status=OutputStatus.SUCCESS,
                    stdout="",
                    stderr="",
                    return_code=0,
                    msg="",
                ),
            )
            self.assertEqual(status, AnalysisStatus.ERROR)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
