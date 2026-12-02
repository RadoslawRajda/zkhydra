import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zkhydra.tools.base import Input, OutputStatus, ToolOutput
from zkhydra.tools.ecneproject import (
    EcneProject,
    _CSV_SKIPTO_ZERO,
    _compatible_ecne_project,
)


class EcneProjectCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.tool_dir = self.root / "ecneproject"
        (self.tool_dir / "src").mkdir(parents=True)
        (self.tool_dir / "src/Ecne.jl").write_text("main(ARGS)\n")
        (self.tool_dir / "Project.toml").write_text(
            'name = "R1CSConstraintSolver"\n'
        )

    def test_skipto_zero_is_patched_only_in_disposable_overlay(self):
        solver = self.tool_dir / "src/R1CSConstraintSolver.jl"
        solver.write_text(f"csv_reader = {_CSV_SKIPTO_ZERO}\n")

        with _compatible_ecne_project(self.tool_dir) as overlay:
            self.assertNotEqual(overlay, self.tool_dir)
            self.assertIn(
                "skipto=1",
                (overlay / "src/R1CSConstraintSolver.jl").read_text(),
            )
            self.assertEqual(
                (overlay / "Project.toml").read_text(),
                (self.tool_dir / "Project.toml").read_text(),
            )
            overlay_path = overlay

        self.assertIn("skipto=0", solver.read_text())
        self.assertFalse(overlay_path.exists())

    def test_execution_uses_patched_project_and_preserves_input_artifacts(self):
        (self.tool_dir / "src/R1CSConstraintSolver.jl").write_text(
            f"csv_reader = {_CSV_SKIPTO_ZERO}\n"
        )
        r1cs = self.root / "circuit.r1cs"
        sym = self.root / "circuit.sym"
        r1cs.write_bytes(b"r1cs")
        sym.write_text("1,1,0,main.out\n")
        observed = {}

        def fake_run(command, timeout, circuit_dir):
            project = Path(command[1].removeprefix("--project="))
            observed["command"] = command
            observed["solver"] = (
                project / "src/R1CSConstraintSolver.jl"
            ).read_text()
            return ToolOutput(
                status=OutputStatus.SUCCESS,
                stdout="ok",
                stderr="",
                return_code=0,
                msg="stdout:\nok\nstderr:\n",
            )

        tool = object.__new__(EcneProject)
        tool.run_command = fake_run
        tool.change_directory = lambda directory: None
        input_paths = Input(
            circuit_dir=str(self.root),
            circuit_file=str(self.root / "unused.circom"),
            r1cs_file=str(r1cs),
            sym_file=str(sym),
        )
        with patch("zkhydra.tools.ecneproject.TOOL_DIR", self.tool_dir):
            result = tool._internal_execute(input_paths, timeout=5)

        self.assertEqual(result.status, OutputStatus.SUCCESS)
        self.assertIn("skipto=1", observed["solver"])
        self.assertTrue(r1cs.is_file())
        self.assertTrue(sym.is_file())


if __name__ == "__main__":
    unittest.main()
