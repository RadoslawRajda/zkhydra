"""The controlled source audit must not depend on verbose run.log entries."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.audit_circom_shared_sources import TOOLS, host_path


class StructuredAuditTests(unittest.TestCase):
    def test_explicit_dataset_mount_maps_to_selected_host_checkout(self):
        root = Path("/tmp/sibling/zkbugs")
        self.assertEqual(host_path("/zkhydra/zkbugs/dataset/a.circom", root),
                         root / "dataset/a.circom")

    def test_info_run_without_run_logs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            run = root / "run"
            dataset = root / "dataset"
            manifest = root / "manifest.toml"
            manifest.write_text(
                '[[cases]]\nname = "sample"\n[cases.direct]\n'
                'target_id = "target-001"\nentrypoint = "zkbugs:dataset/circom/sample/circuit.circom"\n'
            )
            source = dataset / "circom/sample/circuit.circom"
            source.parent.mkdir(parents=True)
            source.write_text("pragma circom 2.1.6;\n")
            ref, direct = run / "zkbugs/sample", run / "corpus/sample/direct"
            prepared = root / "prepared/sample/direct/12345678901234567890"
            staged = prepared / "src/a/b/c/d/e/circuit.circom"
            staged.parent.mkdir(parents=True)
            staged.write_bytes(source.read_bytes())
            inventory = prepared / "sources.json"
            inventory.write_text(json.dumps({
                "src/a/b/c/d/e/circuit.circom": {
                    "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                    "source": "cache:dataset/circom/sample/circuit.circom",
                }
            }))

            def write(path, value):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value))

            write(direct / "target.json", {
                "case": "sample", "mode": "direct", "target_id": "target-001",
                "staging": {"tree": str(prepared), "entrypoint": str(staged),
                            "inventory": str(inventory),
                            "inventory_sha256": hashlib.sha256(inventory.read_bytes()).hexdigest()},
            })
            for base in (ref, direct):
                scratch = base / "scratch"
                scratch.mkdir(parents=True)
                (scratch / "circuit.r1cs").write_bytes(b"r1cs")
                (scratch / "circuit.sym").write_bytes(b"sym")
                write(scratch / "compile.json", {"command": ["circom", str(source if base == ref else staged)]})
                for tool in TOOLS:
                    if tool in {"conscs", "picus", "ecneproject"}:
                        command = [tool, str(scratch / "circuit.r1cs")]
                        if tool == "ecneproject":
                            command += [str(scratch / "circuit.sym")]
                    else:
                        command = [tool, str(source if base == ref else staged)]
                    write(base / tool / "tool_output.json", {"status": "success", "command": command})
            write(run / "zkbugs/summary.json", {"mode": "direct", "processed": 1, "errors": 0})
            write(run / "corpus/summary.json", {
                "mode": "direct", "processed": 1, "errors": 0,
                "run": {"manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                        "tools": list(TOOLS)},
                "targets": [{"case": "sample", "mode": "direct"}],
            })
            script = Path(__file__).resolve().parents[1] / "scripts/audit_circom_shared_sources.py"
            result = subprocess.run(
                [sys.executable, str(script), "--run", str(run), "--manifest", str(manifest),
                 "--dataset", str(dataset), "--cases", "sample"],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            audited = json.loads((run / "source_audit/sources.json").read_text())
            self.assertEqual(audited[0]["staging_record"], "structured")
            self.assertEqual(audited[0]["staged_files"], 1)
            self.assertEqual(
                {tool: row["confirmation"] for tool, row in audited[0]["analyzer_inputs"].items()},
                {tool: "artifact_bytes_equal" if tool in {"conscs", "picus", "ecneproject"}
                 else "entrypoint_bytes_equal" for tool in TOOLS},
            )
            self.assertFalse((direct / "run.log").exists())


if __name__ == "__main__":
    unittest.main()
