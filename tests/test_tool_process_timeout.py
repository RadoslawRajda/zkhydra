"""A timeout must stop a tool wrapper and all of its descendants."""

import sys
import signal
import tempfile
import time
import unittest
from pathlib import Path

from zkhydra.tools.base import AbstractTool, OutputStatus


class _CommandTool(AbstractTool):
    def _internal_execute(self, *_args):
        raise NotImplementedError

    def _helper_parse_output(self, *_args):
        raise NotImplementedError

    def _helper_generate_uniform_results(self, *_args):
        raise NotImplementedError

    def evaluate_zkbugs_ground_truth(self, *_args):
        raise NotImplementedError


class ToolProcessTimeoutTests(unittest.TestCase):
    def setUp(self):
        self.tool = _CommandTool("process-test")

    def test_success_and_nonzero_exit_keep_existing_statuses(self):
        success = self.tool.run_command(
            [sys.executable, "-c", "print('ok')"], 2, "fixture"
        )
        self.assertEqual(success.status, OutputStatus.SUCCESS)
        self.assertEqual(success.stdout.strip(), "ok")
        failure = self.tool.run_command(
            [sys.executable, "-c", "raise SystemExit(1)"], 2, "fixture"
        )
        self.assertEqual(failure.status, OutputStatus.FAIL)
        self.assertEqual(failure.return_code, 1)

    def test_timeout_kills_descendant_before_it_can_write(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "orphan_was_running"
            child_code = (
                "import time; from pathlib import Path; "
                f"time.sleep(1.0); Path({str(marker)!r}).write_text('orphan')"
            )
            parent_code = (
                "import subprocess, sys, time; "
                f"subprocess.Popen([sys.executable, '-c', {child_code!r}]); "
                "time.sleep(10)"
            )
            result = self.tool.run_command(
                [sys.executable, "-c", parent_code], 0.4, "fixture"
            )
            self.assertEqual(result.status, OutputStatus.TIMEOUT)
            time.sleep(1.2)
            self.assertFalse(marker.exists(), "a tool child survived its timeout")

    def test_signal_terminated_tool_is_failure(self):
        result = self.tool.run_command(
            [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"],
            2,
            "fixture",
        )
        self.assertEqual(result.status, OutputStatus.FAIL)
        self.assertEqual(result.return_code, -signal.SIGKILL)

    @unittest.skipUnless(Path("/proc").is_dir(), "requires Linux /proc")
    def test_timeout_kills_descendant_in_separate_session(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "separate_session_survived"
            child_code = (
                "import time; from pathlib import Path; "
                f"time.sleep(1.0); Path({str(marker)!r}).write_text('orphan')"
            )
            parent_code = (
                "import subprocess, sys, time; "
                f"subprocess.Popen([sys.executable, '-c', {child_code!r}], "
                "start_new_session=True); time.sleep(10)"
            )
            result = self.tool.run_command(
                [sys.executable, "-c", parent_code], 0.4, "fixture"
            )
            self.assertEqual(result.status, OutputStatus.TIMEOUT)
            time.sleep(1.2)
            self.assertFalse(marker.exists(), "a separate process group survived")


if __name__ == "__main__":
    unittest.main()
