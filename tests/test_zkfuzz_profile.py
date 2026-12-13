"""The fuzzer must use the circuit's field, including its debug field."""

import unittest
from unittest.mock import patch

from zkhydra.tools.base import Input
from zkhydra.tools.zkfuzz import ZkFuzz


class ZkFuzzProfileTests(unittest.TestCase):
    def test_goldilocks_field_reaches_both_fuzzer_options(self):
        tool = ZkFuzz.__new__(ZkFuzz)
        inp = Input(circuit_dir="/tmp", circuit_file="/tmp/circuit.circom", prime="goldilocks")
        with patch.object(tool, "run_command", return_value=object()) as command:
            tool._internal_execute(inp, 10)
        argv = command.call_args.args[0]
        self.assertEqual(argv[-4:], ["--prime", "goldilocks", "--debug_prime", "18446744069414584321"])


if __name__ == "__main__":
    unittest.main()
