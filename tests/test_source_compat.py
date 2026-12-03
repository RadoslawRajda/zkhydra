"""The Zkopru source setup is a deterministic staged transformation."""

import unittest
from pathlib import Path

from zkhydra.corpus.source_compat import transform_source


class SourceCompatTests(unittest.TestCase):
    def test_zkopru_circom2_setup(self):
        raw = (
            b'include "./other.circom"\n'
            b'template Example() {\n'
            b'  signal private input value;\n'
            b'  component check = EdDSAPoseidonVerifier()\n'
            b'}\n'
        )
        expected = (
            b'pragma circom 2.0.0;\n\n'
            b'include "./other.circom";\n'
            b'template Example() {\n'
            b'  signal input value;\n'
            b'  component check = EdDSAPoseidonVerifier();\n'
            b'}\n'
        )
        path = Path("packages/circuits/lib/ownership_proof.circom")
        self.assertEqual(transform_source("zkbugs_zkopru_circom2", path, raw), expected)
        self.assertEqual(transform_source("zkbugs_zkopru_circom2", path, expected), expected)

    def test_compatibility_does_not_change_other_sources(self):
        raw = b"signal private input x;\n"
        self.assertEqual(
            transform_source("zkbugs_zkopru_circom2", Path("circomlib/circuits/a.circom"), raw),
            raw,
        )
        self.assertEqual(
            transform_source(None, Path("packages/circuits/a.circom"), raw), raw
        )

    def test_telepathy_rewrites_only_known_pairing_calls(self):
        fp12 = (
            b"  adders[i][j].p[m] <== p[m];\n"
            b"  for(var j=0; j<k; j++) pow2[i].p[j] <== p[j];\n"
        )
        self.assertEqual(
            transform_source(
                "zkbugs_telepathy_circom2",
                Path("circuits/pairing/fp12.circom"),
                fp12,
            ),
            b"  // p is a template parameter, not a signal\n",
        )
        calls = (
            b"template BigMultShortLong(a,b) {}\n"
            b"component c = BigMultShortLong(a,b);\n"
            b"component d = BigMultShortLongUnequal(a,b,c);\n"
        )
        self.assertEqual(
            transform_source(
                "zkbugs_telepathy_circom2",
                Path("circuits/pairing/extra_curve.circom"),
                calls,
            ),
            b"template BigMultShortLong(a,b) {}\n"
            b"component c = BigMultShortLong(a,b, 2*n + 10);\n"
            b"component d = BigMultShortLongUnequal(a,b,c, 2*n + 10);\n",
        )


if __name__ == "__main__":
    unittest.main()
