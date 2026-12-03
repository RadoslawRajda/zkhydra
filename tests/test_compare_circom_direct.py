"""Focused semantics tests for historical direct-run comparisons."""

import unittest
from pathlib import Path

from scripts.compare_circom_direct import (
    ambiguous_filenames,
    clean,
    finding_anchors,
    is_shared_failure,
    semantic_status,
    substantive_findings,
)


class SemanticStatusTests(unittest.TestCase):
    def test_p1000_open_include_is_diagnostic_not_security_finding(self):
        result = {
            "status": "bugs_found",
            "findings": [{"bug_title": "P1000", "description": "Failed to open file"}],
        }
        output = {"status": "success", "stdout": "error[P1000]: Failed to open file"}
        self.assertEqual(semantic_status("success", result, output), "diagnostic_only")

    def test_p1003_unsupported_compiler_profile(self):
        output = {
            "status": "failed",
            "stderr": "error[P1003]: pragma version is not supported by the compiler",
        }
        self.assertEqual(semantic_status("failed", None, output), "unsupported_profile")

    def test_internal_component_timeout_overrides_successful_process_exit(self):
        result = {"status": "timeout", "findings": []}
        output = {"status": "success", "return_code": 0}
        self.assertEqual(semantic_status("success", result, output), "timeout")

    def test_partial_civer_finding_is_not_classed_as_complete(self):
        result = {
            "status": "bugs_found",
            "findings": [{"bug_title": "Weak-Safety-Violation"}],
        }
        raw = "Number of timeout components (weak-safety): 1"
        self.assertEqual(
            semantic_status(
                "success", result, {"status": "success"},
                explicit_outcome="completed_with_findings", raw_text=raw,
            ),
            "partial_with_findings",
        )

    def test_picus_cannot_determine_is_indeterminate(self):
        raw = "Cannot determine whether the circuit is properly constrained"
        self.assertEqual(
            semantic_status(
                "failed", {"status": "error", "findings": []},
                {"status": "success"}, explicit_outcome="tool_error", raw_text=raw,
            ),
            "indeterminate",
        )
        self.assertTrue(is_shared_failure("indeterminate", "indeterminate"))

    def test_compile_error_from_compile_log_is_separated(self):
        output = {"status": "failed", "msg": "previous errors were found"}
        self.assertEqual(
            semantic_status("failed", None, output, compile_text="error[P1012]: illegal expression"),
            "compile_error",
        )

    def test_explicit_corpus_outcome_takes_precedence(self):
        self.assertEqual(
            semantic_status("failed", None, {}, explicit_outcome="input_error"),
            "input_error",
        )

    def test_computational_issue_is_not_automatically_diagnostic(self):
        findings = [
            {
                "bug_title": "P1000",
                "unified_bug_title": "Computational-Issue",
                "description": "Failed to open file",
            },
            {
                "bug_title": "Overflow",
                "unified_bug_title": "Computational-Issue",
                "description": "Field arithmetic overflows",
            },
        ]
        import json

        self.assertEqual(substantive_findings(json.dumps(findings)), findings[1:])

    def test_anchor_retains_relevant_numbers_but_ignores_picus_witness(self):
        issue = {"bug_title": "Range", "description": "Input requires 254 bits"}
        changed = {**issue, "description": "Input requires 256 bits"}
        self.assertNotEqual(finding_anchors([issue]), finding_anchors([changed]))
        picus = {
            "bug_title": "Under-Constrained Signal",
            "description": "Signal `main.out` can be `1` or `2` for inputs (main.a=3)",
        }
        other_witness = {
            **picus,
            "description": "Signal `main.out` can be `4` or `5` for inputs (main.a=3)",
        }
        self.assertEqual(finding_anchors([picus]), finding_anchors([other_witness]))

    def test_zkfuzz_anchor_keeps_signal_but_ignores_random_expected_value(self):
        finding = {
            "bug_title": "Under-Constrained",
            "description": "Signal `main.c` is expected to be `55`",
            "position": {"signal": "main.c"},
        }
        other_value = {
            **finding,
            "description": "Signal `main.c` is expected to be `10`",
        }
        other_signal = {
            **finding,
            "description": "Signal `main.d` is expected to be `55`",
            "position": {"signal": "main.d"},
        }
        self.assertEqual(finding_anchors([finding]), finding_anchors([other_value]))
        self.assertNotEqual(finding_anchors([finding]), finding_anchors([other_signal]))

    def test_path_normalization_keeps_source_location_and_url(self):
        root = Path("/workspace/output")
        first = clean(
            "/tmp/zkhydra-circomspect-abc123/src/a/circuit.circom", root
        )
        second = clean(
            "/tmp/zkhydra-circomspect-xyz789/src/b/circuit.circom", root
        )
        self.assertNotEqual(first, second)
        self.assertEqual(first, "<CIRCOMSPECT_TMP>/src/a/circuit.circom")
        self.assertEqual(
            clean("See https://example.org/a/b for details", root),
            "See https://example.org/a/b for details",
        )

    def test_ambiguous_basename_is_reported(self):
        findings = [
            {"file": "<CIRCOMSPECT_TMP>/src/a/circuit.circom"},
            {"file": "<CIRCOMSPECT_TMP>/src/b/circuit.circom"},
        ]
        self.assertEqual(
            len(ambiguous_filenames(findings)["circuit.circom"]), 2
        )

    def test_shared_unsupported_profile_is_not_a_valid_detection(self):
        self.assertTrue(
            is_shared_failure("unsupported_profile", "unsupported_profile")
        )
        self.assertFalse(
            is_shared_failure("completed_without_findings", "completed_without_findings")
        )


if __name__ == "__main__":
    unittest.main()
