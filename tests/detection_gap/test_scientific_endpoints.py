import csv
import unittest
from pathlib import Path

from scripts.detection_gap.scientific_endpoints import (
    CONFIRMED,
    CONTRADICTED,
    INCONCLUSIVE,
    UNTESTED,
    directional,
    inspect_native,
    join_final,
    key,
    native_claims,
    p8,
    premise,
    summarize,
    verdict,
)


def score(pred, tool, claims, details=(), interface="Sample(3)", review=None):
    return verdict(
        pred,
        "yes",
        interface,
        tool,
        set(claims),
        list(details),
        "completed_with_findings",
        review,
    )


def run(
    case,
    mode,
    raw="reported",
    decision="detected_strict",
    usable="yes",
    scope="full_project",
):
    return {
        "case_id": case,
        "tool": "picus",
        "mode": mode,
        "version": "vulnerable",
        "raw_outcome": raw,
        "input_scope": scope,
        "method": "symbolic",
        "failure_type": "timeout" if raw == "tool_failure" else "none",
        "adjudicated_outcome": decision,
        "review_status": "reviewed",
        "review_reason": "fixture evidence",
        "usable": usable,
    }


class ScientificEndpoints(unittest.TestCase):
    @unittest.skipUnless(
        (Path(__file__).resolve().parents[2] / "data/raw/output").is_dir(),
        "requires hydrated baseline",
    )
    def test_archived_native_examples_each_tool(self):
        root = Path(__file__).resolve().parents[2]
        qr = "least-authority-issue-d-quadratic-residue-zero"
        ox = "oxor-C-01-isnum2bits-witness-malleability"
        ts = "zellic-dkim-nine-digit-timestamp"
        kyt = "veridise_kyt_signature_verification_fails_nonzero_hash"
        examples = {
            (ox, "circom_civer", "direct"): "component_ambiguity",
            (ox, "circom_civer", "original"): "component_timeout",
            (ox, "conscs", "direct"): "ambiguity",
            (qr, "conscs", "direct"): "indeterminate",
            (qr, "ecneproject", "direct"): "proof_failure",
            (ts, "ecneproject", "direct"): "unique",
            (qr, "picus", "direct"): "explicit_output_pair",
            (kyt, "picus", "direct"): "unique",
            (ox, "zkfuzz", "direct"): "under_discrepancy",
            (ts, "zkfuzz", "direct"): "completed_search_no_example",
            (kyt, "circomspect", "direct"): "completed_static_no_diagnostics",
            (ox, "circomspect", "original"): "source_diagnostics",
        }
        with (root / "results/runs.csv").open(newline="") as f:
            runs = {key(r): r for r in csv.DictReader(f)}
        for k, expected in examples.items():
            with self.subTest(k=k):
                _, _, claims, _, _, _, _ = inspect_native(
                    runs[(*k, "vulnerable")], root / "data/raw/output", {}
                )
                self.assertIn(expected, claims)

    def test_premise_requires_external_evidence(self):
        self.assertEqual(
            premise("P2", {"family": "B"}, "picus", {})[0], "unknown"
        )
        self.assertEqual(
            premise("P3a", {"family": "UNVERIFIED"}, "picus", {})[0], "unknown"
        )
        self.assertEqual(
            premise("P4", {"family": "E"}, "picus", {})[0], "unknown"
        )
        self.assertEqual(premise("P3a", {"family": "B"}, "picus", {})[0], "no")
        self.assertEqual(
            premise("P1", {"family": "A"}, "circomspect", {})[0],
            "outside_tool_set",
        )
        self.assertEqual(
            verdict(
                "P1",
                "unknown",
                "",
                "picus",
                {"unique"},
                [],
                "completed_with_findings",
            ),
            UNTESTED,
        )

    def test_affirmative_uniqueness_and_ambiguity_can_both_be_reported(self):
        claims, _ = native_claims(
            "picus",
            "The circuit is underconstrained\nThe circuit is properly constrained",
            {"result": "Underconstrained"},
            {},
            "completed_with_findings",
        )
        self.assertEqual(claims, {"ambiguity", "unique"})
        self.assertEqual(score("P1", "picus", claims), CONTRADICTED)
        self.assertEqual(score("P2", "picus", claims), CONTRADICTED)
        self.assertNotIn("explicit_output_pair", claims)

    def test_explicit_pair_has_common_inputs_and_a_changing_output(self):
        pair = {
            "inputs": {"main.x": "7"},
            "first_outputs": {"main.y": "2"},
            "second_outputs": {"main.y": "3"},
        }
        parsed = {"result": "Underconstrained", "counterexample": pair}
        claims, details = native_claims(
            "picus", "", parsed, {}, "completed_with_findings"
        )
        self.assertIn("explicit_output_pair", claims)
        self.assertEqual(details, ["differing_output=main.y"])
        pair["inputs"] = {}
        self.assertNotIn(
            "explicit_output_pair",
            native_claims("picus", "", parsed, {}, "completed_with_findings")[
                0
            ],
        )

    def test_component_match_including_parameters(self):
        parsed = {
            "buggy_components": [{"name": "Sample", "params": [4]}],
            "verified_components": [{"name": "Sample", "params": [3]}],
        }
        claims, detail = native_claims(
            "circom_civer", "", parsed, {}, "completed_with_findings"
        )
        self.assertEqual(
            score("P1", "circom_civer", claims, detail), CONTRADICTED
        )
        self.assertEqual(
            score("P1", "circom_civer", claims, detail, "Sample(4)"), CONFIRMED
        )
        self.assertEqual(
            score("P1", "circom_civer", claims, detail, "Other(4)"),
            INCONCLUSIVE,
        )
        self.assertEqual(
            score("P1", "circom_civer", ["some_components_verified"]),
            INCONCLUSIVE,
        )

    def test_raw_component_sections_survive_an_incomplete_parser(self):
        raw = "Components that do not satisfy weak safety:\n - Foo(3, 7), Bar(2),\n"
        claims, detail = native_claims("circom_civer", raw, {}, {}, "timeout")
        self.assertIn("component_ambiguity=Foo(3,7)", detail)
        self.assertEqual(
            score("P1", "circom_civer", claims, detail, "Bar(2)"), CONFIRMED
        )

    def test_failed_proof_bare_over_and_indeterminacy(self):
        claims, _ = native_claims(
            "ecneproject",
            "",
            {"constraint_status": "unsound"},
            {},
            "completed_with_findings",
        )
        self.assertEqual(score("P1", "ecneproject", claims), INCONCLUSIVE)
        self.assertEqual(score("P3a", "conscs", ["bare_over"]), INCONCLUSIVE)
        self.assertEqual(score("P2", "conscs", ["indeterminate"]), INCONCLUSIVE)
        self.assertEqual(
            score(
                "P3a",
                "conscs",
                ["bare_over"],
                review={"valid_input_no_assignment": "yes"},
            ),
            CONTRADICTED,
        )

    def test_fuzz_direction_and_witness_rejection(self):
        parsed = {
            "result": "found_bug",
            "vulnerability": "OverConstrained (fixture)",
        }
        claims, _ = native_claims(
            "zkfuzz",
            "Counter Example\nOverConstrained (fixture)",
            parsed,
            {},
            "completed_with_findings",
        )
        self.assertEqual(claims, {"over_discrepancy"})
        self.assertEqual(score("P2", "zkfuzz", claims), CONTRADICTED)
        self.assertEqual(score("P3b", "zkfuzz", claims), INCONCLUSIVE)
        review = {"generated_witness_rejected": "yes"}
        self.assertEqual(
            score("P3b", "zkfuzz", claims, review=review), CONFIRMED
        )
        self.assertEqual(
            score("P3b", "picus", claims, review=review), CONTRADICTED
        )
        self.assertEqual(
            score("P3b", "zkfuzz", ["completed_search_no_example"]),
            INCONCLUSIVE,
        )
        parsed["vulnerability"] = "Novel category"
        self.assertEqual(
            native_claims(
                "zkfuzz",
                "Novel category",
                parsed,
                {},
                "completed_with_findings",
            )[0],
            {"untyped_counterexample"},
        )

    def test_strict_external_relation_requires_explicit_review(self):
        r = run("A", "direct")
        joined = join_final([r], [r])
        self.assertEqual(
            score("P4", "picus", ["unique"], review=joined[key(r)]),
            INCONCLUSIVE,
        )
        explicit = dict(
            r,
            external_relation="yes",
            external_relation_evidence="fixture#relation_and_input",
        )
        self.assertEqual(
            score(
                "P4", "picus", [], review=join_final([r], [explicit])[key(r)]
            ),
            CONTRADICTED,
        )
        with self.assertRaises(ValueError):
            join_final([r], [dict(explicit, external_relation_evidence="")])
        with self.assertRaises(ValueError):
            join_final(
                [r], [dict(explicit, adjudicated_outcome="detected_loose")]
            )
        self.assertEqual(
            score("P4", "picus", [], review={"external_relation": "no"}),
            CONFIRMED,
        )
        self.assertEqual(
            verdict(
                "P4",
                "yes",
                "",
                "picus",
                set(),
                [],
                "timeout",
                {"external_relation": "no"},
            ),
            INCONCLUSIVE,
        )

    def test_join_is_total_and_preserves_execution_metadata(self):
        r = run("a", "direct")
        for rows in (
            [],
            [r, r],
            [dict(r, mode="original")],
            [dict(r, raw_outcome="no_report")],
            [dict(r, input_scope="local_wrapper")],
            [dict(r, adjudicated_outcome="unclear")],
            [dict(r, adjudicated_outcome="", review_reason="")],
        ):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                join_final([r], rows)
        with self.assertRaises(ValueError):
            bad = run("x", "direct", "no_report", "detected_strict")
            join_final([bad], [bad])

    def test_paired_joins_thresholds_uncertainty_and_failure_denominator(self):
        rows = [
            run("a", "direct"),
            run("a", "original", "tool_failure", "tool_failure", "no"),
            run("b", "direct", decision="detected_loose"),
            run("b", "original", decision=""),
            run("c", "direct", scope="local_wrapper"),
            run("c", "original", scope="local_wrapper"),
        ]
        final = join_final(rows, rows)
        s = p8(rows, final)
        self.assertEqual(
            (
                s["joint_attempt_pairs"],
                s["joint_usable_pairs"],
                s["excluded_pairs"],
            ),
            (2, 1, {"local_wrapper": 1}),
        )
        self.assertEqual(s["status"], INCONCLUSIVE)
        self.assertEqual(
            s["strict"]["joint_attempts"]["pooled"][
                "original_minus_direct_count_bounds"
            ],
            [-1, 0],
        )
        self.assertEqual(
            s["inclusive_loose"]["joint_attempts"]["pooled"]["status"],
            CONFIRMED,
        )
        self.assertEqual(
            s["strict"]["joint_usable"]["pooled"]["status"], CONTRADICTED
        )
        self.assertEqual(
            s["strict"]["joint_attempts"]["per_tool"]["conscs"]["status"],
            UNTESTED,
        )
        self.assertEqual(p8(rows, None)["status"], UNTESTED)
        self.assertEqual(
            directional([{"direct": "yes", "original": "yes"}])["status"],
            CONTRADICTED,
        )

    def test_universal_bounds_separate_unknown_premises_and_unresolved_native_evidence(
        self,
    ):
        def row(n, e, s):
            return {"case_id": n, "P1_eligible": e, "P1_status": s}

        rows = [
            row("a", "yes", CONFIRMED),
            row("b", "unknown", UNTESTED),
            row("c", "yes", INCONCLUSIVE),
        ]
        summary = summarize(rows, "P1")
        self.assertEqual(summary["eligible_denominator_bounds"], [2, 3])
        self.assertEqual(summary["contrary_count_bounds_on_eligible"], [0, 1])
        self.assertEqual(summary["status"], INCONCLUSIVE)
        self.assertEqual(
            summarize(rows + [row("d", "yes", CONTRADICTED)], "P1")["status"],
            CONTRADICTED,
        )
        self.assertEqual(summarize([], "P1")["status"], UNTESTED)


if __name__ == "__main__":
    unittest.main()
