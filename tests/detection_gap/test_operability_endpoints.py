"""Archived outputs and boundary cases for the preregistered operational endpoints."""

import csv
import json
from pathlib import Path

import pytest

from scripts.detection_gap import operability_endpoints as oe

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data/raw/output"


def archived(case, tool, mode="direct"):
    with (ROOT / "results/runs.csv").open(newline="") as file:
        row = next(
            r
            for r in csv.DictReader(file)
            if (r["case_id"], r["tool"], r["mode"], r["version"])
            == (case, tool, mode, "vulnerable")
        )
    return oe.inspect_run(row, RAW)


def test_native_inconclusive_verdicts_are_separate_from_timeouts():
    for tool, reason in (("conscs", "conscs_not_sure"), ("picus", "picus_cannot_determine")):
        row, _ = archived("koukyosyumei_clamp_comparator_overflow", tool)
        assert row["analysis_entry"] == row["p7"] == oe.YES
        assert (row["timeout"], row["logged_outer_timeout_s"], row["p7_reason"]) == ("", "", reason)
        assert row["p6"] == oe.NO


def test_native_civer_timeout_levels_and_censored_stage():
    component, _ = archived(
        "veridise_zero_padding_for_sha256_in_ExpandMessageXMD_is_vulnerable_to_an_overflow",
        "circom_civer",
    )
    assert component["native_outcome"] == "timeout"
    assert component["process_status"] == "success"
    assert component["p7_reason"] == component["timeout"] == "civer_component_timeout"
    outer, _ = archived("openzeppelin_non_determinism_of_some_inputs", "circom_civer")
    assert outer["analyzer_call"] == oe.YES
    assert outer["process_status"] == "timeout" and outer["logged_outer_timeout_s"] == 600
    assert outer["analysis_entry"] == outer["p6"] == outer["p7"] == oe.UNKNOWN
    assert outer["timeout"] == "outer_stage_unknown"


def test_shared_compile_timeout_and_r1cs_analyzer_timeout_are_distinct():
    short, _ = archived("zellic-dkim-nine-digit-timestamp", "conscs", "original")
    assert short["analyzer_call"] == short["analysis_entry"] == oe.NO
    assert short["p6"] == oe.YES and short["p7"] == oe.NA
    assert short["tool_output_path"] == "" and (ROOT / short["compile_log_path"]).is_file()
    assert "circom compile timed out" in (ROOT / short["compile_log_path"]).read_text()
    timeout, _ = archived("openzeppelin_non_determinism_of_some_inputs", "conscs")
    assert timeout["analyzer_call"] == timeout["analysis_entry"] == oe.YES
    assert timeout["evidence"] == "dedicated_r1cs_analyzer_process"
    assert timeout["p6"] == oe.NO and timeout["p7_reason"] == "outer_analysis_timeout"
    # The independent source adapter can run even after a shared compile timeout.
    source, _ = archived("zellic-dkim-nine-digit-timestamp", "zkfuzz", "original")
    assert source["analyzer_call"] == oe.YES and source["stage"] != "shared_compilation"


def test_ecne_potential_unsoundness_is_separate():
    e, _ = archived("oxor-M-01-deposit-threshold-mismatch", "ecneproject")
    assert e["ecne_potential_unsoundness"] == oe.YES
    assert e["analysis_entry"] == oe.YES and e["p7"] == oe.NO


def test_p5_real_notes_and_unsuccessful_parse():
    _, audit = archived("veridise_incorrect_initialization_in_membership_circuits", "circomspect")
    assert audit["notes_status"] == audit["all_categories_warning"] == oe.YES
    assert audit["uniform_diagnostics"] == audit["native_headers"] == audit["compliant"] > 0
    side, excluded = archived("least-authority-issue-c-babyjubjub-two-torsion", "circomspect")
    assert side["stage"] == "source_frontend" and side["p6"] == oe.YES
    assert excluded["parse_status"] == "error" and excluded["notes_status"] == oe.NA


def test_p5_checks_actual_uniform_fields_instead_of_trusting_native_success():
    parsed = {"status": "success"}
    raw = "note[CS0001]: example\n  ┌─ file.circom:5:4\n"
    valid = {
        "metadata": {"code": "CS0001"},
        "file": "file.circom",
        "position": {"line": 5, "column": 4},
    }
    broken = [
        valid,
        {**valid, "metadata": {"code": "CS9999"}},
        {**valid, "position": {"line": 0, "column": 4}},
        {**valid, "file": ""},
        {**valid, "position": {"line": 6, "column": 4}},
    ]
    audit = oe.static_audit(parsed, {"status": "no_bugs", "findings": broken}, raw)
    assert audit["compliant"] == 1
    assert audit["violation_indices"] == "1|2|3"
    assert audit["uncorroborated_indices"] == "4"
    assert audit["notes_only"] == oe.YES and audit["notes_status"] == oe.NO
    assert oe.universal(1, 3, 1)["status"] == "contradicted"
    assert oe.static_audit(parsed, {"status": "no_bugs", "findings": []}, "")["notes_only"] == oe.NO


def test_mixed_civer_evidence_counts_once_and_retains_both_reasons():
    native = {
        "tools": {"circom_civer": {"outcome": "timeout", "status": "timeout"}},
        "precompile": "compiled",
    }
    output = {
        "status": "timeout",
        "return_code": -1,
        "command": ["civer_circom", "sample.circom"],
        "stdout": "CIVER VERIFICATION RESULTS\nNumber of timeout components: 2",
    }
    side = oe.classify("circom_civer", native, output, {}, "circom_civer: timed out after 600s")
    assert side["p7"] == oe.YES
    assert set(side["p7_reason"].split("|")) == {
        "civer_component_timeout",
        "outer_analysis_timeout",
    }
    bounds = oe.contrast([{"direct_p7": oe.NO, "original_p7": side["p7"]}], "p7")
    assert bounds["original"]["positive"] == 1


def test_input_command_does_not_establish_a_solver_stage():
    native = {
        "tools": {"picus": {"outcome": "timeout", "status": "timeout"}},
        "precompile": "compiled",
    }
    output = {"status": "timeout", "return_code": -1, "command": ["run-picus", "file.circom"]}
    side = oe.classify("picus", native, output, {})
    assert side["analyzer_call"] == oe.YES and side["analysis_entry"] == oe.UNKNOWN
    assert side["p7"] == side["p6"] == oe.UNKNOWN and side["timeout"] == "outer_stage_unknown"
    assert not oe.artifact_analysis_call("conscs", ["circom", "sample.circom"], "compiled")
    assert not oe.artifact_analysis_call("picus", ["run-picus", "sample.r1cs"], "failed")


@pytest.mark.parametrize(
    ("values", "status", "bounds"),
    [
        ([], "untested", [0, 0]),
        ([(oe.NO, oe.YES)], "confirmed", [1, 1]),
        ([(oe.YES, oe.YES)], "contradicted", [0, 0]),
        ([(oe.YES, oe.UNKNOWN)], "contradicted", [-1, 0]),
        ([(oe.NO, oe.YES), (oe.UNKNOWN, oe.NO)], "inconclusive", [0, 1]),
        ([(oe.UNKNOWN, oe.UNKNOWN)], "inconclusive", [-1, 1]),
    ],
)
def test_strict_direction_and_bounds(values, status, bounds):
    rows = [{"direct_p6": d, "original_p6": o} for d, o in values]
    result = oe.contrast(rows, "p6")
    assert result["status"] == status
    assert result["original_minus_direct_numerator_bounds"] == bounds
    assert result["common_denominator"] == len(rows)


def test_canonical_outputs_rebuild_exactly(tmp_path):
    pairs, audits, excluded = oe.generate(ROOT / "results/runs.csv", RAW)
    assert len({(r["case_id"], r["tool"]) for r in pairs}) == len(pairs) == 39 * 6
    assert excluded == {"local_wrapper": 36, "unavailable": 6}
    assert len(audits) == 91
    summary = oe.summarize(pairs, audits, excluded)
    saved = ROOT / "results/operability"
    assert summary == json.loads((saved / "endpoints.json").read_text())
    for name, rows in (("paired_ledger.csv", pairs), ("static_audit.csv", audits)):
        oe.write_csv(tmp_path / name, rows)
        assert (tmp_path / name).read_bytes() == (saved / name).read_bytes()
    for ep in ("P6", "P7"):
        assert summary[ep]["common_denominator"] == sum(
            t["common_denominator"] for t in summary[ep]["by_tool"].values()
        )
    assert all(
        r["direct_analysis_entry"] == r["original_analysis_entry"] == oe.YES
        for r in pairs
        if r["p7_eligibility"] == "included"
    )


def test_adapter_compile_timeout_and_partial_conscs_result():
    target = {
        "tools": {"conscs": {"outcome": "timeout", "status": "timeout"}},
        "precompile": "not_requested",
    }
    output = {
        "status": "timeout",
        "return_code": -1,
        "command": ["circom", "file.circom", "--r1cs"],
    }
    side = oe.classify("conscs", target, output, {})
    assert side["analyzer_call"] == side["analysis_entry"] == oe.NO
    assert side["stage"] == "adapter_compilation" and side["timeout"] == "adapter_compile_timeout"
    assert side["p6"] == oe.YES and side["p7"] == oe.NA
    target["precompile"] = "compiled"
    target["tools"]["conscs"] = {"outcome": "completed_without_findings", "status": "success"}
    output = {
        "status": "success",
        "return_code": 0,
        "command": ["python", "analyze_circuit.py", "file.r1cs"],
        "msg": "** result: CONSTRAINED!\n** result: \n",
    }
    side = oe.classify("conscs", target, output, {})
    assert side["analysis_entry"] == oe.YES and side["p7"] == oe.UNKNOWN
