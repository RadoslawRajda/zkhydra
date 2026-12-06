"""Exercise the mechanical Phase 4 contract using normalized rows only."""

import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/detection_gap"))
from build_review_ledger import (  # noqa: E402
    KEY,
    REVIEW_FIELDS,
    build_ledger,
    read_csv,
    write_csv,
)

RUNS = ROOT / "results/runs.csv"
MANIFEST = ROOT / "data/cases_manifest.csv"
SCRIPT = ROOT / "scripts/detection_gap/build_review_ledger.py"


def key(row):
    return tuple(row[field] for field in KEY)


def test_full_grid_and_field_preservation():
    source_fields, source = read_csv(RUNS)
    fields, ledger, queue = build_ledger(RUNS, MANIFEST)
    assert fields == source_fields + list(REVIEW_FIELDS)
    assert len(ledger) == len({key(row) for row in ledger}) == 1104
    assert {key(row) for row in ledger} == {key(row) for row in source}
    original = {key(row): row for row in source}
    assert [key(row) for row in ledger] == sorted(original)
    for row in ledger:
        assert row["ledger_status"] == "preliminary"
        assert row["review_reason"]
        for field in source_fields:
            if field != "adjudicated_outcome":
                assert row[field] == original[key(row)][field]
    assert {key(row) for row in queue} == {
        key(row)
        for row in source
        if row["raw_outcome"] in ("reported", "no_report")
    }
    assert all(row["review_status"] == "pending" for row in queue)
    assert all(not row["adjudicated_outcome"] for row in queue)
    assert all(
        row["review_prompts"] and row["raw_findings_path"] for row in queue
    )


def test_unrun_and_failures_are_mechanical_never_misses():
    _, ledger, queue = build_ledger(RUNS, MANIFEST)
    patched = [row for row in ledger if row["version"] == "patched"]
    assert len(patched) == 552
    assert all(row["adjudicated_outcome"] == "not_run" for row in patched)
    unavailable = [
        row for row in ledger if row["completeness"] == "unavailable"
    ]
    assert len(unavailable) == 6
    assert all(
        row["mode"] == "original"
        and row["version"] == "vulnerable"
        and row["adjudicated_outcome"] == "not_run"
        for row in unavailable
    )
    short = [
        row
        for row in ledger
        if row["completeness"] == "shared_compile_short_circuit"
    ]
    assert len(short) == 12
    assert {row["failure_type"] for row in short} == {
        "compile_error",
        "timeout",
    }
    for row in short:
        assert row["adjudicated_outcome"] == "tool_failure"
        assert "analyzer not invoked" in row["review_reason"]
    for row in ledger:
        if row["raw_outcome"] in ("tool_failure", "not_run"):
            assert row["adjudicated_outcome"] == row["raw_outcome"]
            assert row["review_status"] == "mechanical"
            assert not row["review_prompts"]
        else:
            assert not row["adjudicated_outcome"]
    assert {row["adjudicated_outcome"] for row in ledger} == {
        "",
        "tool_failure",
        "not_run",
    }
    assert Counter(row["raw_outcome"] for row in queue) == Counter(
        row["raw_outcome"]
        for row in ledger
        if row["review_status"] == "pending"
    )


def test_extra_input_field_is_preserved(tmp_path):
    fields, rows = read_csv(RUNS)
    for row in rows:
        row["extra_evidence_pointer"] = "unchanged: " + row["case_id"]
    augmented = tmp_path / "augmented.csv"
    write_csv(augmented, fields + ["extra_evidence_pointer"], rows)
    output_fields, ledger, _ = build_ledger(augmented, MANIFEST)
    assert "extra_evidence_pointer" in output_fields
    assert all(
        row["extra_evidence_pointer"] == "unchanged: " + row["case_id"]
        for row in ledger
    )


@pytest.mark.parametrize(
    "invalid", ["duplicate", "adjudicated", "short_circuit"]
)
def test_rejects_non_normalized_input(tmp_path, invalid):
    fields, rows = read_csv(RUNS)
    if invalid == "duplicate":
        rows[-1] = rows[0].copy()
    elif invalid == "adjudicated":
        rows[0]["adjudicated_outcome"] = "in_scope_missed"
    else:
        row = next(
            row
            for row in rows
            if row["completeness"] == "shared_compile_short_circuit"
        )
        row.update(raw_outcome="no_report", failure_type="none", n_findings="0")
    path = tmp_path / "invalid.csv"
    write_csv(path, fields, rows)
    with pytest.raises(ValueError):
        build_ledger(path, MANIFEST)


def test_cli_regeneration_is_byte_identical_and_input_order_independent(
    tmp_path,
):
    ledger = tmp_path / "ledger.csv"
    queue = tmp_path / "queue.csv"
    source_bytes = RUNS.read_bytes()
    command = [
        sys.executable,
        str(SCRIPT),
        "--ledger-output",
        str(ledger),
        "--queue-output",
        str(queue),
    ]
    subprocess.run(command, check=True, capture_output=True, text=True)
    first = ledger.read_bytes(), queue.read_bytes()
    subprocess.run(command, check=True, capture_output=True, text=True)
    assert first == (ledger.read_bytes(), queue.read_bytes())
    assert first == (
        (ROOT / "review/run_ledger.csv").read_bytes(),
        (ROOT / "review/review_queue.csv").read_bytes(),
    )
    fields, rows = read_csv(RUNS)
    shuffled = tmp_path / "reversed.csv"
    write_csv(shuffled, fields, list(reversed(rows)))
    subprocess.run(
        command + ["--runs", str(shuffled)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert first == (ledger.read_bytes(), queue.read_bytes())
    assert RUNS.read_bytes() == source_bytes


@pytest.mark.parametrize("output", ["input", "same", "final"])
def test_cli_rejects_unsafe_destinations(tmp_path, output):
    ledger = tmp_path / "ledger.csv"
    queue = tmp_path / "queue.csv"
    if output == "input":
        ledger = RUNS
    elif output == "same":
        queue = ledger
    else:
        ledger = tmp_path / "runs_final.csv"
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--ledger-output",
            str(ledger),
            "--queue-output",
            str(queue),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert not queue.exists()
