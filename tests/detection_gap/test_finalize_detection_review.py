"""Integrity checks for the primary detection decisions and their final ledger join."""

import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/detection_gap"))
from finalize_detection_review import (  # noqa: E402
    FINAL,
    LOG,
    RAW,
    Evidence,
    indexed,
    join_review,
    key,
    read_csv,
    render,
    replay,
    verify_native,
)


@pytest.fixture(scope="module")
def records():
    fields, ledger = read_csv(ROOT / "review/run_ledger.csv")
    _, queue = read_csv(ROOT / "review/review_queue.csv")
    _, log = read_csv(ROOT / LOG)
    return fields, ledger, queue, log


def test_exact_final_join_and_execution_fields(records):
    fields, ledger, queue, log = records
    final = join_review(ledger, queue, log)
    assert len(indexed(final)) == 1104
    assert len(indexed(log)) == len(indexed(queue)) == 331
    assert (ROOT / FINAL).read_bytes() == render(
        fields + ["strict_match", "loose_match"], final
    )
    changed = {
        "adjudicated_outcome",
        "ledger_status",
        "review_status",
        "review_reason",
    }
    for row, original in zip(final, ledger, strict=True):
        assert all(
            row[field] == original[field] for field in set(fields) - changed
        )
        if original["review_status"] == "mechanical":
            assert row["adjudicated_outcome"] == row["raw_outcome"]
            assert row["review_reason"] == original["review_reason"]
            assert row["strict_match"] == row["loose_match"] == ""
        if row["version"] == "patched":
            assert row["adjudicated_outcome"] == "not_run"
        if row["review_status"] == "unresolved":
            assert (
                row["adjudicated_outcome"]
                == row["strict_match"]
                == row["loose_match"]
                == ""
            )
            assert row["review_reason"]


@pytest.mark.parametrize(
    "change", ["missing", "extra", "duplicate", "changed_queue_reason"]
)
def test_keys_and_queue_are_checked(records, change):
    _, ledger, queue, log = records
    if change == "missing":
        log = log[1:]
    elif change == "extra":
        log = [*log, dict(log[0], tool="different")]
    elif change == "duplicate":
        log = [*log, log[0]]
    else:
        queue = [dict(queue[0], review_reason="changed"), *queue[1:]]
    with pytest.raises(ValueError):
        join_review(ledger, queue, log)


@pytest.mark.parametrize(
    ("updates", "match"),
    [
        ({"decision": "false_alarm"}, "Invalid semantic decision"),
        ({"decision": "tool_failure"}, "Invalid semantic decision"),
        (
            {
                "decision": "detected_strict",
                "strict_match": "1",
                "loose_match": "1",
            },
            "requires a report",
        ),
        (
            {
                "decision": "",
                "strict_match": "",
                "loose_match": "",
                "unresolved_reason": "",
            },
            "unresolved reason",
        ),
    ],
)
def test_invalid_transitions(records, updates, match):
    _, ledger, queue, log = records
    record = next(
        row
        for row in log
        if indexed(queue)[key(row)]["raw_outcome"] == "no_report"
    )
    changed = [dict(row, **updates) if row is record else row for row in log]
    with pytest.raises(ValueError, match=match):
        join_review(ledger, queue, changed)


def test_strict_requires_inclusive_loose(records):
    _, ledger, queue, log = records
    record = next(row for row in log if row["decision"] == "detected_strict")
    changed = [
        dict(row, loose_match="0") if row is record else row for row in log
    ]
    with pytest.raises(ValueError, match="inclusive thresholds"):
        join_review(ledger, queue, changed)


def test_cannot_invent_excerpt_cross_run_reference_or_ecne_strict(
    tmp_path, records
):
    _, _, queue, log = records
    row = next(
        r
        for r in log
        if r["tool"] == "ecneproject" and not r["corroborating_evidence"]
    )
    native = Path(row["native_evidence"]).relative_to(RAW)
    fake = tmp_path / native
    fake.parent.mkdir(parents=True)
    fake.write_text("test-only recorded verdict\n")
    evidence = Evidence(tmp_path)
    source = indexed(queue)[key(row)]
    with pytest.raises(ValueError, match="Missing or changed"):
        verify_native(row, source, evidence)
    evidence.digests[str(native)] = hashlib.sha256(
        fake.read_bytes()
    ).hexdigest()
    valid = dict(
        row, native_line="1", native_excerpt="test-only recorded verdict"
    )
    verify_native(valid, source, evidence)
    for edits, message in [
        ({"native_line": "2"}, "excerpt"),
        ({"native_excerpt": "invented"}, "excerpt"),
        (
            {"native_evidence": str(RAW / "another" / native.name)},
            "another run",
        ),
        (
            {
                "corroborating_evidence": "data/raw/another-target/scratch/test.sym"
            },
            "another target",
        ),
        ({"decision": "detected_strict"}, "Ecne"),
    ]:
        with pytest.raises(ValueError, match=message):
            verify_native(dict(valid, **edits), source, evidence)


def test_source_unknown_and_sentinel_dispositions(records):
    _, _, queue, log = records
    for row in log:
        if row["family"] == "UNVERIFIED":
            assert not row["decision"] and row["unresolved_reason"]
    sentinels = [row for row in log if "99999999" in row["rationale"]]
    assert len(sentinels) == 4
    raw = indexed(queue)
    for row in sentinels:
        assert row["tool"] == "conscs"
        assert raw[key(row)]["raw_outcome"] == "no_report"
        assert row["decision"] == ""


def test_authenticated_replay_when_complete_snapshot_available():
    snapshot = ROOT / RAW
    symbol = next(
        (
            row["corroborating_evidence"]
            for row in read_csv(ROOT / LOG)[1]
            if row["corroborating_evidence"].endswith(".sym")
        ),
        None,
    )
    assert symbol
    if not (ROOT / symbol).is_file():
        pytest.skip(
            "Full Phase 1 snapshot is required for archived symbol evidence"
        )
    assert replay(ROOT, snapshot) == (ROOT / FINAL).read_bytes()
