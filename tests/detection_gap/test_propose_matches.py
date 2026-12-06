"""Synthetic run and case fixtures for the post-freeze proposal workflow."""

import csv
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "scripts/detection_gap/propose_matches.py"
)
KEY = ("case_id", "tool", "mode", "version")
RUN_FIELDS = (
    *KEY,
    "run_id",
    "raw_outcome",
    "input_scope",
    "n_findings",
    "raw_findings_path",
    "provenance",
    "notes",
)
ANCHOR_FIELDS = (
    *KEY,
    "bug_title",
    "file",
    "line",
    "component",
    "params",
    "signal",
    "evidence_ref",
)


def write_csv(path, columns, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    return path


def fixture_run(
    root,
    case_id,
    tool,
    findings,
    *,
    mode="direct",
    version="vulnerable",
    outcome="reported",
):
    run_id = f"fixture-{mode}-{version}"
    tool_dir = Path("data/raw/output") / run_id / case_id / mode / tool
    raw = tool_dir / "raw.txt"
    if findings is not None:
        (root / tool_dir).mkdir(parents=True)
        (root / raw).write_text("Fixture evidence.\n", encoding="utf-8")
        (root / tool_dir / "results.json").write_text(
            json.dumps({"findings": findings}), encoding="utf-8"
        )
    return {
        "case_id": case_id,
        "tool": tool,
        "mode": mode,
        "version": version,
        "run_id": run_id,
        "raw_outcome": outcome,
        "input_scope": "full_project",
        "n_findings": len(findings) if findings is not None else "1",
        "raw_findings_path": str(raw),
        "provenance": str(tool_dir.parent / "target.json"),
        "notes": "Fixture note",
    }


def anchor(run, bug_title, **locator):
    return {
        **{field: run[field] for field in KEY},
        "bug_title": bug_title,
        "evidence_ref": "fixture-obligation.md#cause",
        **locator,
    }


def write_inputs(tmp_path, runs, cases):
    return (
        write_csv(tmp_path / "runs.csv", RUN_FIELDS, runs),
        write_csv(
            tmp_path / "cases_meta.csv",
            ("case_id", "provenance_evidence"),
            [
                {"case_id": key, "provenance_evidence": "fixture-obligation.md"}
                for key in cases
            ],
        ),
    )


def invoke(tmp_path, inputs, *extra):
    output = tmp_path / "review/proposals.csv"
    runs_path, cases_path = inputs
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--runs",
            str(runs_path),
            "--cases-meta",
            str(cases_path),
            "--repo-root",
            str(tmp_path),
            "--output",
            str(output),
            *map(str, extra),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return result, output


def read_proposals(result, output):
    assert result.returncode == 0, result.stderr
    with output.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def test_exact_anchors_propose_strict_and_loose_with_native_pointers(tmp_path):
    static = fixture_run(
        tmp_path,
        "beta",
        "circomspect",
        [
            {
                "bug_title": "TooManyArguments",
                "file": "src/main.circom",
                "position": {"line": 12},
            },
            {
                "bug_title": "UnconstrainedDivision",
                "file": "src/main.circom",
                "position": {"line": 12},
            },
        ],
    )
    picus = fixture_run(
        tmp_path,
        "alpha",
        "picus",
        [
            {
                "bug_title": "Under-Constrained Signal",
                "position": {"signal": "main.out"},
            },
        ],
    )
    civer = fixture_run(
        tmp_path,
        "alpha",
        "circom_civer",
        [
            {
                "bug_title": "Weak-Safety-Violation",
                "position": {"component": "Arithmetic"},
                "metadata": {"params": [8]},
            },
        ],
    )
    anchors = write_csv(
        tmp_path / "anchors.csv",
        ANCHOR_FIELDS,
        [
            anchor(
                static, "UnconstrainedDivision", file="src/main.circom", line=12
            ),
            anchor(picus, "Under-Constrained Signal", signal="main.out"),
            anchor(
                civer,
                "Weak-Safety-Violation",
                component="Arithmetic",
                params="[16]",
            ),
        ],
    )
    inputs = write_inputs(tmp_path, [static, picus, civer], ["beta", "alpha"])
    result, output = invoke(tmp_path, inputs, "--anchors", anchors)
    rows = read_proposals(result, output)
    assert [
        (row["case_id"], row["tool"], row["candidate"]) for row in rows
    ] == [
        ("alpha", "circom_civer", "unknown"),
        ("alpha", "picus", "candidate_loose"),
        ("beta", "circomspect", "candidate_strict"),
    ]
    assert rows[0]["reason"] == "no_matching_native_finding"
    assert rows[1]["case_evidence"] == "fixture-obligation.md"
    assert json.loads(rows[2]["finding_evidence"]) == [
        {
            "finding": str(
                Path(static["raw_findings_path"]).with_name("results.json")
            )
            + "#/findings/1",
            "anchor": "fixture-obligation.md#cause",
        }
    ]
    assert {row["review_status"] for row in rows} == {"review"}
    original = output.read_bytes()
    run_path, case_path = inputs
    write_csv(run_path, RUN_FIELDS, [picus, static, civer])
    result, output = invoke(
        tmp_path, (run_path, case_path), "--anchors", anchors
    )
    assert result.returncode == 0, result.stderr
    assert output.read_bytes() == original


def test_no_guesses_from_generic_rule_basename_or_other_mode(tmp_path):
    direct = fixture_run(
        tmp_path,
        "fixed",
        "circomspect",
        [
            {
                "bug_title": "TooManyArguments",
                "file": "src/main.circom",
                "position": {"line": 12},
            },
            {
                "bug_title": "UnconstrainedDivision",
                "file": "src/main.circom",
                "position": {"line": 12},
            },
        ],
    )
    original = fixture_run(
        tmp_path,
        "fixed",
        "circomspect",
        [
            {
                "bug_title": "UnconstrainedDivision",
                "file": "src/main.circom",
                "position": {"line": 12},
            },
        ],
        mode="original",
    )
    anchors = write_csv(
        tmp_path / "anchors.csv",
        ANCHOR_FIELDS,
        [
            anchor(direct, "TooManyArguments", file="src/main.circom", line=12),
            anchor(
                direct, "UnconstrainedDivision", file="main.circom", line=12
            ),
        ],
    )
    inputs = write_inputs(tmp_path, [direct, original], ["fixed"])
    assert [
        row["reason"]
        for row in read_proposals(
            *invoke(tmp_path, inputs, "--anchors", anchors)
        )
    ] == [
        "no_matching_native_finding",
        "no_case_anchor_for_run",
    ]


def test_unknown_inputs_and_nonreported_rows_are_preserved_or_excluded(
    tmp_path,
):
    some_findings = [{"bug_title": "UnderConstrained"}]
    runs = [
        fixture_run(tmp_path, "absent-evidence", "conscs", None),
        fixture_run(tmp_path, "absent-meta", "conscs", some_findings),
        fixture_run(tmp_path, "no-anchors", "conscs", some_findings),
        fixture_run(
            tmp_path,
            "confirmed-repair",
            "conscs",
            some_findings,
            version="patched",
        ),
        fixture_run(
            tmp_path,
            "failed-proof",
            "ecneproject",
            [{"bug_title": "Unsound-Constraint"}],
        ),
        fixture_run(tmp_path, "inconsistent", "conscs", some_findings)
        | {"n_findings": "5"},
        fixture_run(tmp_path, "unsafe-pointer", "conscs", None)
        | {"raw_findings_path": "labels/raw.txt"},
        fixture_run(tmp_path, "unattempted", "conscs", None, outcome="not_run"),
        fixture_run(tmp_path, "no-report", "conscs", [], outcome="no_report"),
        fixture_run(tmp_path, "failed", "conscs", None, outcome="tool_failure"),
    ]
    inputs = write_inputs(
        tmp_path,
        runs,
        [run["case_id"] for run in runs if run["case_id"] != "absent-meta"],
    )
    proposals = read_proposals(*invoke(tmp_path, inputs))
    assert {row["case_id"]: row["reason"] for row in proposals} == {
        "absent-evidence": "results_missing_or_inconsistent",
        "absent-meta": "missing_case_metadata",
        "no-anchors": "no_case_anchor_for_run",
        "confirmed-repair": "control_requires_review",
        "failed-proof": "ecne_proof_failure_requires_review",
        "inconsistent": "results_missing_or_inconsistent",
        "unsafe-pointer": "missing_results_pointer",
    }
    assert {row["candidate"] for row in proposals} == {"unknown"}
    assert {row["finding_evidence"] for row in proposals} == {"[]"}


def test_duplicate_run_keys_fail_without_an_output(tmp_path):
    run = fixture_run(tmp_path, "duplicate", "conscs", None)
    result, output = invoke(
        tmp_path, write_inputs(tmp_path, [run, run], ["duplicate"])
    )
    assert result.returncode == 1
    assert "duplicate key" in result.stderr
    assert not output.exists()
