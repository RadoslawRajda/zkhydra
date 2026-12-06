#!/usr/bin/env python3
"""Audit frozen P5–P7 from saved run evidence. No tool execution or labels."""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.detection_gap.parse_runs import (  # noqa: E402
    HEAD,
    IMAGE,
    MANIFEST_HASH,
    RUNS,
    TOOLS,
    load,
)
from zkhydra.tools.base import StandardizedBugCategory  # noqa: E402
from zkhydra.tools.circomspect import CS_MAPPING  # noqa: E402

ARTIFACT_TOOLS = {"conscs", "picus", "ecneproject"}
MODES = ("direct", "original")
YES, NO, UNKNOWN, NA = "yes", "no", "unknown", "not_applicable"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
COMPILER_ERRORS = {
    "P1000": "source_parse_or_file_error",
    "P1003": "unsupported_source_pragma",
    "P1012": "illegal_source_expression",
    "P1014": "include_not_found",
    "T2012": "source_type_error",
}


def artifact_analysis_call(tool, command, precompile):
    """Match the adapter's *analysis-only* R1CS invocation, never its source fallback."""
    if precompile != "compiled" or not command:
        return False
    if tool == "conscs":
        return (
            len(command) > 2
            and Path(command[1]).name == "analyze_circuit.py"
            and command[2].endswith(".r1cs")
        )
    if tool == "picus":
        return (
            len(command) == 2
            and Path(command[0]).name == "run-picus"
            and command[1].endswith(".r1cs")
        )
    if tool == "ecneproject":
        return any(Path(arg).name == "Ecne.jl" for arg in command) and any(
            arg == "--r1cs" and value.endswith(".r1cs")
            for arg, value in zip(command, command[1:], strict=False)
        )
    return False


def symbolic_evidence(tool, stream, output, parsed):
    """Return affirmative entry marker, endpoint reasons, and observed terminal verdict."""
    positive = []
    terminal = ""
    marker = ""
    if tool == "conscs":
        # ConsCS saves its result file as msg. An empty parsed findings list
        # can represent a definite CONSTRAINED verdict or no verdict at all.
        verdicts = {
            v.strip().upper()
            for v in re.findall(r"^\*\* result:[ \t]*([^\n]*)", output.get("msg") or "", re.M)
        }
        verdicts.update(str(f.get("type") or "").upper() for f in parsed.get("findings", []))
        if "NOT SURE" in verdicts:
            positive.append("conscs_not_sure")
        if "TIMEOUT" in verdicts or "TIME OUT" in verdicts:
            positive.append("conscs_solver_timeout")
        if verdicts and all(
            v.rstrip("!") in {"CONSTRAINED", "UNDER-CONSTRAINED"} for v in verdicts
        ):
            terminal = "conscs_definite_result"
        if verdicts or "parse done" in stream:
            marker = "conscs_result_or_parse_done"
    elif tool == "picus":
        verdict = parsed.get("result")
        if (
            verdict == "Tool cannot determine whether the circuit is properly constrained"
            or re.search(
                r"^Cannot determine whether the circuit is properly constrained\s*$",
                stream,
                re.M,
            )
        ):
            positive.append("picus_cannot_determine")
        if verdict in ("Properly Constrained", "Underconstrained"):
            terminal = "picus_definite_result"
        if positive or terminal:
            marker = "picus_native_verdict"
    elif tool == "ecneproject":
        status = parsed.get("constraint_status")
        if status in ("sound", "unsound"):
            terminal = "ecne_potential_unsoundness" if status == "unsound" else "ecne_sound"
        if terminal or re.search(
            r"Reading Constraints|setup solver|solveWithTrustedFunctions",
            stream,
        ):
            marker = "ecne_constraint_reader_or_solver"
    elif tool == "circom_civer":
        stats = parsed.get("stats") or {}
        # The outer timeout may preserve partial tool output without parsed.json.
        counts = [
            int(x) for x in re.findall(r"Number of timeout components[^\n:]*:\s*([0-9]+)", stream)
        ]
        if stats.get("timeout") is not None:
            counts.append(stats["timeout"])
        if any(c > 0 for c in counts) or parsed.get("timed_out_components"):
            positive.append("civer_component_timeout")
        verdicts = (stats.get("verified") or 0) + (stats.get("failed") or 0)
        if verdicts and counts and max(counts) == 0:
            terminal = "civer_resolved_component_summary"
        if (
            positive
            or verdicts
            or "CIVER VERIFICATION RESULTS" in stream
            or re.search(r"checking weak-safety|Checking the weak-safety", stream, re.I)
        ):
            marker = "civer_weak_safety_evidence"
    return marker, positive, terminal


def side_values(tool, outcome, precompile):
    return {
        "native_outcome": outcome,
        "native_status": "",
        "precompile": precompile,
        "analyzer_call": UNKNOWN,
        "process_status": "",
        "return_code": "",
        "logged_outer_timeout_s": "",
        "analysis_entry": UNKNOWN,
        "stage": "unknown",
        "evidence": "",
        "timeout": "",
        "p6": UNKNOWN,
        "p7": UNKNOWN if TOOLS[tool] == "symbolic" else NA,
        "p7_reason": "",
        "ecne_potential_unsoundness": "",
    }


def classify(tool, target, output, parsed, run_log=""):
    native = target["tools"][tool]
    row = side_values(tool, native["outcome"], target["precompile"])
    row["native_status"] = native["status"]
    if output is None:
        if (
            tool in ARTIFACT_TOOLS
            and target["precompile"] in ("failed", "timeout")
            and native.get("error") == "shared circuit compilation failed"
        ):
            row.update(
                analyzer_call=NO,
                analysis_entry=NO,
                stage="shared_compilation",
                evidence="target.shared_compile_short_circuit",
                p6=YES,
                p7=NA,
            )
            if target["precompile"] == "timeout":
                row["timeout"] = "shared_compile_timeout"
        else:
            row["evidence"] = "tool_output_unavailable"
        return row

    status = output["status"]
    command = output.get("command") or []
    row.update(process_status=status, return_code=output.get("return_code"))
    deadline = re.search(rf"\b{re.escape(tool)}: timed out after (\d+)s\b", run_log)
    row["logged_outer_timeout_s"] = int(deadline[1]) if deadline else ""
    if deadline and status != "timeout":
        raise ValueError(f"Conflicting outer timeout evidence for {tool}")
    if command and output.get("return_code") is not None:
        if Path(command[0]).name == "circom":
            row.update(
                analyzer_call=NO,
                analysis_entry=NO,
                stage="adapter_compilation",
                evidence="circom_compiler_process",
                p7=NA,
            )
            if status in ("timeout", "fail"):
                row["p6"] = YES
            if status == "timeout":
                row["timeout"] = "adapter_compile_timeout"
            return row
        row["analyzer_call"] = YES
    # Successful Ecne jobs can save hundreds of MB of progress output. Their
    # final native verdict already identifies the analysis phase.
    stream = ""
    if tool != "ecneproject" or parsed.get("constraint_status") not in {"sound", "unsound"}:
        stream = ANSI.sub("", "\n".join(output.get(k) or "" for k in ("stdout", "stderr")))
    codes = set(re.findall(r"^\s*error\[([A-Z0-9]+)\]", stream, re.M))
    errors = sorted(codes & COMPILER_ERRORS.keys())
    failed_frontend = native["status"] == "failed" or parsed.get("status") == "error"
    if failed_frontend and errors and tool not in ARTIFACT_TOOLS:
        row.update(
            analysis_entry=NO,
            stage="source_frontend",
            evidence="|".join(f"{code}.{COMPILER_ERRORS[code]}" for code in errors),
            p6=YES,
            p7=NA,
        )
        return row

    marker, positive, terminal = symbolic_evidence(tool, stream, output, parsed)
    if tool == "circomspect" and parsed.get("status") == "success":
        marker = "circomspect_successful_parse"
    if tool == "zkfuzz":
        if parsed.get("result") in ("found_bug", "found_no_bug"):
            marker = "zkfuzz_search_result"
        elif "Generation:" in stream or "Scanning TCCT Instances" in stream:
            marker = "zkfuzz_search_or_tcct_scan"
    if (
        not marker
        and row["analyzer_call"] == YES
        and artifact_analysis_call(tool, command, target["precompile"])
    ):
        marker = "dedicated_r1cs_analyzer_process"

    if marker:
        row.update(stage="analysis", analysis_entry=YES, evidence=marker, p6=NO)
    else:
        row["evidence"] = "no_phase_specific_evidence"
        if "template instances" in stream:
            row["evidence"] = "template_instances_only"
        elif "Gathering Trace/Side Constraints" in stream:
            row["evidence"] = "zkfuzz_gathering_before_search"
    if status == "timeout":
        row["timeout"] = "outer_analysis_timeout" if marker else "outer_stage_unknown"
        if marker and row["p7"] != NA:
            positive.append("outer_analysis_timeout")
    if positive or terminal:
        row["p7"] = YES if positive else NO
        row["p7_reason"] = "|".join(positive) if positive else terminal
    elif row["p7"] != NA:
        row["p7_reason"] = "verdict_unavailable" if marker else "stage_unknown"
    timeouts = [p for p in positive if p.endswith("_timeout") and p != "outer_analysis_timeout"]
    if timeouts:
        row["timeout"] = "|".join(filter(None, [row["timeout"], *timeouts]))
    if tool == "ecneproject":
        row["ecne_potential_unsoundness"] = (
            YES if terminal == "ecne_potential_unsoundness" else (NO if terminal else UNKNOWN)
        )
    return row


def static_audit(parsed, uniform, raw):
    """Audit the uniform fields against the recognized rule table and native text."""
    row = {
        "parse_status": parsed.get("status", UNKNOWN),
        "uniform_status": uniform.get("status", ""),
        "native_headers": 0,
        "uniform_diagnostics": 0,
        "compliant": 0,
        "violations": 0,
        "uncorroborated": 0,
        "violation_indices": "",
        "uncorroborated_indices": "",
        "notes_only": NA,
        "notes_status": NA,
        "all_categories_warning": NA,
    }
    if row["parse_status"] != "success":
        return row
    if "findings" not in uniform:
        raise ValueError("Missing uniform findings for a successful Circomspect parse")
    # Match the raw diagnostic to the location on its following source-label line.
    text = ANSI.sub("", raw)
    headers = list(re.finditer(r"^[ \t]*(warning|note|error)\[([A-Z0-9]+)\]:[^\n]*", text, re.M))
    locations = Counter()
    for header in headers:
        location = re.match(
            r"\n[ \t│┌─╭╴]*([^\n]+?):(\d+):(\d+)[ \t]*$",
            text[header.end() :],
            re.M,
        )
        if location:
            file, line, col = location.groups()
            locations[(header[2], file.strip(), int(line), int(col))] += 1
    bad, unknown = [], []
    findings = uniform["findings"]
    for index, finding in enumerate(findings):
        code = (finding.get("metadata") or {}).get("code")
        position = finding.get("position") or {}
        file, line, col = (
            finding.get("file"),
            position.get("line"),
            position.get("column"),
        )
        if (
            code not in CS_MAPPING
            or not isinstance(file, str)
            or not file.strip()
            or type(line) is not int
            or line < 1
            or type(col) is not int
            or col < 1
        ):
            bad.append(str(index))
        elif locations[(code, file, line, col)]:
            locations[(code, file, line, col)] -= 1
        else:
            unknown.append(str(index))
    notes_only = bool(headers) and all(h[1] == "note" and h[2] in CS_MAPPING for h in headers)
    row.update(
        native_headers=len(headers),
        uniform_diagnostics=len(findings),
        compliant=len(findings) - len(bad) - len(unknown),
        violations=len(bad),
        uncorroborated=len(unknown),
        violation_indices="|".join(bad),
        uncorroborated_indices="|".join(unknown),
        notes_only=YES if notes_only else NO,
    )
    if notes_only:
        row["notes_status"] = (
            YES
            if row["uniform_status"] == "bugs_found"
            else NO
            if row["uniform_status"]
            else UNKNOWN
        )
        row["all_categories_warning"] = (
            YES
            if findings
            and all(f.get("unified_bug_title") == StandardizedBugCategory.WARNING for f in findings)
            else NO
        )
    return row


def rate_bounds(rows, field):
    counts = Counter(r[field] for r in rows)
    if set(counts) - {YES, NO, UNKNOWN}:
        raise ValueError(f"Ineligible endpoint in denominator: {field}")
    bounds = [counts[YES], counts[YES] + counts[UNKNOWN]]
    return {
        "positive": counts[YES],
        "negative": counts[NO],
        "unknown": counts[UNKNOWN],
        "numerator_bounds": bounds,
        "proportion_bounds": [n / len(rows) for n in bounds] if rows else None,
    }


def contrast(rows, endpoint):
    direct = rate_bounds(rows, f"direct_{endpoint}")
    original = rate_bounds(rows, f"original_{endpoint}")
    lo = original["numerator_bounds"][0] - direct["numerator_bounds"][1]
    hi = original["numerator_bounds"][1] - direct["numerator_bounds"][0]
    status = (
        "untested"
        if not rows
        else "confirmed"
        if lo > 0
        else "contradicted"
        if hi <= 0
        else "inconclusive"
    )
    return {
        "common_denominator": len(rows),
        "direct": direct,
        "original": original,
        "original_minus_direct_numerator_bounds": [lo, hi],
        "original_minus_direct_proportion_bounds": [lo / len(rows), hi / len(rows)]
        if rows
        else None,
        "status": status,
    }


def universal(yes, no, unknown):
    status = (
        "contradicted" if no else "inconclusive" if unknown else "confirmed" if yes else "untested"
    )
    return {
        "denominator": yes + no + unknown,
        "compliant": yes,
        "contrary": no,
        "unknown": unknown,
        "status": status,
    }


def summarize(pairs, static, exclusions):
    a = universal(
        sum(r["compliant"] for r in static),
        sum(r["violations"] for r in static),
        sum(r["uncorroborated"] for r in static),
    )
    notes = Counter(r["notes_status"] for r in static)
    b = universal(notes[YES], notes[NO], notes[UNKNOWN])
    clauses = {a["status"], b["status"]}
    p5 = {
        "status": "contradicted"
        if "contradicted" in clauses
        else "confirmed"
        if clauses == {"confirmed"}
        else "untested"
        if clauses == {"untested"}
        else "inconclusive",
        "diagnostics": a,
        "notes_only_status": b,
        "notes_only_all_warning": sum(r["all_categories_warning"] == YES for r in static),
        "parse_status_counts": dict(Counter(r["parse_status"] for r in static)),
    }
    result = {"P5": p5, "scope_exclusions": dict(exclusions)}
    for ep in ("p6", "p7"):
        tools = [t for t in TOOLS if ep == "p6" or TOOLS[t] == "symbolic"]
        population = [r for r in pairs if r["tool"] in tools]
        eligible = [r for r in population if r[f"{ep}_eligibility"] == "included"]
        section = contrast(eligible, ep)
        section["exclusions"] = dict(
            Counter(
                r[f"{ep}_eligibility"] for r in population if r[f"{ep}_eligibility"] != "included"
            )
        )
        section["unknown_stage_pairs_in_population"] = sum(
            any(r[f"{m}_analysis_entry"] == UNKNOWN for m in MODES) for r in population
        )
        section["by_tool"] = {}
        for tool in tools:
            tr = [r for r in eligible if r["tool"] == tool]
            detail = {key: value for key, value in contrast(tr, ep).items() if key != "status"}
            detail["exclusions"] = dict(
                Counter(
                    r[f"{ep}_eligibility"]
                    for r in population
                    if r["tool"] == tool and r[f"{ep}_eligibility"] != "included"
                )
            )
            for mode in MODES:
                detail[mode]["unknown_stage"] = sum(
                    r[f"{mode}_analysis_entry"] == UNKNOWN for r in tr
                )
                if ep == "p7":
                    reasons = Counter(
                        reason for r in tr for reason in r[f"{mode}_p7_reason"].split("|")
                    )
                    detail[mode]["reasons"] = dict(reasons)
            section["by_tool"][tool] = detail
        result[ep.upper()] = section
    return result


def inspect_run(row, raw_root):
    case, tool, mode = row["case_id"], row["tool"], row["mode"]
    relative = Path(row["run_id"]) / case / mode
    directory = raw_root / relative
    target = load(directory / "target.json")
    if target["case"] != case or target["mode"] != mode:
        raise ValueError(f"Incorrect target identity: {directory}")

    def read_optional(name):
        path = directory / tool / name
        return load(path) if path.is_file() else {}

    def source(name):
        if (directory / name).is_file():
            return (Path("data/raw/output") / relative / name).as_posix()
        return ""

    paths = {
        "target_path": source("target.json"),
        "run_log_path": source("run.log"),
        "compile_log_path": source("scratch/compile.log"),
        "tool_output_path": source(f"{tool}/tool_output.json"),
        "raw_path": source(f"{tool}/raw.txt"),
        "parsed_path": source(f"{tool}/parsed.json"),
    }
    if row["provenance"] != paths["target_path"]:
        raise ValueError(f"Incorrect normalized provenance: {directory}")
    output = read_optional("tool_output.json") or None
    if row["completeness"] == "recorded_output" and output is None:
        raise ValueError(f"Recorded output missing from snapshot: {directory / tool}")
    parsed = read_optional("parsed.json")
    run_log = (directory / "run.log").read_text() if paths["run_log_path"] else ""
    side = classify(tool, target, output, parsed, run_log)
    side.update(paths)
    if tool != "circomspect":
        return side, None
    raw = (directory / tool / "raw.txt").read_text() if paths["raw_path"] else ""
    audit = dict(
        case_id=case,
        mode=mode,
        input_scope=row["input_scope"],
        **static_audit(parsed, read_optional("results.json"), raw),
        **paths,
        results_path=source(f"{tool}/results.json"),
    )
    return side, audit


def generate(runs_path, raw_root):
    with runs_path.open(newline="", encoding="utf-8") as f:
        runs = [r for r in csv.DictReader(f) if r["version"] == "vulnerable"]
    by_pair = defaultdict(dict)
    audits = []
    excluded = Counter()
    expected = set()
    for mode, name in RUNS.items():
        summary = load(raw_root / name / "summary.json")
        env = summary["run"]
        if (
            summary["mode"] != mode
            or env["timeout_seconds"] != 600
            or (env["git_head"], env["image_id"], env["manifest_sha256"])
            != (HEAD, IMAGE, MANIFEST_HASH)
            or set(env["tools"]) != set(TOOLS)
        ):
            raise ValueError(f"Unexpected nominal budget, tools or run identity for {name}")
        expected.update(
            (target["case"], mode, tool) for target in summary["targets"] for tool in TOOLS
        )
    observed = set()
    scopes = {}
    for r in runs:
        mode, tool, case, scope = (r[k] for k in ("mode", "tool", "case_id", "input_scope"))
        if (
            scope not in {"full_project", "local_wrapper", "unavailable"}
            or scopes.setdefault(case, scope) != scope
        ):
            raise ValueError(f"Inconsistent original scope: {case}")
        name = RUNS[mode]
        key = (case, mode, tool)
        if key in observed or r["run_id"] != name:
            raise ValueError(f"Duplicate row or unexpected run ID: {key}")
        observed.add(key)
        attempted = r["raw_outcome"] != "not_run"
        if attempted != (key in expected):
            raise ValueError(f"Normalized attempt differs from run summary: {key}")
        if mode == "original" and scope != "full_project":
            excluded[scope] += 1
        if not attempted:
            if scope == "full_project":
                side = side_values(tool, "not_run", NA)
                side.update(
                    analyzer_call=NO,
                    analysis_entry=NO,
                    stage="not_run",
                    evidence=r["not_run_reason"],
                    p6=NA,
                    p7=NA,
                )
                by_pair[(case, tool)][mode] = side
            continue
        if scope != "full_project" and tool != "circomspect":
            continue
        side, audit = inspect_run(r, raw_root)
        if audit:
            audits.append(audit)
        if scope == "full_project":
            by_pair[(case, tool)][mode] = side
    all_rows = {(case, mode, tool) for case in scopes for mode in MODES for tool in TOOLS}
    if not expected <= observed or observed != all_rows:
        raise ValueError("Missing or unexpected normalized case/tool/mode row")
    pairs = []
    for (case, tool), sides in sorted(by_pair.items()):
        if set(sides) != set(MODES):
            raise ValueError(f"Full-project pair missing a side: {case}, {tool}")
        entry = [sides[m]["analysis_entry"] for m in MODES]
        attempted = all(sides[m]["native_outcome"] != "not_run" for m in MODES)
        eligibility = "included"
        if TOOLS[tool] != "symbolic":
            eligibility = "non_symbolic"
        elif not attempted:
            eligibility = "not_jointly_attempted"
        elif NO in entry:
            eligibility = "analysis_not_reached"
        elif UNKNOWN in entry:
            eligibility = "analysis_entry_unknown"
        row = {
            "case_id": case,
            "tool": tool,
            "original_input_scope": "full_project",
            "p6_eligibility": "included" if attempted else "not_jointly_attempted",
            "p7_eligibility": eligibility,
        }
        for mode in MODES:
            row.update({f"{mode}_{k}": v for k, v in sides[mode].items()})
        pairs.append(row)
    return (
        pairs,
        sorted(audits, key=lambda a: (a["case_id"], a["mode"])),
        excluded,
    )


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
        fields = dict.fromkeys(key for row in rows for key in row)
        writer = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=ROOT / "results/runs.csv")
    parser.add_argument("--raw-root", type=Path, default=ROOT / "data/raw/output")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results/operability")
    args = parser.parse_args()
    pairs, audits, excluded = generate(args.runs, args.raw_root)
    summary = summarize(pairs, audits, excluded)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_csv(args.output_dir / "paired_ledger.csv", pairs)
    write_csv(args.output_dir / "static_audit.csv", audits)
    (args.output_dir / "endpoints.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n"
    )
    for key in ("P5", "P6", "P7"):
        print(key, summary[key]["status"])


if __name__ == "__main__":
    main()
