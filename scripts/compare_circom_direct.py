#!/usr/bin/env python3
"""Compare historical zkbugs and direct corpus runs by case and tool.

Writes a compact JSON/CSV/Markdown report. No benchmark is executed.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

TOOLS = ("circomspect", "circom_civer", "conscs", "picus", "ecneproject", "zkfuzz")
FIELDS = ("target_id", "mode", "case", "tool", "reference_raw_status", "direct_raw_status",
          "reference_status", "direct_status", "reference_semantic_status", "direct_semantic_status",
          "reference_findings_count", "direct_findings_count",
          "reference_findings_identity", "direct_findings_identity", "shared_failure",
          "reference_raw_log", "direct_raw_log", "reference_r1cs_sha256", "direct_r1cs_sha256",
          "reference_sym_sha256", "direct_sym_sha256")


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def clean(value, root: Path):
    """Normalize machine-specific paths while retaining finding semantics."""
    if isinstance(value, dict):
        return {str(k): clean(v, root) for k, v in sorted(value.items(), key=lambda x: str(x[0]))}
    if isinstance(value, list):
        normalized = [clean(v, root) for v in value]
        return sorted(normalized, key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))
    if isinstance(value, str):
        text = value.replace("\\", "/")
        root_s = str(root.resolve()).replace("\\", "/")
        text = text.replace(root_s, "<WORKSPACE>")
        text = re.sub(
            r"/tmp/zkhydra-circomspect-[A-Za-z0-9_]+",
            "<CIRCOMSPECT_TMP>", text,
        )
        text = re.sub(
            r"/zkhydra/corpora/circom-security/cache/manifest-sources/prepared/"
            r"([^/\s]+)/(?P<mode>direct|original)/[0-9a-f]{20}",
            r"<PREPARED>/\1/\g<mode>", text,
        )
        text = text.replace(
            "/zkhydra/zkbugs/dataset/circom/dependencies/",
            "<ZKBUGS_DEPENDENCIES>/",
        ).replace(
            "/zkhydra/zkbugs/dataset/codebases/circom/",
            "<ZKBUGS_CODEBASES>/",
        ).replace(
            "/zkhydra/zkbugs/dataset/circom/",
            "<ZKBUGS_DATASET>/",
        )
        return text
    return value


def status(raw, parsed, tool_output):
    s = str(raw or "missing").lower()
    if s in {"timeout", "timed_out"}:
        return "timeout"
    if s in {"failed", "failure", "fail", "error"}:
        msg = " ".join(str((tool_output or {}).get(k, "")) for k in ("msg", "stderr", "stdout")).lower()
        if any(x in msg for x in ("input", "missing file", "no such file", "cannot open", "p1000")):
            return "input_error"
        return "tool_error"
    if s in {"success", "no_bugs", "bugs_found", "vulnerable", "safe"}:
        return "completed"
    return s


def semantic_status(raw_status, result, tool_output, explicit_outcome=None, raw_text="", compile_text=""):
    """Classify what happened, separate from the historical summary status."""
    # Picus may exit cleanly while explicitly declining to decide. Preserve
    # that distinct non-result even when the runner recorded tool_error.
    if "cannot determine whether the circuit is properly constrained" in raw_text.lower():
        return "indeterminate"
    # Civer can report a real violation while leaving another component
    # unverified. Its process and corpus summary both say success in that
    # situation, so read the component count before the explicit outcome.
    if (
        str(raw_status or "").lower() == "success"
        and str((result or {}).get("status", "")).lower() == "bugs_found"
        and findings(result)
        and re.search(r"Number of timeout components[^\n]*:\s*[1-9]\d*", raw_text)
    ):
        return "partial_with_findings"
    outcome = str(explicit_outcome or "").lower()
    outcome_map = {
        "input_error": "input_error", "unsupported_profile": "unsupported_profile",
        "tool_error": "tool_error", "timeout": "timeout",
        "completed_with_findings": "completed_with_findings",
        "completed_without_findings": "completed_without_findings",
        "diagnostic_only": "diagnostic_only", "compile_error": "compile_error",
        "partial_with_findings": "partial_with_findings",
        "indeterminate": "indeterminate",
    }
    if outcome in outcome_map:
        return outcome_map[outcome]

    combined = "\n".join((raw_text, compile_text,
                         str((tool_output or {}).get("msg", "")),
                         str((tool_output or {}).get("stdout", "")),
                         str((tool_output or {}).get("stderr", "")))).lower()
    raw = str(raw_status or "missing").lower()
    result_status = str((result or {}).get("status", "")).lower()
    if raw in {"timeout", "timed_out"} or result_status in {"timeout", "timed_out"}:
        return "timeout"
    if re.search(r"p1003|unsupported profile|not supported by the compiler", combined):
        return "unsupported_profile"
    # Circomspect P1000 and similar include/open diagnostics describe an
    # unusable analysis input; they are not security findings.
    if re.search(r"p1000|failed to open file|could not open include", combined):
        return "diagnostic_only"
    if re.search(r"\b(?:t\d{4}|p1008|p1012)\b|previous errors were found", combined) and (
            raw in {"failed", "failure", "fail", "error"} or result_status in {"error", "failed", "failure"}):
        return "compile_error"
    fs = findings(result)
    if result_status in {"error", "failed", "failure"}:
        return "tool_error"
    if raw in {"failed", "failure", "fail", "error"}:
        if any(s in combined for s in ("missing file", "no such file", "cannot open", "not found")):
            return "input_error"
        return "tool_error"
    if result_status in {"no_bugs", "bugs_found", "safe", "vulnerable"}:
        return "completed_with_findings" if fs else "completed_without_findings"
    if raw in {"success", "completed"}:
        return "completed_with_findings" if fs else "completed_without_findings"
    return "missing"


def findings(parsed):
    if not isinstance(parsed, dict):
        return []
    for key in ("findings", "issues", "bugs", "results"):
        val = parsed.get(key)
        if isinstance(val, list):
            return val
    return []


def digest(path: Path):
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def get_tool(case_dir: Path, tool: str, direct: bool):
    td = case_dir / "direct" / tool if direct else case_dir / tool
    out = load_json(td / "tool_output.json")
    parsed = load_json(td / "parsed.json")
    result = load_json(td / "results.json")
    data = parsed if parsed is not None else result
    raw_status = (out or {}).get("status") or (data or {}).get("status") or "missing"
    # results.json is the standardized finding record. parsed.json can contain
    # adapter diagnostics or be absent even when results.json has findings.
    fs = findings(result) if isinstance(result, dict) and isinstance(result.get("findings"), list) else findings(data)
    identity = clean(fs, case_dir.parents[1] if direct else case_dir.parents[1])
    log = (td / "raw.txt")
    return (raw_status, status(raw_status, data, out), len(fs),
            json.dumps(identity, sort_keys=True, ensure_ascii=False), str(log), data, result)


def substantive_findings(identity_json):
    """Drop execution/parser diagnostics when comparing security findings."""
    try:
        items = json.loads(identity_json)
    except (TypeError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    kept = []
    for item in items:
        blob = json.dumps(item, sort_keys=True, ensure_ascii=False).lower()
        if any(marker in blob for marker in ("p1000", "p1008", "p1012", "failed to open file", "parse error")):
            continue
        kept.append(item)
    return kept


def finding_anchors(items):
    """Return finding class/location signatures, ignoring random witness values."""
    anchors = []
    for item in items:
        if not isinstance(item, dict):
            anchors.append(item)
            continue
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        position = item.get("position") if isinstance(item.get("position"), dict) else item.get("position")
        if isinstance(position, dict):
            position = {k: v for k, v in position.items() if v is not None}
        description = item.get("description")
        if isinstance(description, str) and item.get("bug_title") == "Under-Constrained Signal":
            # Picus embeds counterexample values in this one message form.
            # Keep all other numbers: bit widths and bounds can be the bug.
            description = re.sub(
                r"( can be )`[^`]*`( or )`[^`]*`",
                r"\1<value>\2<value>",
                description,
            )
        if isinstance(description, str) and item.get("bug_title") == "Under-Constrained":
            # zkFuzz's expected signal value is chosen by its randomized
            # witness search. Retain the signal name and the full finding in
            # comparison.json; only omit the value from the anchor.
            description = re.sub(
                r"^(Signal `[^`]+` is expected to be )`[^`]+`$",
                r"\1<value>",
                description,
            )
        anchor = {
            "class": {k: item[k] for k in ("bug_title", "unified_bug_title", "title", "category", "rule_id") if k in item},
            "code": metadata.get("code", item.get("code")),
            "file": Path(str(item["file"])).name if item.get("file") else None,
            "position": position,
            "description": description,
        }
        anchors.append(anchor)
    return sorted(anchors, key=lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False))


def ambiguous_filenames(items):
    """Identify findings whose basename cannot uniquely identify a source file."""
    paths = {}
    for item in items:
        if not isinstance(item, dict) or not item.get("file"):
            continue
        path = str(item["file"])
        paths.setdefault(Path(path).name, set()).add(path)
    return {name: sorted(values) for name, values in paths.items() if len(values) > 1}


def is_shared_failure(reference_semantic, direct_semantic):
    failures = {
        "input_error", "unsupported_profile", "tool_error", "timeout",
        "diagnostic_only", "compile_error", "indeterminate",
    }
    return reference_semantic == direct_semantic and reference_semantic in failures


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference", type=Path, default=Path("output/zkbugs-run"))
    ap.add_argument("--direct", type=Path, default=Path("output/circom-security-direct"))
    ap.add_argument("--out", type=Path, default=Path("output/circom-security-comparison-new"))
    args = ap.parse_args()
    ref, direct = args.reference.resolve(), args.direct.resolve()
    summary = load_json(direct / "summary.json") or {}
    reference_summary = load_json(ref / "summary.json") or {}
    reference_targets = {x.get("bug_name"): x for x in reference_summary.get("bugs", [])}
    targets = {x.get("case"): x for x in summary.get("targets", []) if x.get("case") and x.get("target_id")}
    common = sorted(set(targets) & {p.name for p in ref.iterdir() if p.is_dir()})
    if len(common) != 30:
        raise SystemExit(f"Expected 30 common cases, found {len(common)}: {common}")
    rows = []
    for case in common:
        t = targets[case]
        rd, dd = ref / case, direct / case
        for tool in TOOLS:
            rr, rn, rc, ri, rl, rdata, rresult = get_tool(rd, tool, False)
            dr, dn, dc, di, dl, ddata, dresult = get_tool(dd, tool, True)
            dsummary = t.get("tools", {}).get(tool, {})
            rsummary = reference_targets.get(case, {}).get("tools", {}).get(tool, {})
            # Match the benchmark's reported finding counts; retain normalized
            # finding objects separately so parser diagnostic/count discrepancies
            # remain inspectable.
            if isinstance(rsummary.get("findings_count"), int):
                rc = rsummary["findings_count"]
            if isinstance(dsummary.get("findings_count"), int):
                dc = dsummary["findings_count"]
            if rsummary.get("status"):
                rn = status(rsummary["status"], rdata, None)
            if dsummary.get("status"):
                dn = status(dsummary["status"], ddata, None)
            # Prefer explicit corpus outcomes (present in newer target records),
            # then summary + raw output/log evidence for semantic classification.
            old_target = load_json(rd / "target.json") or {}
            new_target = load_json(dd / "direct" / "target.json") or {}
            outcome_r = (old_target.get("tools", {}).get(tool, {}) or {}).get("outcome") or rsummary.get("outcome")
            outcome_d = (new_target.get("tools", {}).get(tool, {}) or {}).get("outcome") or dsummary.get("outcome")
            rs = semantic_status(rr, rresult, load_json(rd / tool / "tool_output.json"), outcome_r,
                                 (rd / tool / "raw.txt").read_text(errors="replace") if (rd / tool / "raw.txt").exists() else "",
                                 (rd / "scratch/compile.log").read_text(errors="replace") if tool in {"picus", "conscs", "ecneproject"} and (rd / "scratch/compile.log").exists() else "")
            ds = semantic_status(dr, dresult, load_json(dd / "direct" / tool / "tool_output.json"), outcome_d,
                                 (dd / "direct" / tool / "raw.txt").read_text(errors="replace") if (dd / "direct" / tool / "raw.txt").exists() else "",
                                 (dd / "direct/scratch/compile.log").read_text(errors="replace") if tool in {"picus", "conscs", "ecneproject"} and (dd / "direct/scratch/compile.log").exists() else "")
            shared_failure = is_shared_failure(rs, ds)
            def filehash(path): return digest(path)
            row = {
                "target_id": t["target_id"], "mode": "direct", "case": case, "tool": tool,
                "reference_raw_status": rr, "direct_raw_status": dr,
                "reference_status": rn, "direct_status": dn,
                "reference_semantic_status": rs, "direct_semantic_status": ds,
                "reference_findings_count": rc, "direct_findings_count": dc,
                "reference_findings_identity": ri, "direct_findings_identity": di,
                "shared_failure": str(shared_failure).lower(),
                "reference_raw_log": str((rd / tool / "raw.txt").relative_to(ref.parent)),
                "direct_raw_log": str((dd / "direct" / tool / "raw.txt").relative_to(direct.parent)),
                "reference_r1cs_sha256": filehash(rd / "scratch" / "circuit.r1cs"),
                "direct_r1cs_sha256": filehash(dd / "direct" / "scratch" / "circuit.r1cs"),
                "reference_sym_sha256": filehash(rd / "scratch" / "circuit.sym"),
                "direct_sym_sha256": filehash(dd / "direct" / "scratch" / "circuit.sym"),
            }
            rows.append(row)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "comparison.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n")
    with (args.out / "comparison.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(rows)
    cells = sum(r["reference_status"] == r["direct_status"] and r["reference_findings_count"] == r["direct_findings_count"] for r in rows)
    # Case-level equality computed explicitly to avoid relying on incidental ordering.
    by_case = {c: [r for r in rows if r["case"] == c] for c in common}
    identical_cases = sum(all(x["reference_status"] == x["direct_status"] and x["reference_findings_count"] == x["direct_findings_count"] for x in by_case[c]) for c in common)
    r1cs_equal = sum(bool(by_case[c][0]["reference_r1cs_sha256"]) and by_case[c][0]["reference_r1cs_sha256"] == by_case[c][0]["direct_r1cs_sha256"] for c in common)
    sym_equal = sum(bool(by_case[c][0]["reference_sym_sha256"]) and by_case[c][0]["reference_sym_sha256"] == by_case[c][0]["direct_sym_sha256"] for c in common)
    identity_differences = []
    anchor_differences = []
    for r in rows:
        rf = substantive_findings(r["reference_findings_identity"])
        df = substantive_findings(r["direct_findings_identity"])
        if rf != df:
            identity_differences.append((r, len(rf), len(df)))
        if finding_anchors(rf) != finding_anchors(df):
            anchor_differences.append((r, len(finding_anchors(rf)), len(finding_anchors(df))))
    ref_semantic = Counter(r["reference_semantic_status"] for r in rows)
    direct_semantic = Counter(r["direct_semantic_status"] for r in rows)
    diagnostic_cells = [r for r in rows if "diagnostic_only" in (r["reference_semantic_status"], r["direct_semantic_status"])]
    ambiguous_cells = [
        r for r in rows
        if ambiguous_filenames(substantive_findings(r["reference_findings_identity"]))
        or ambiguous_filenames(substantive_findings(r["direct_findings_identity"]))
    ]
    semantic_text = lambda counts: ", ".join(f"{k}={counts[k]}" for k in sorted(counts))
    diagnostic_examples = ", ".join(f"{r['target_id']}/{r['tool']}" for r in diagnostic_cells[:8]) or "none"
    lines = [
        "# Direct comparison",
        "",
        f"Reference: `{ref}`; corpus: `{direct}`.",
        f"Cases: {len(common)}; tool cells: {len(rows)} (expected 30 × 6).",
        f"Cells matching normalized status and findings count: {cells}/{len(rows)}.",
        f"Cases matching across all six tools: {identical_cases}/{len(common)}.",
        f"Cases with byte-identical available R1CS: {r1cs_equal}/{len(common)}; "
        f"SYM: {sym_equal}/{len(common)}.",
        "Finding class/location mismatches (excluding execution diagnostics "
        f"and randomized witness values): {len(anchor_differences)} tool cells.",
        f"Full standardized finding payloads differ in {len(identity_differences)} "
        "cells; some differences are only source path layouts or generated "
        "counterexample values.",
        "",
        f"Semantic status counts (reference): {semantic_text(ref_semantic)}.",
        f"Semantic status counts (direct): {semantic_text(direct_semantic)}.",
        f"Diagnostic-only cells: {len(diagnostic_cells)} ({diagnostic_examples}).",
        f"Cells with ambiguous finding basenames: {len(ambiguous_cells)}.",
        f"Comparator SHA-256: `{digest(Path(__file__).resolve())}`.",
        "",
        "The summary-based `reference_status` and `direct_status` fields "
        "report this pair's observed status and finding count. Separate "
        "`*_semantic_status` fields use explicit corpus outcomes when available, "
        "otherwise tool_output.json, results.json, raw.txt, and compile.log. "
        "Cases join by case name and direct mode; target_id comes from the "
        "corpus manifest. Hashes are SHA-256 of available scratch artifacts. "
        "Finding identities use standardized results.json findings where "
        "available, with volatile path prefixes normalized and list ordering sorted. "
        "The full normalized identities retain relative source paths; "
        "class/location anchors use basenames and flag cells where a basename "
        "refers to multiple files. Anchor equality is necessary but does not "
        "by itself prove source-file equivalence. "
        "P1000/P1008/P1012 and file-open/parse diagnostics are excluded from "
        "substantive identity comparisons; other findings retain their categories. "
        "A Civer finding with internally timed-out components is marked "
        "partial_with_findings rather than a complete analysis. "
        "Picus's explicit inability to decide is marked indeterminate. "
        "The CSV and JSON retain all cells and full standardized finding payloads.",
    ]
    if anchor_differences:
        lines += ["", "| target_id | case | tool | reference finding classes | direct finding classes |", "|---|---|---|---:|---:|"]
        lines += [f"| {r['target_id']} | {r['case']} | {r['tool']} | {rn} | {dn} |" for r, rn, dn in anchor_differences]
    (args.out / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {len(rows)} rows for {len(common)} cases to {args.out}")


if __name__ == "__main__":
    main()
