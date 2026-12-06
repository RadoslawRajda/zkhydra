"""Independent, read-only cross-check of the two frozen operational runs."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results/operability"
MODES = ("direct", "original")
ARTIFACT = {"conscs", "ecneproject", "picus"}
SYMBOLIC = ARTIFACT | {"circom_civer"}


def read_json(path):
    return json.loads(path.read_bytes())


def rows(name):
    with (RESULTS / name).open(newline="") as stream:
        return list(csv.DictReader(stream))


def static_counts(directory):
    parsed = read_json(directory / "parsed.json")
    result = read_json(directory / "results.json")
    if parsed["status"] == "error":
        return "error", 0, False
    assert parsed["status"] == "success"
    text = (directory / "raw.txt").read_text()
    headers = re.findall(r"^\s*(note|warning|error)\[([^\]]+)\]:", text, re.M)
    recognized = {f"CS{i:04d}" for i in range(1, 19)} | {"CA01"}
    fields = Counter()
    for match in re.finditer(
        r"^(?:note|warning|error)\[(\w+)\]:[^\n]*\n[^\n]*?┌─ ([^\n]+):(\d+):(\d+)$",
        text,
        re.M,
    ):
        code, source, line, column = match.groups()
        fields[(code, source, int(line), int(column))] += 1
    diagnostics = result["findings"]
    for item in diagnostics:
        key = (
            item["metadata"]["code"],
            item["file"],
            item["position"]["line"],
            item["position"]["column"],
        )
        assert key[0] in recognized and key[1] and min(key[2:]) >= 1
        assert fields[key] > 0, (directory, key)
        fields.subtract([key])
    notes = bool(headers) and all(
        level == "note" and code in recognized for level, code in headers
    )
    if notes:
        assert result["status"] == "bugs_found" and diagnostics
        assert all(
            f["unified_bug_title"] == "Warning (Other -- probably not a bug)"
            for f in diagnostics
        )
    return "success", len(diagnostics), notes


def two_endpoints(target, directory, tool):
    """Apply observed raw markers to this snapshot. P7 is meaningful for joint entry only."""
    native = target["tools"][tool]
    if native["error"] == "shared circuit compilation failed":
        assert (
            tool in ARTIFACT
            and not (directory / tool / "tool_output.json").exists()
        )
        compile_log = (directory / "scratch/compile.log").read_text()
        assert {"failed": "T2012", "timeout": "circom compile timed out"}[
            target["precompile"]
        ] in compile_log
        return "yes", "not_applicable"
    parsed_path = directory / tool / "parsed.json"
    parsed = read_json(parsed_path) if parsed_path.is_file() else {}
    if tool == "ecneproject" and parsed.get("constraint_status") in {
        "sound",
        "unsound",
    }:
        return "no", "no"
    output = read_json(directory / tool / "tool_output.json")
    text = re.sub(
        r"\x1b\[[0-9;]*[a-zA-Z]",
        "",
        "\n".join(output[k] or "" for k in ("stdout", "stderr")),
    )
    if tool in ARTIFACT:
        assert target["precompile"] == "compiled"
        cmd = output["command"]
        program = {
            "picus": "run-picus",
            "conscs": "analyze_circuit.py",
            "ecneproject": "Ecne.jl",
        }[tool]
        assert program in {Path(arg).name for arg in cmd} and any(
            arg.endswith(".r1cs") for arg in cmd
        )
        if output["status"] == "timeout":
            assert (
                f"{tool}: timed out after 600s"
                in (directory / "run.log").read_text()
            )
            return "no", "yes"
        if tool == "conscs":
            labels = re.findall(r"^\*\* result:([^\n]*)", output["msg"], re.M)
            if labels:
                assert len(labels) == 1
                verdict = labels[0].strip().rstrip("!")
                if verdict == "NOT SURE":
                    return "no", "yes"
                if verdict in {"CONSTRAINED", "UNDER-CONSTRAINED"}:
                    return "no", "no"
        if tool == "picus":
            if (
                "Cannot determine whether the circuit is properly constrained"
                in text
            ):
                return "no", "yes"
            if parsed.get("result") in {
                "Underconstrained",
                "Properly Constrained",
            }:
                return "no", "no"
        return "no", "unknown"
    if re.search(r"^\s*error\[(P1000|P1003|P1012|T2012)\]", text, re.M):
        assert native["status"] == "failed"
        return "yes", "not_applicable"
    if tool == "circom_civer":
        match = re.search(
            r"Number of timeout components \(weak-safety\): (\d+)", text
        )
        if match:
            return "no", "yes" if int(match[1]) else "no"
        assert (
            "template instances" in text
            and "CIVER VERIFICATION RESULTS" not in text
        )
        return "unknown", "unknown"
    if tool == "circomspect":
        assert parsed["status"] == "success"
        return "no", "not_applicable"
    assert tool == "zkfuzz"
    if "Scanning TCCT Instances" in text or "Generation:" in text:
        return "no", "not_applicable"
    assert "Gathering Trace/Side Constraints" in text
    return "unknown", "not_applicable"


def check_paths(raw, ledger, indexed, paths):
    for field, value in ledger.items():
        if not field.endswith("_path"):
            continue
        parts = field.removesuffix("_path").split("_", 1)
        if parts[0] in MODES:
            mode, kind = parts
        else:
            mode, kind = ledger["mode"], field.removesuffix("_path")
        base = indexed[mode, ledger["case_id"]][0]
        tool = ledger.get("tool", "circomspect")
        suffix = {
            "target": "target.json",
            "run_log": "run.log",
            "compile_log": "scratch/compile.log",
            "raw": f"{tool}/raw.txt",
            "tool_output": f"{tool}/tool_output.json",
            "parsed": f"{tool}/parsed.json",
            "results": f"{tool}/results.json",
        }[kind]
        relative = (base / suffix).relative_to(raw)
        expected = f"data/raw/{relative}" if (raw / relative).is_file() else ""
        assert value == expected, (field, value, expected)
        if value:
            paths.add(str(relative))


def compare_bounds(outcomes, expected):
    n = len(outcomes)
    assert n == expected["common_denominator"] and n > 0
    limits = []
    for side, mode in enumerate(MODES):
        counter = Counter(pair[side] for pair in outcomes)
        yes, no, unknown = (counter[k] for k in ("yes", "no", "unknown"))
        assert yes + no + unknown == n
        saved = expected[mode]
        assert (yes, no, unknown) == (
            saved["positive"],
            saved["negative"],
            saved["unknown"],
        )
        bound = [yes, n - no]
        assert (
            bound == saved["numerator_bounds"]
            and [v / n for v in bound] == saved["proportion_bounds"]
        )
        limits.append(bound)
    # Each pair contributes an interval; sum the pairwise differences independently.
    lo = sum((o == "yes") - (d != "no") for d, o in outcomes)
    hi = sum((o != "no") - (d == "yes") for d, o in outcomes)
    assert [lo, hi] == expected["original_minus_direct_numerator_bounds"]
    assert [lo / n, hi / n] == expected[
        "original_minus_direct_proportion_bounds"
    ]
    if "status" in expected:
        assert lo > 0 and expected["status"] == "confirmed"
        print(
            f"{n} pairs, direct {limits[0]}, original {limits[1]}, difference {[lo, hi]}"
        )


def main(raw):
    saved = read_json(RESULTS / "endpoints.json")
    tools = SYMBOLIC | {"circomspect", "zkfuzz"}
    indexed, full, excluded = {}, set(), Counter()
    for mode in MODES:
        folder = raw / "output" / f"circom-security-{mode}-20261206T013713Z"
        summary = read_json(folder / "summary.json")
        assert (
            summary["run"]["timeout_seconds"] == 600
            and set(summary["run"]["tools"]) == tools
        )
        for record in summary["targets"]:
            case = record["case"]
            directory = folder / case / mode
            target = read_json(directory / "target.json")
            assert (case, mode) == (target["case"], target["mode"])
            assert (
                record["tools"] == target["tools"]
                and set(target["tools"]) == tools
            )
            indexed[mode, case] = directory, target
            if mode == "original":
                if target["source"]["entrypoint"].startswith("local:"):
                    excluded["local_wrapper"] += len(tools)
                else:
                    full.add(case)
        if mode == "original":
            excluded["unavailable"] = len(summary["unavailable"]) * len(tools)
    assert dict(excluded) == saved["scope_exclusions"]
    paths, parsed_counts = set(), Counter()
    diagnostics = notes = 0
    static_rows = rows("static_audit.csv")
    assert len(static_rows) == len(indexed) and {
        (r["mode"], r["case_id"]) for r in static_rows
    } == set(indexed)
    for row in static_rows:
        check_paths(raw, row, indexed, paths)
        directory, _ = indexed[row["mode"], row["case_id"]]
        status, count, only_notes = static_counts(directory / "circomspect")
        assert (
            row["parse_status"],
            int(row["compliant"]),
            row["notes_only"] == "yes",
        ) == (status, count, only_notes)
        parsed_counts[status] += 1
        diagnostics += count
        notes += only_notes
    p5 = saved["P5"]
    assert (
        dict(parsed_counts) == p5["parse_status_counts"]
        and p5["status"] == "confirmed"
    )
    for total, name in [
        (diagnostics, "diagnostics"),
        (notes, "notes_only_status"),
    ]:
        assert p5[name] == {
            "denominator": total,
            "compliant": total,
            "contrary": 0,
            "unknown": 0,
            "status": "confirmed",
        }
    assert notes == p5["notes_only_all_warning"]
    print(
        f"P5: {dict(parsed_counts)}, {diagnostics} diagnostics, {notes} notes-only runs"
    )

    paired = rows("paired_ledger.csv")
    assert len(paired) == len(full) * len(tools)
    assert {(r["case_id"], r["tool"]) for r in paired} == {
        (c, t) for c in full for t in tools
    }
    populations = {"P6": [], "P7": []}
    exclusions = Counter()
    unknown_stage = Counter()
    for row in paired:
        check_paths(raw, row, indexed, paths)
        tool = row["tool"]
        values = []
        for mode in MODES:
            directory, target = indexed[mode, row["case_id"]]
            result = two_endpoints(target, directory, tool)
            assert result == (row[f"{mode}_p6"], row[f"{mode}_p7"]), (
                mode,
                directory,
                tool,
                result,
            )
            values.append(result)
        p6, p7 = zip(*values, strict=True)
        # For these archived inputs a P6 negative is supported by observed analysis entry.
        if "unknown" in p6:
            unknown_stage["P6"] += 1
            unknown_stage["P7"] += tool in SYMBOLIC
        if tool not in SYMBOLIC:
            reason = "non_symbolic"
        elif "yes" in p6:
            reason = "analysis_not_reached"
        elif "unknown" in p6:
            reason = "analysis_entry_unknown"
        else:
            reason = "included"
        assert (
            row["p6_eligibility"] == "included"
            and reason == row["p7_eligibility"]
        )
        if tool in SYMBOLIC and reason != "included":
            exclusions[reason] += 1
        populations["P6"].append((tool, p6))
        if reason == "included":
            populations["P7"].append((tool, p7))
    assert dict(exclusions) == saved["P7"]["exclusions"]
    for endpoint, population in populations.items():
        assert (
            unknown_stage[endpoint]
            == saved[endpoint]["unknown_stage_pairs_in_population"]
        )
        print(endpoint, end=": ")
        compare_bounds([values for _, values in population], saved[endpoint])
        for tool, detail in saved[endpoint]["by_tool"].items():
            compare_bounds(
                [values for t, values in population if t == tool], detail
            )

    checksums = {}
    for line in (raw / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        checksums[name] = digest
    for name in sorted(paths):
        with (raw / name).open("rb") as stream:
            assert (
                hashlib.file_digest(stream, "sha256").hexdigest()
                == checksums[name]
            ), name
    print(f"{len(paths)} distinct referenced evidence files matched SHA256SUMS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, default=ROOT / "data/raw")
    main(parser.parse_args().raw)
