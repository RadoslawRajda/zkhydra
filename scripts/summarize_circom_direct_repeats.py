#!/usr/bin/env python3
"""Summarize every pre-registered paired repeat, including incomplete trials."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from compare_circom_direct import finding_anchors, findings, load_json, semantic_status


def observation(folder: Path) -> dict:
    tool_output = load_json(folder / "tool_output.json")
    result = load_json(folder / "results.json")
    raw_path = folder / "raw.txt"
    raw = raw_path.read_text(errors="replace") if raw_path.is_file() else ""
    if tool_output is None:
        return {"state": "pending", "path": str(folder)}
    seed = re.search(r"Random Seed:\s*(\d+)", raw)
    internal_timeouts = re.search(r"Number of timeout components[^\n]*:\s*(\d+)", raw)
    outcome = semantic_status(
        tool_output.get("status"), result, tool_output, raw_text=raw
    )
    return {
        "state": "complete",
        "path": str(folder),
        "raw_status": tool_output.get("status"),
        "return_code": tool_output.get("return_code"),
        "seconds": tool_output.get("execution_time"),
        "semantic_status": outcome,
        "findings_count": len(findings(result)),
        "anchors": finding_anchors(findings(result)),
        "seed": seed.group(1) if seed else None,
        "internal_timeout_components": (
            int(internal_timeouts.group(1)) if internal_timeouts else None
        ),
        "raw_log": str(raw_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    args = parser.parse_args()
    base = args.run
    plan = json.loads((base / "repeats_plan.json").read_text())
    if plan.get("controlled_run") != str(base):
        raise SystemExit("Repeat plan refers to a different controlled run")
    rows = []
    for index, pair in enumerate(plan["pairs"]):
        case, tool = pair["case"], pair["tool"]
        for trial in range(pair["planned_additional_pairs"] + 1):
            if trial:
                root = Path(
                    "output/circom-security-repeat-"
                    f"{base.name}-p{index}-r{trial}-{tool}"
                )
                reference = root / "zkbugs" / case / tool
                corpus = root / "corpus" / case / "direct" / tool
            else:
                root = base
                reference = root / "zkbugs" / case / tool
                corpus = root / "corpus" / case / "direct" / tool
            rows.append(
                {
                    "case": case,
                    "tool": tool,
                    "trial": trial,
                    "root": str(root),
                    "reference": observation(reference),
                    "corpus": observation(corpus),
                }
            )
    out = base / "repeats_analysis"
    out.mkdir(exist_ok=True)
    (out / "trials.json").write_text(json.dumps(rows, indent=2) + "\n")
    lines = [
        "# Paired direct repeats",
        "",
        f"Controlled run: `{base}`. Trial 0 is the first full-run observation.",
        "Additional trials follow the pre-recorded order in `repeats_plan.json`.",
        "An outer process timeout and an internal Civer component timeout are distinct.",
        "The JSON retains finding class, location, seed and raw-log paths.",
        "",
        "| Case | Tool | Trial | zkbugs status / findings / seconds | Corpus status / findings / seconds | Anchor match |",
        "|---|---|---:|---|---|---|",
    ]
    for row in rows:
        ref, corpus = row["reference"], row["corpus"]

        def display(item: dict) -> str:
            if item["state"] != "complete":
                return "pending"
            seconds = item.get("seconds")
            elapsed = f"{seconds:.1f}s" if isinstance(seconds, (float, int)) else "?s"
            return f"{item['semantic_status']} / {item['findings_count']} / {elapsed}"

        anchor_match = (
            str(ref["anchors"] == corpus["anchors"]).lower()
            if ref["state"] == corpus["state"] == "complete"
            else "pending"
        )
        lines.append(
            f"| {row['case']} | {row['tool']} | {row['trial']} | "
            f"{display(ref)} | {display(corpus)} | {anchor_match} |"
        )
    (out / "README.md").write_text("\n".join(lines) + "\n")
    complete = sum(
        row["reference"]["state"] == row["corpus"]["state"] == "complete"
        for row in rows
    )
    print(f"Paired trials: {complete}/{len(rows)} complete; report: {out}")


if __name__ == "__main__":
    main()
