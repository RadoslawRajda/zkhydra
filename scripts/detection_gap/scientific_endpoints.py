#!/usr/bin/env python3
"""Evaluate frozen P1–P4 and P8 against the selected archived runs."""

import argparse
import csv
import hashlib
import itertools
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.analyze import read_csv  # noqa: E402
from scripts.detection_gap.parse_runs import (  # noqa: E402
    HEAD,
    IMAGE,
    MANIFEST_HASH,
    RUNS,
    TOOLS,
    load,
)

KEY = ("case_id", "tool", "mode", "version")
MODES = ("direct", "original")
SYMBOLIC = {t for t, method in TOOLS.items() if method == "symbolic"}
COMPARISONS = {
    "P1": SYMBOLIC,
    "P2": (SYMBOLIC - {"ecneproject"}) | {"zkfuzz"},
    "P3a": SYMBOLIC,
    "P3b": set(TOOLS),
    "P4": set(TOOLS),
}
YES, NO, UNK = "yes", "no", "unknown"
CONFIRMED, CONTRADICTED, INCONCLUSIVE, UNTESTED = (
    "confirmed",
    "contradicted",
    "inconclusive",
    "not_testable",
)
FINAL = {
    "detected_strict",
    "detected_loose",
    "in_scope_missed",
    "out_of_scope_by_design",
    "tool_failure",
    "not_run",
    "",
}
ANSI = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def key(row):
    return tuple(row[k] for k in KEY)


def unique(rows, key_fn):
    result = {}
    for row in rows:
        k = key_fn(row)
        if k in result:
            raise ValueError(f"duplicate key {k}")
        result[k] = row
    return result


def optional_json(path):
    return load(path) if path.is_file() else {}


def component_names(components):
    return {
        f"{v['name']}({','.join(map(str, v['params']))})" for v in components
    }


def native_components(raw):
    sections = {
        "Components that do not satisfy weak safety": "component_ambiguity",
        "Components that satisfy weak safety": "component_unique",
        "Components timeout when checking weak-safety": "component_timeout",
    }
    found = defaultdict(set)
    section = None
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("Components "):
            section = next(
                (
                    claim
                    for title, claim in sections.items()
                    if line.startswith(title)
                ),
                None,
            )
        elif section and line.startswith("-"):
            for name, params in re.findall(
                r"([A-Za-z0-9_]+)\(([\d,\s]*)\)", line
            ):
                normalized = ",".join(
                    str(int(v)) for v in params.split(",") if v.strip()
                )
                found[section].add(f"{name}({normalized})")
        elif line:
            section = None
    return found


def native_claims(tool, raw, parsed, uniform, operation):
    """Classify reports. No case label, match decision or witness values enter this step."""
    claims = set()
    details = []
    raw = ANSI.sub("", raw)
    if tool == "circom_civer":
        native = native_components(raw)
        for field, claim in [
            ("buggy_components", "component_ambiguity"),
            ("verified_components", "component_unique"),
            ("timed_out_components", "component_timeout"),
        ]:
            names = sorted(
                native[claim] | component_names(parsed.get(field, []))
            )
            if names:
                claims.add(claim)
                details.extend(f"{claim}={name}" for name in names)
        if re.search(r"^-> All components satisfy weak safety", raw, re.M):
            claims.add("all_components_unique")
        stats = parsed.get("stats", {})
        if (stats.get("verified") or 0) > 0:
            claims.add("some_components_verified")
        if (stats.get("timeout") or 0) > 0:
            claims.add("component_timeout")
    elif tool == "conscs":
        verdicts = re.findall(r"^\*\* result:[ \t]*([^\n]*)", raw, re.M)
        verdicts.extend(f["type"] for f in parsed.get("findings", []))
        for verdict in sorted(
            {v.strip().rstrip("!").upper() for v in verdicts}
        ):
            claim = {
                "CONSTRAINED": "unique",
                "UNDER-CONSTRAINED": "ambiguity",
                "OVER-CONSTRAINED": "bare_over",
                "NOT SURE": "indeterminate",
            }.get(verdict)
            claims.add(claim or "unresolved_native_verdict")
        if "ambiguity" in claims and any(
            f.get("counter-example") not in ("", None, "{}", "None")
            for f in parsed.get("findings", [])
        ):
            claims.add("assignment_data_unmapped")
    elif tool == "ecneproject":
        if (
            "R1CS function circuit has sound constraints (No trusted functions needed!)"
            in raw
        ):
            claims.add("unique")
        if "R1CS function circuit has potentially unsound constraints" in raw:
            claims.add("proof_failure")
        if parsed.get("constraint_status") in ("sound", "unsound"):
            claims.add(
                "unique"
                if parsed["constraint_status"] == "sound"
                else "proof_failure"
            )
    elif tool == "picus":
        for line, verdict, claim in [
            (
                "The circuit is properly constrained",
                "Properly Constrained",
                "unique",
            ),
            (
                "The circuit is underconstrained",
                "Underconstrained",
                "ambiguity",
            ),
            (
                "Cannot determine whether the circuit is properly constrained",
                "Tool cannot determine whether the circuit is properly constrained",
                "indeterminate",
            ),
        ]:
            if line in raw.splitlines() or parsed.get("result") == verdict:
                claims.add(claim)
        pair = parsed.get("counterexample", {})
        first, second = (
            pair.get("first_outputs", {}),
            pair.get("second_outputs", {}),
        )
        different = sorted(
            k for k in first.keys() & second.keys() if first[k] != second[k]
        )
        if different and pair.get("inputs") and "ambiguity" in claims:
            claims.add("explicit_output_pair")
            details.extend(f"differing_output={k}" for k in different)
    elif tool == "zkfuzz":
        if "No Counter Example Found" in raw and "Everything went okay" in raw:
            claims.add("completed_search_no_example")
        if parsed.get("result") == "found_bug":
            direction = parsed.get("vulnerability", "")
            if direction and direction in raw:
                if re.match(r"^UnderConstrained\b", direction, re.I):
                    claims.add("under_discrepancy")
                elif re.match(r"^OverConstrained\b", direction, re.I):
                    claims.add("over_discrepancy")
                else:
                    claims.add("untyped_counterexample")
                details.append(f"native_type={direction}")
            else:
                claims.add("untyped_counterexample")
    elif tool == "circomspect" and parsed.get("status") == "success":
        claims.add(
            "source_diagnostics"
            if parsed.get("issues")
            else "completed_static_no_diagnostics"
        )
        details.extend(
            sorted({f["bug_title"] for f in uniform.get("findings", [])})
        )
    # Unexpected native claim language is a review candidate. Validity, completeness and
    # whether the tool itself generated the witness require an independent review.
    if re.search(
        r"(?:generated witness.{0,60}reject|reject.{0,60}generated witness)",
        raw,
        re.I,
    ):
        claims.add("witness_rejection_text_for_review")
    if re.search(
        r"(?:no satisfying assignment|no assignment exists|input.{0,50}unsatisfiable)",
        raw,
        re.I,
    ):
        claims.add("no_assignment_text_for_review")
    if operation in {
        "timeout",
        "not_run",
        "unsupported_profile",
        "input_error",
        "tool_error",
        "indeterminate",
    }:
        claims.add(operation)
    if not claims:
        claims.add("unresolved_native_verdict")
    return claims, details


def premise(prediction, case, tool, evidence):
    family = case["family"]
    if tool not in COMPARISONS[prediction]:
        return "outside_tool_set", "", ""
    if item := evidence.get((prediction, tool)):
        return item["eligibility"], item["interface"], item["basis"]
    if case["family"] == "UNVERIFIED":
        return UNK, "", "Focal mechanism lacks verified independent evidence."
    families = {"P2": {"B", "D"}, "P3a": {"C"}, "P3b": {"C"}, "P4": {"E", "F"}}
    if prediction in families and family not in families[prediction]:
        return NO, "", "Outside the frozen family restriction."
    return (
        UNK,
        "",
        {
            "P1": "Fixed-input variation of designated outputs at this interface is unestablished.",
            "P2": "All-interface determinacy or the additional whole-domain trace premise is unestablished.",
            "P3a": "Exclusive rejection and intended input validity are unestablished for this target.",
            "P3b": "Exclusive rejection and intended input validity are unestablished for this target.",
            "P4": "External-only confinement is unestablished for this target.",
        }[prediction],
    )


def verdict(
    prediction,
    eligibility,
    interface,
    tool,
    claims,
    details,
    operation,
    review=None,
):
    """Contrary matched claims take priority even when a native report also supports the prediction."""
    if eligibility != YES or operation == "not_run":
        return UNTESTED
    review = review or {}
    if prediction == "P4":
        if review.get("external_relation") == YES:
            return CONTRADICTED
        if review.get("external_relation") == NO and operation.startswith(
            "completed_"
        ):
            return CONFIRMED
        return INCONCLUSIVE
    if prediction == "P3a" and review.get("valid_input_no_assignment") == YES:
        return CONTRADICTED
    if prediction == "P3b" and review.get("generated_witness_rejected") == YES:
        return CONFIRMED if tool == "zkfuzz" else CONTRADICTED
    if prediction.startswith("P3"):
        # Absence on a completed, reviewed native report only. A negative finite search is inconclusive.
        if "completed_search_no_example" in claims or operation not in (
            "completed_with_findings",
            "completed_without_findings",
        ):
            return INCONCLUSIVE
        field = (
            "valid_input_no_assignment"
            if prediction == "P3a"
            else "generated_witness_rejected"
        )
        return (
            CONFIRMED
            if review.get(field) == NO and tool != "zkfuzz"
            else INCONCLUSIVE
        )
    if prediction == "P2" and tool == "zkfuzz":
        # For certified anchors below the domain is the whole circuit input field.
        if claims & {
            "under_discrepancy",
            "over_discrepancy",
            "untyped_counterexample",
        }:
            return (
                CONTRADICTED
                if claims & {"under_discrepancy", "over_discrepancy"}
                else INCONCLUSIVE
            )
        return (
            CONFIRMED
            if "completed_search_no_example" in claims
            else INCONCLUSIVE
        )
    unique_claim = "unique" in claims or "all_components_unique" in claims
    ambiguity = "ambiguity" in claims
    if tool == "circom_civer":
        unique_claim |= f"component_unique={interface}" in details
        ambiguity |= (
            "component_ambiguity" in claims
            if prediction == "P2"
            else f"component_ambiguity={interface}" in details
        )
    contrary_claim = unique_claim if prediction == "P1" else ambiguity
    supporting_claim = ambiguity if prediction == "P1" else unique_claim
    if contrary_claim:
        return CONTRADICTED
    if supporting_claim:
        return CONFIRMED
    return INCONCLUSIVE


def summarize(rows, prediction):
    scoped = [
        r for r in rows if r[f"{prediction}_eligible"] != "outside_tool_set"
    ]
    eligible = [r for r in scoped if r[f"{prediction}_eligible"] == YES]
    counts = Counter(r[f"{prediction}_status"] for r in eligible)
    uncertain = sum(
        r[f"{prediction}_status"] in (INCONCLUSIVE, UNTESTED)
        and (prediction != "P3b" or r["tool"] != "zkfuzz")
        for r in eligible
    )
    unknown_premise = sum(r[f"{prediction}_eligible"] == UNK for r in scoped)
    n = len(eligible)
    status = UNTESTED if not n or counts[UNTESTED] == n else INCONCLUSIVE
    if counts[CONTRADICTED]:
        status = CONTRADICTED
    elif n and counts[CONFIRMED] == n:
        status = CONFIRMED
    return {
        "status": status,
        "candidate_run_cells": len(scoped),
        "eligible_run_cells": n,
        "eligible_cases": len({r["case_id"] for r in eligible}),
        "unknown_premise": unknown_premise,
        "ineligible": len(scoped) - n - unknown_premise,
        "eligible_denominator_bounds": [n, n + unknown_premise],
        "eligible_outcomes": dict(sorted(counts.items())),
        "contrary_count_bounds_on_eligible": [
            counts[CONTRADICTED],
            counts[CONTRADICTED] + uncertain,
        ],
    }


def anchor_index(path):
    anchors = defaultdict(dict)
    for item in load(path):
        for mode, digest in item["inventories"].items():
            for pred, tool in itertools.product(
                item["predictions"], item["tools"]
            ):
                k = (item["case_id"], mode)
                if tool not in COMPARISONS[pred] or (pred, tool) in anchors[k]:
                    raise ValueError(
                        f"invalid or duplicate premise: {k} {pred} {tool}"
                    )
                anchors[k][pred, tool] = dict(item, digest=digest)
    return anchors


def inspect_native(row, raw_root, anchors):
    case, tool, mode, _ = key(row)
    prefix = Path(RUNS[mode]) / case / mode
    if row["raw_outcome"] == "not_run":
        return "", "not_run", {"not_run"}, [], "", "", NO
    target = load(raw_root / prefix / "target.json")
    if (case, mode) != (target["case"], target["mode"]):
        raise ValueError(f"wrong native target {prefix}")
    digest = target["staging"]["inventory_sha256"]
    field = target["compiler"]["prime"]
    for item in anchors.values():
        if digest != item["digest"] or field != item["field"]:
            raise ValueError(
                f"source or field differs from independent premise: {prefix}"
            )
    directory = raw_root / prefix / tool
    operation = target["tools"][tool]["outcome"]
    parsed = optional_json(directory / "parsed.json")
    uniform = optional_json(directory / "results.json")
    raw_path = directory / "raw.txt"
    if (
        row["completeness"] == "recorded_output"
        and not (directory / "tool_output.json").is_file()
    ):
        raise ValueError(f"missing process evidence: {directory}")
    if operation.startswith("completed_") and (
        not parsed or not uniform or not raw_path.is_file()
    ):
        raise ValueError(f"incomplete native record: {directory}")
    native = ""
    if raw_path.is_file():
        # Ecne's stdout can exceed 290 MiB. Only its final proof message is relevant.
        with raw_path.open("rb") as f:
            if tool == "ecneproject":
                f.seek(max(0, raw_path.stat().st_size - 32768))
            native = f.read().decode("utf-8", errors="replace")
    claims, details = native_claims(tool, native, parsed, uniform, operation)
    meaningful = {
        "unique",
        "ambiguity",
        "component_ambiguity",
        "component_unique",
        "all_components_unique",
        "some_components_verified",
        "proof_failure",
        "source_diagnostics",
        "completed_static_no_diagnostics",
        "under_discrepancy",
        "over_discrepancy",
        "completed_search_no_example",
    }
    usable = YES if meaningful & claims else NO
    if (
        not meaningful & claims and operation.startswith("completed_")
    ) or "untyped_counterexample" in claims:
        usable = (
            UNK
            if not (claims <= {"indeterminate", "component_timeout"})
            else NO
        )
    return (
        str(Path("data/raw/output") / prefix / tool),
        operation,
        claims,
        details,
        digest,
        field,
        usable,
    )


def join_final(baseline, final):
    """Use exactly one vulnerable final row per archived run and preserve execution provenance."""
    base = unique(baseline, key)
    merged = unique((r for r in final if r["version"] == "vulnerable"), key)
    if base.keys() != merged.keys():
        raise ValueError("final vulnerable grid differs from baseline")
    for k, r in merged.items():
        if any(
            r[f] != base[k][f]
            for f in ("raw_outcome", "input_scope", "method", "failure_type")
        ):
            raise ValueError(f"final execution metadata differs: {k}")
        o, raw = r["adjudicated_outcome"], r["raw_outcome"]
        if o not in FINAL or (
            not o
            and not (r["review_status"].strip() and r["review_reason"].strip())
        ):
            raise ValueError(f"invalid final decision: {k}")
        if raw in ("not_run", "tool_failure") and o not in ("", raw):
            raise ValueError(f"conflicting execution status: {k}")
        if (
            o in ("not_run", "tool_failure")
            and o != raw
            or o.startswith("detected_")
            and raw != "reported"
        ):
            raise ValueError(f"inconsistent adjudicated outcome: {k}")
        external = r.get("external_relation", "")
        if external not in ("", YES, NO, UNK) or (
            external in (YES, NO)
            and not r.get("external_relation_evidence", "").strip()
        ):
            raise ValueError(
                f"external relation assessment lacks valid evidence: {k}"
            )
        if external == YES and o != "detected_strict":
            raise ValueError(
                f"an identified external violation requires strict attribution: {k}"
            )
    return merged


def attribution(row, threshold):
    if row["raw_outcome"] == "tool_failure":
        return NO  # frozen P8 measures observed yield on attempts, including operational failures
    decision = row["adjudicated_outcome"]
    if not decision:
        return UNK
    if decision == "detected_strict" or (
        threshold == "inclusive_loose" and decision == "detected_loose"
    ):
        return YES
    return NO


def directional(pairs):
    stats = {"pairs": len(pairs)}
    for mode in MODES:
        counts = Counter(pair[mode] for pair in pairs)
        stats[mode] = {
            "positive": counts[YES],
            "unknown": counts[UNK],
            "positive_bounds": [counts[YES], counts[YES] + counts[UNK]],
        }
    dlo, dhi = stats["direct"]["positive_bounds"]
    olo, ohi = stats["original"]["positive_bounds"]
    stats["original_minus_direct_count_bounds"] = [olo - dhi, ohi - dlo]
    stats["status"] = (
        UNTESTED
        if not pairs
        else CONFIRMED
        if ohi < dlo
        else CONTRADICTED
        if olo >= dhi
        else INCONCLUSIVE
    )
    return stats


def p8(rows, final):
    grouped = defaultdict(dict)
    for r in rows:
        grouped[r["case_id"], r["tool"]][r["mode"]] = r
    exclusions = Counter()
    included = []
    for (_, tool), sides in sorted(grouped.items()):
        if set(sides) != set(MODES):
            raise ValueError("pair missing a baseline row")
        scope = sides["original"]["input_scope"]
        if scope != "full_project":
            exclusions[scope] += 1
        elif any(r["raw_outcome"] == "not_run" for r in sides.values()):
            exclusions["not_jointly_attempted"] += 1
        else:
            included.append((tool, sides))
    usable = [
        (t, s)
        for t, s in included
        if all(r["usable"] == YES for r in s.values())
    ]
    result = {
        "excluded_pairs": dict(sorted(exclusions.items())),
        "joint_attempt_pairs": len(included),
        "joint_usable_pairs": len(usable),
        "unknown_joint_usability": sum(
            all(r["usable"] != NO for r in s.values())
            and any(r["usable"] == UNK for r in s.values())
            for _, s in included
        ),
    }
    for threshold in ("strict", "inclusive_loose"):
        result[threshold] = {}
        for name, group in [
            ("joint_attempts", included),
            ("joint_usable", usable),
        ]:
            coded = [
                (
                    t,
                    {
                        m: (
                            attribution(final[key(r)], threshold)
                            if final is not None
                            else NO
                            if r["raw_outcome"] == "tool_failure"
                            else UNK
                        )
                        for m, r in sides.items()
                    },
                )
                for t, sides in group
            ]
            result[threshold][name] = {
                "pooled": directional([p for _, p in coded]),
                "per_tool": {
                    t: directional([p for tool, p in coded if tool == t])
                    for t in sorted(TOOLS)
                },
            }
    if final is None:
        for threshold in ("strict", "inclusive_loose"):
            for group in result[threshold].values():
                for estimate in [group["pooled"], *group["per_tool"].values()]:
                    estimate["status"] = UNTESTED
    result["status"] = result["strict"]["joint_attempts"]["pooled"]["status"]
    result["finalization"] = (
        "awaiting_runs_final" if final is None else "joined_runs_final"
    )
    return result


def generate(root, raw_root, final_path):
    cases = unique(
        read_csv(root / "data/cases_meta.csv", ("case_id", "family")),
        lambda r: r["case_id"],
    )
    manifest = unique(
        read_csv(
            root / "data/cases_manifest.csv",
            ("case_id", "original_input_scope"),
        ),
        lambda r: r["case_id"],
    )
    sources = unique(
        read_csv(
            root / "labels/primary_source_index.csv",
            ("case_id", "direct_primary_url"),
        ),
        lambda r: r["case_id"],
    )
    baseline = [
        r
        for r in read_csv(root / "results/runs.csv", KEY)
        if r["version"] == "vulnerable"
    ]
    by_key = unique(baseline, key)
    expected = set(itertools.product(cases, TOOLS, MODES, ["vulnerable"]))
    if (
        set(cases) != set(manifest)
        or set(cases) != set(sources)
        or by_key.keys() != expected
    ):
        raise ValueError(
            "baseline case, manifest, sources, or tool/mode coverage differs"
        )
    attempted = set()
    for mode, name in RUNS.items():
        s = load(raw_root / name / "summary.json")
        env = s["run"]
        if (
            s["mode"],
            env["timeout_seconds"],
            env["manifest_sha256"],
            env["git_head"],
            env["image_id"],
        ) != (mode, 600, MANIFEST_HASH, HEAD, IMAGE) or set(
            env["tools"]
        ) != set(TOOLS):
            raise ValueError(
                f"unexpected budget, tools, or run identity for {name}"
            )
        attempted.update(
            (t["case"], tool, mode, "vulnerable")
            for t in s["targets"]
            for tool in TOOLS
        )
    if attempted != {key(r) for r in baseline if r["raw_outcome"] != "not_run"}:
        raise ValueError("attempted grid differs from native summaries")
    anchors = anchor_index(
        root / "scripts/detection_gap/scientific_premises.json"
    )
    if any(
        (case, tool, mode, "vulnerable") not in expected
        for (case, mode), items in anchors.items()
        for _, tool in items
    ):
        raise ValueError("premise does not map to the baseline grid")
    reviews = unique(
        load(root / "scripts/detection_gap/scientific_report_reviews.json"), key
    )
    if reviews.keys() - expected:
        raise ValueError(
            "native report review does not map to the baseline grid"
        )
    final = None
    if final_path is not None:
        if final_path.name != "runs_final.csv":
            raise ValueError("expected finalized file named runs_final.csv")
        final = join_final(
            baseline,
            read_csv(
                final_path,
                (
                    *KEY,
                    "raw_outcome",
                    "adjudicated_outcome",
                    "method",
                    "input_scope",
                    "failure_type",
                    "review_status",
                    "review_reason",
                ),
            ),
        )
    ledger = []
    for k, run in sorted(by_key.items()):
        case, tool, mode, version = k
        if (run["run_id"], run["method"], run["input_scope"]) != (
            RUNS[mode],
            TOOLS[tool],
            manifest[case]["original_input_scope"],
        ):
            raise ValueError(f"run metadata mismatch: {k}")
        evidence = anchors.get((case, mode), {})
        path, op, claims, details, digest, field, usable = inspect_native(
            run, raw_root, evidence
        )
        row = dict(
            zip(KEY, k, strict=True),
            family=cases[case]["family"],
            input_scope=run["input_scope"],
            raw_outcome=run["raw_outcome"],
            native_operation=op,
            raw_directory=path,
            field=field,
            source_inventory_sha256=digest,
            claims="|".join(sorted(claims)),
            claim_details="|".join(details),
            usable=usable,
            independent_source=sources[case]["direct_primary_url"],
        )
        pair_attempted = all(
            by_key[case, tool, m, version]["raw_outcome"] != "not_run"
            for m in MODES
        )
        row["P8_pair_included"] = (
            YES
            if row["input_scope"] == "full_project" and pair_attempted
            else NO
        )
        for threshold in ("strict", "inclusive_loose"):
            score = "outside_pair"
            if row["P8_pair_included"] == YES:
                score = (
                    attribution(final[k], threshold)
                    if final is not None
                    else NO
                    if run["raw_outcome"] == "tool_failure"
                    else UNK
                )
            row[f"P8_{threshold}"] = score
        native_review = reviews.get(k, {})
        if native_review:
            record = raw_root / RUNS[mode] / case / mode / tool / "raw.txt"
            if (
                hashlib.sha256(record.read_bytes()).hexdigest()
                != native_review["raw_sha256"]
            ):
                raise ValueError(f"reviewed native evidence differs: {k}")
        for pred in COMPARISONS:
            flag, interface, basis = premise(pred, cases[case], tool, evidence)
            review = native_review
            if pred == "P4" and final is not None:
                review = final[k]
            status = verdict(
                pred, flag, interface, tool, claims, details, op, review
            )
            if pred == "P4" and final is None:
                status = UNTESTED
            row.update(
                {
                    f"{pred}_eligible": flag,
                    f"{pred}_interface": interface,
                    f"{pred}_basis": basis,
                    f"{pred}_status": status,
                }
            )
        ledger.append(row)
    report = {p: summarize(ledger, p) for p in COMPARISONS}
    report["P3_documented_oracles"] = {
        "status": CONFIRMED,
        "adapters": 6,
        "documented_generated_witness_rejection": ["zkfuzz"],
        "source": "docs/03_tool_properties.md; hypotheses/hypotheses.yaml, P3",
        "native_language_screen": {
            "vulnerable_run_cells": len(ledger),
            "witness_rejection_text_for_review": sum(
                "witness_rejection_text_for_review" in r["claims"]
                for r in ledger
            ),
            "no_assignment_text_for_review": sum(
                "no_assignment_text_for_review" in r["claims"] for r in ledger
            ),
            "over_discrepancy": sum(
                "over_discrepancy" in r["claims"] for r in ledger
            ),
        },
    }
    report["P3"] = {
        "status": combined_status(
            [
                report[p]["status"]
                for p in ("P3a", "P3b", "P3_documented_oracles")
            ]
        )
    }
    report["P4"]["finalization"] = (
        "awaiting_runs_final" if final is None else "joined_runs_final"
    )
    if final is None:
        report["P4"]["status"] = UNTESTED
    report["P8"] = p8(ledger, final)
    report["baseline"] = {
        "hypotheses_sha256": hashlib.sha256(
            (root / "hypotheses/hypotheses.yaml").read_bytes()
        ).hexdigest(),
        "runs_final_sha256": (
            hashlib.sha256(final_path.read_bytes()).hexdigest()
            if final_path is not None
            else None
        ),
        "case_count": len(cases),
        "unknown_family_count": sum(
            r["family"] == "UNVERIFIED" for r in cases.values()
        ),
        "vulnerable_run_cells": len(ledger),
        "nominal_timeout_seconds": 600,
        "manifest_sha256": MANIFEST_HASH,
        "runs": RUNS,
    }
    return ledger, report


def combined_status(statuses):
    if CONTRADICTED in statuses:
        return CONTRADICTED
    if all(s == CONFIRMED for s in statuses):
        return CONFIRMED
    return UNTESTED if all(s == UNTESTED for s in statuses) else INCONCLUSIVE


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raw-root", type=Path, default=ROOT / "data/raw/output")
    p.add_argument(
        "--runs-final",
        type=Path,
        help="defaults to results/runs_final.csv if present",
    )
    p.add_argument(
        "--output-dir", type=Path, default=ROOT / "results/scientific"
    )
    args = p.parse_args()
    default_final = ROOT / "results/runs_final.csv"
    final = args.runs_final or (
        default_final if default_final.is_file() else None
    )
    rows, report = generate(ROOT, args.raw_root, final)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with (args.output_dir / "evidence_ledger.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        w = csv.DictWriter(f, fieldnames=rows[0], lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    (args.output_dir / "endpoints.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n"
    )


if __name__ == "__main__":
    main()
