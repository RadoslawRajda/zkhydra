#!/usr/bin/env python3
"""Verify the primary review record and replay its one-to-one join with the ledger."""

import argparse
import csv
import hashlib
import io
import json
import re
import struct
import tempfile
from pathlib import Path

import yaml
from build_review_ledger import KEY, build_ledger, read_csv
from hydrate_raw import INVENTORY, read_checksums, sha256
from parse_runs import ROOT

THRESHOLDS = {
    "": ("", ""),
    "out_of_scope_by_design": ("0", "0"),
    "in_scope_missed": ("0", "0"),
    "detected_loose": ("0", "1"),
    "detected_strict": ("1", "1"),
}
ANSI = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
RAW = Path("data/raw")
LOG = Path("review/adjudication_log.csv")
FINAL = Path("results/runs_final.csv")


def key(row):
    return tuple(row[field] for field in KEY)


def indexed(rows):
    by_key = {key(row): row for row in rows}
    if len(by_key) != len(rows):
        raise ValueError("Duplicate run key")
    return by_key


def join_review(ledger, queue, reviews):
    """Retain every source field and change only review decisions and state."""
    expected = {
        key(row): row for row in ledger if row["review_status"] == "pending"
    }
    by_key = indexed(reviews)
    if indexed(queue) != expected or set(by_key) != set(expected):
        raise ValueError(
            "Queue and log must cover exactly the pending ledger rows"
        )
    final = []
    for source in ledger:
        row = dict(
            source, ledger_status="final", strict_match="", loose_match=""
        )
        if row["review_status"] == "mechanical":
            if row["raw_outcome"] not in {"not_run", "tool_failure"} or (
                row["adjudicated_outcome"] != row["raw_outcome"]
            ):
                raise ValueError(f"Invalid mechanical decision at {key(row)}")
        else:
            review = by_key[key(row)]
            decision = review["decision"]
            if row["version"] != "vulnerable" or decision not in THRESHOLDS:
                raise ValueError(f"Invalid semantic decision at {key(row)}")
            if (
                decision in {"detected_strict", "detected_loose"}
                and row["raw_outcome"] != "reported"
            ):
                raise ValueError(f"A detection requires a report at {key(row)}")
            flags = review["strict_match"], review["loose_match"]
            if flags != THRESHOLDS[decision]:
                raise ValueError(f"Invalid inclusive thresholds at {key(row)}")
            if bool(review["unresolved_reason"].strip()) != (decision == ""):
                raise ValueError(
                    f"Inconsistent unresolved reason at {key(row)}"
                )
            status = "adjudicated" if decision else "unresolved"
            if review["review_status"] != status:
                raise ValueError(f"Inconsistent review status at {key(row)}")
            if not review["rationale"].strip() or review["confidence"] not in {
                "low",
                "medium",
                "high",
            }:
                raise ValueError(f"Missing review basis at {key(row)}")
            row.update(
                adjudicated_outcome=decision,
                strict_match=flags[0],
                loose_match=flags[1],
                review_status=status,
                review_reason=review["unresolved_reason"]
                or review["rationale"],
            )
        final.append(row)
    return final


class Evidence:
    """Open exclusively for reading and authenticate cited snapshot members."""

    def __init__(self, snapshot):
        self.snapshot = snapshot
        inventory = json.loads(INVENTORY.read_text())
        self.digests = {
            entry["path"]: entry["sha256"] for entry in inventory["files"]
        }
        sums = snapshot / "SHA256SUMS"
        if sums.exists():
            if sha256(sums) != inventory["snapshot_inventory_sha256"]:
                raise ValueError(
                    "Snapshot inventory hash differs from the frozen manifest"
                )
            self.digests.update(read_checksums(sums))
        self.verified = set()

    def path(self, pointer):
        relative = Path(pointer).relative_to(RAW)
        if str(relative) not in self.digests:
            raise ValueError(f"Uninventoried evidence: {pointer}")
        path = self.snapshot / relative
        if relative not in self.verified:
            if (
                not path.is_file()
                or sha256(path) != self.digests[str(relative)]
            ):
                raise ValueError(
                    f"Missing or changed snapshot evidence: {pointer}"
                )
            self.verified.add(relative)
        return path


def verify_native(review, ledger_row, evidence):
    pointer = review["native_evidence"]
    if (
        pointer != ledger_row["raw_findings_path"]
        or review["target_evidence"] != ledger_row["provenance"]
    ):
        raise ValueError(f"Evidence belongs to another run at {key(review)}")
    native = evidence.path(pointer)
    lines = ANSI.sub(
        "", native.read_text(encoding="utf-8", errors="replace")
    ).splitlines()
    line = int(review["native_line"])
    excerpt = review["native_excerpt"]
    if (
        not excerpt.strip()
        or not 1 <= line <= len(lines)
        or excerpt not in lines[line - 1]
    ):
        raise ValueError(f"Native excerpt does not match {pointer} line {line}")
    supplemental = review["corroborating_evidence"]
    if supplemental:
        if Path(supplemental).parent.parent != Path(pointer).parent.parent:
            raise ValueError(
                f"Corroboration belongs to another target at {key(review)}"
            )
        evidence.path(supplemental)
    if (
        review["tool"] == "ecneproject"
        and review["decision"] == "detected_strict"
    ):
        raise ValueError(
            "Ecne uniqueness proof failure cannot establish strict detection"
        )


def designated_outputs(path):
    """Read the public-output count from an R1CS v1 header without loading constraints."""
    with path.open("rb") as stream:
        if stream.read(8) != b"r1cs\x01\x00\x00\x00":
            raise ValueError(f"Unsupported R1CS format: {path}")
        sections = struct.unpack("<I", stream.read(4))[0]
        for _ in range(sections):
            kind, size = struct.unpack("<IQ", stream.read(12))
            if kind == 1:
                field_size = struct.unpack("<I", stream.read(4))[0]
                stream.seek(field_size + 4, 1)
                return str(struct.unpack("<I", stream.read(4))[0])
            stream.seek(size, 1)
    raise ValueError(f"R1CS header absent: {path}")


def verify_staging(target, prepared_root):
    staging = target["staging"]
    tree = prepared_root / Path(staging["tree"]).relative_to(
        "/zkhydra/corpora/circom-security/cache/manifest-sources/prepared"
    )
    inventory = tree / Path(staging["inventory"]).relative_to(staging["tree"])
    if sha256(inventory) != staging["inventory_sha256"]:
        raise ValueError(f"Staging inventory changed: {inventory}")
    for name, info in json.loads(inventory.read_text()).items():
        if sha256(tree / name) != info["sha256"]:
            raise ValueError(f"Staged input changed: {tree / name}")
    entry = tree / Path(staging["entrypoint"]).relative_to(staging["tree"])

    def main_instance(source):
        text = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", source.read_text())
        found = re.search(r"\bcomponent\s+main\b[^;]*?=\s*([^;]+);", text)
        if found:
            return " ".join(found[1].split())
        includes = re.findall(r'include\s+"([^"]+)"', text)
        if len(includes) != 1:
            raise ValueError(
                f"Cannot identify the reviewed main instance in {source}"
            )
        return main_instance(source.parent / includes[0])

    return sha256(entry), main_instance(entry)


def verify_evidence(root, queue, reviews, snapshot, prepared_root=None):
    evidence = Evidence(snapshot)
    source = indexed(queue)
    matrix = yaml.safe_load((root / "hypotheses/hypotheses.yaml").read_text())[
        "family_tool"
    ]
    _, cases = read_csv(root / "data/cases_meta.csv")
    _, primary = read_csv(root / "labels/primary_source_index.csv")
    case_rows = {case["case_id"]: (i, case) for i, case in enumerate(cases, 2)}
    urls = {r["case_id"]: r["direct_primary_url"] for r in primary}
    targets = {}
    for review in reviews:
        case = review["case_id"]
        row = source[key(review)]
        verify_native(review, row, evidence)
        number, case_row = case_rows[case]
        if (
            review["case_evidence"] != f"data/cases_meta.csv#L{number}"
            or review["family"] != case_row["family"]
            or review["primary_source"] != urls[case]
        ):
            raise ValueError(
                f"Independent case pointer mismatch at {key(review)}"
            )
        if (
            review["family"] == "UNVERIFIED"
            and not urls[case]
            and review["decision"]
        ):
            raise ValueError(
                f"This review has no independently established focal obligation for {case}"
            )
        family, tool = review["family"], review["tool"]
        reference, coverage = "", ""
        if family in matrix:
            reference = (
                f"hypotheses/hypotheses.yaml#/family_tool/{family}/{tool}"
            )
            coverage = matrix[family][tool]["coverage"]
        if (review["scope_evidence"], review["frozen_coverage"]) != (
            reference,
            coverage,
        ):
            raise ValueError(
                f"Incorrect frozen family-tool reference at {key(review)}"
            )
        pointer = review["target_evidence"]
        if pointer not in targets:
            path = evidence.path(pointer)
            target = json.loads(path.read_text())
            staged = (
                verify_staging(target, prepared_root) if prepared_root else None
            )
            # The Phase 1 minimal hydration omits large compiled binaries. If
            # present, validate their header. The complete snapshot supports both checks.
            binaries = list((path.parent / "scratch").glob("*.r1cs"))
            if len(binaries) > 1:
                raise ValueError(f"Ambiguous compiled relation at {pointer}")
            outputs = None
            if target["precompile"] != "compiled":
                outputs = ""
            elif binaries:
                outputs = designated_outputs(binaries[0])
            targets[pointer] = target, outputs, staged
        target, outputs, staged = targets[pointer]
        if (
            target["case"],
            target["mode"],
            target["source"]["entrypoint"],
            target["compiler"]["prime"],
        ) != (
            case,
            review["mode"],
            review["entrypoint"],
            review["compiler_field"],
        ):
            raise ValueError(f"Target or field mismatch at {key(review)}")
        if outputs is not None and outputs != review["r1cs_outputs"]:
            raise ValueError(
                f"Incorrect designated output count at {key(review)}"
            )
        if staged and staged != (
            review["entrypoint_sha256"],
            review["checked_instance"],
        ):
            raise ValueError(f"Incorrect source identity at {key(review)}")


def render(fields, rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def replay(root, snapshot, prepared_root=None):
    fields, ledger = read_csv(root / "review/run_ledger.csv")
    qfields, queue = read_csv(root / "review/review_queue.csv")
    baseline_fields, baseline, pending = build_ledger(
        root / "results/runs.csv", root / "data/cases_manifest.csv"
    )
    if fields != qfields or (fields, ledger, queue) != (
        baseline_fields,
        baseline,
        pending,
    ):
        raise ValueError("Ledger or queue differs from normalized source runs")
    if len(ledger) != 1104 or len(queue) != 331:
        raise ValueError("Unexpected size for the preregistered cohort")
    _, reviews = read_csv(root / LOG)
    final = join_review(ledger, queue, reviews)
    verify_evidence(root, queue, reviews, snapshot, prepared_root)
    return render(fields + ["strict_match", "loose_match"], final)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, default=ROOT / RAW)
    parser.add_argument(
        "--prepared-root",
        type=Path,
        help="Verify staged source closures against the run inventories",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Require a byte-identical committed final table",
    )
    args = parser.parse_args()
    output = ROOT / FINAL
    data = replay(ROOT, args.snapshot, args.prepared_root)
    if args.check:
        if output.read_bytes() != data:
            parser.exit(1, "Final CSV differs from verified replay\n")
    else:
        with tempfile.NamedTemporaryFile(
            dir=output.parent, delete=False
        ) as tmp:
            tmp.write(data)
        Path(tmp.name).replace(output)
    print(
        f"Verified 331 review decisions and 1104 run keys. SHA-256 {hashlib.sha256(data).hexdigest()}"
    )


if __name__ == "__main__":
    main()
