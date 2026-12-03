#!/usr/bin/env python3
"""Audit staged Circom bytes, artifacts and recorded analyzer inputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import tomllib
from collections import defaultdict
from pathlib import Path

TOOLS = ("circomspect", "circom_civer", "conscs", "picus", "ecneproject", "zkfuzz")
ARTIFACT_TOOLS = {"conscs", "picus", "ecneproject"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def code_lines(path: Path) -> tuple[str, ...]:
    """Comment-only comparison is a review aid, not semantic equivalence."""
    return tuple(line.strip() for line in path.read_text(errors="replace").splitlines()
                 if line.strip() and not line.lstrip().startswith("//"))


def read_json(path: Path) -> dict:
    if not path.is_file():
        raise ValueError(f"Missing execution record: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"Expected JSON object: {path}")
    return value


def host_path(path: str, zkbugs_root: Path | None = None) -> Path:
    """Map the image's /zkhydra bind mounts to the checkout for verification."""
    zkbugs_root = zkbugs_root or Path.cwd().parent / "zkbugs"
    if path == "/zkhydra/zkbugs":
        return zkbugs_root
    if path.startswith("/zkhydra/zkbugs/"):
        return zkbugs_root / path.removeprefix("/zkhydra/zkbugs/")
    if path == "/zkhydra":
        return Path.cwd()
    if path.startswith("/zkhydra/"):
        return Path.cwd() / path.removeprefix("/zkhydra/")
    return Path(path)


def staged_record(target: dict, log: Path, case: str) -> tuple[Path, Path, str | None, str]:
    staging = target.get("staging")
    if isinstance(staging, dict):
        tree = host_path(staging["tree"])
        inventory = host_path(staging["inventory"])
        if inventory != tree / "sources.json":
            raise ValueError(f"Inconsistent staged inventory for {case}")
        return tree, inventory, staging.get("inventory_sha256"), "structured"
    # Historical controlled runs predate the staging field. New runs must not
    # depend on an INFO/DEBUG message to identify their input tree.
    if not log.is_file():
        raise ValueError(f"No structured staging record or historical log: {case}")
    text = log.read_text(errors="replace")
    match = re.search(
        r"corpora/circom-security/cache/manifest-sources/prepared/"
        + re.escape(case) + r"/direct/([0-9a-f]{20})/", text
    )
    if not match:
        raise ValueError(f"Cannot identify historical staged tree for {case}")
    tree = Path("corpora/circom-security/cache/manifest-sources/prepared") / case / "direct" / match.group(1)
    return tree, tree / "sources.json", None, "historical_log"


def command_record(path: Path) -> list[str] | None:
    record = read_json(path)
    command = record.get("command")
    if command is None:
        return None
    if not isinstance(command, list) or not all(isinstance(item, str) for item in command):
        raise ValueError(f"Invalid command in {path}")
    return command


def compile_command(scratch: Path) -> tuple[list[str] | None, str]:
    structured = scratch / "compile.json"
    if structured.is_file():
        return command_record(structured), "structured"
    historical = scratch / "compile.log"
    if historical.is_file():
        first = historical.read_text(errors="replace").splitlines()[0]
        if first.startswith("cmd: "):
            return shlex.split(first[5:]), "historical_compile_log"
    return None, "missing"


def analyzer_input(tool: str, ref_command: list[str] | None,
                   direct_command: list[str] | None,
                   ref_dir: Path, direct_dir: Path,
                   ref_entrypoint: Path, direct_entrypoint: Path,
                   zkbugs_root: Path) -> dict:
    if not ref_command or not direct_command:
        return {"confirmation": "unverified", "reason": "missing recorded command"}
    if tool in ARTIFACT_TOOLS:
        suffixes = (".r1cs", ".sym") if tool == "ecneproject" else (".r1cs",)
        for suffix in suffixes:
            reference = [host_path(item, zkbugs_root) for item in ref_command if item.endswith(suffix)]
            direct = [host_path(item) for item in direct_command if item.endswith(suffix)]
            if len(reference) != 1 or len(direct) != 1 or not reference[0].is_file() or not direct[0].is_file():
                return {"confirmation": "unverified", "reason": f"{suffix} command input is unavailable"}
            if reference[0].resolve() != (ref_dir / "scratch" / f"circuit{suffix}").resolve() or \
                    direct[0].resolve() != (direct_dir / "scratch" / f"circuit{suffix}").resolve():
                return {"confirmation": "unverified", "reason": f"{suffix} command input is not the case artifact"}
            if sha256(reference[0]) != sha256(direct[0]):
                return {"confirmation": "different", "reason": f"{suffix} command input differs"}
        return {"confirmation": "artifact_bytes_equal", "reason": "recorded command arguments name byte-identical artifacts"}
    if len(ref_command) < 2 or len(direct_command) < 2:
        return {"confirmation": "unverified", "reason": "source argument missing"}
    reference, direct = host_path(ref_command[1], zkbugs_root), host_path(direct_command[1])
    if reference.resolve() != ref_entrypoint.resolve() or direct.resolve() != direct_entrypoint.resolve():
        return {"confirmation": "unverified", "reason": "command does not name both case entrypoints"}
    if not reference.is_file() or not direct.is_file():
        return {"confirmation": "unverified", "reason": "recorded source argument is no longer available"}
    if sha256(reference) != sha256(direct):
        return {"confirmation": "different", "reason": "recorded source entrypoint bytes differ"}
    return {"confirmation": "entrypoint_bytes_equal", "reason": "recorded entrypoints match; transitive analyzer input is assessed separately"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, default=Path("corpora/circom-security/manifest.toml"))
    parser.add_argument("--dataset", type=Path, default=Path("../zkbugs/dataset"))
    parser.add_argument("--cases", help="Comma-separated selected shared cases")
    parser.add_argument("--tools", help="Comma-separated selected tools; defaults to corpus run metadata")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    out = args.out or args.run / "source_audit"
    ref, direct = args.run / "zkbugs", args.run / "corpus"
    manifest = tomllib.loads(args.manifest.read_text(encoding="utf-8"))
    shared = {case["name"]: case for case in manifest["cases"]
              if case["direct"]["entrypoint"].startswith("zkbugs:")}
    selected_file = args.run / "cases.txt"
    selected = (args.cases.split(",") if args.cases else
                selected_file.read_text().splitlines() if selected_file.is_file() else list(shared))
    selected = [name.strip() for name in selected if name.strip()]
    if not selected or len(selected) != len(set(selected)) or set(selected) - set(shared):
        raise SystemExit(f"Invalid shared-case selection: {selected}")
    reference_summary, direct_summary = read_json(ref / "summary.json"), read_json(direct / "summary.json")
    for label, summary in (("zkbugs", reference_summary), ("corpus", direct_summary)):
        if summary.get("mode") != "direct" or summary.get("processed") != len(selected) or summary.get("errors") != 0:
            raise SystemExit(f"Incomplete {label} direct run: {label}/summary.json")
    if direct_summary.get("run", {}).get("manifest_sha256") != sha256(args.manifest):
        raise SystemExit("Corpus run used a different manifest")
    selected_tools = (args.tools.split(",") if args.tools else direct_summary.get("run", {}).get("tools", []))
    if not selected_tools or len(selected_tools) != len(set(selected_tools)) or set(selected_tools) - set(TOOLS):
        raise SystemExit(f"Invalid tool selection: {selected_tools}")
    targets = {target["case"]: target for target in direct_summary.get("targets", [])}
    if set(targets) != set(selected):
        raise SystemExit("Corpus summary cases differ from selected cases")
    reference_by_hash: dict[str, list[Path]] = defaultdict(list)
    reference_by_name: dict[str, list[Path]] = defaultdict(list)
    for source in args.dataset.rglob("*.circom"):
        if source.is_file():
            reference_by_hash[sha256(source)].append(source)
            reference_by_name[source.name].append(source)

    cases = []
    for name in selected:
        direct_dir, ref_dir = direct / name / "direct", ref / name
        target = read_json(direct_dir / "target.json")
        if target.get("case") != name or target.get("mode") != "direct":
            raise SystemExit(f"Invalid target identity: {name}")
        prepared, inventory_path, inventory_hash, record_kind = staged_record(
            target, direct_dir / "run.log", name
        )
        if inventory_hash and sha256(inventory_path) != inventory_hash:
            raise SystemExit(f"Staged source inventory changed: {inventory_path}")
        inventory = read_json(inventory_path)
        nonidentical = []
        for relative, provenance in inventory.items():
            staged = prepared / relative
            expected = provenance["sha256"]
            if not staged.is_file() or sha256(staged) != expected:
                raise SystemExit(f"Staged file differs from inventory: {staged}")
            if expected in reference_by_hash:
                continue
            candidates = reference_by_name.get(staged.name, [])
            nonidentical.append({
                "file": str(staged), "sha256": expected,
                "source": provenance["source"],
                "same_noncomment_lines": [str(path) for path in candidates if code_lines(path) == code_lines(staged)],
                "same_basename_reference_files": [str(path) for path in candidates],
            })
        artifacts = {}
        for extension in ("r1cs", "sym"):
            reference = ref_dir / "scratch" / f"circuit.{extension}"
            staged = direct_dir / "scratch" / f"circuit.{extension}"
            if not reference.is_file() or not staged.is_file():
                raise SystemExit(f"Missing {extension} for {name}")
            artifacts[extension] = {
                "zkbugs_sha256": sha256(reference), "corpus_sha256": sha256(staged),
                "identical": sha256(reference) == sha256(staged),
            }
        commands = {}
        analyzer_inputs = {}
        for tool in selected_tools:
            reference_command = command_record(ref_dir / tool / "tool_output.json")
            direct_command = command_record(direct_dir / tool / "tool_output.json")
            commands[tool] = {"zkbugs": reference_command, "corpus": direct_command}
            reference_entrypoint = args.dataset.parent / shared[name]["direct"]["entrypoint"].split(":", 1)[1]
            direct_entrypoint = host_path(target.get("staging", {}).get("entrypoint", "")) if target.get("staging") else next(prepared.rglob("circuit.circom"), prepared)
            analyzer_inputs[tool] = analyzer_input(
                tool, reference_command, direct_command,
                ref_dir, direct_dir, reference_entrypoint, direct_entrypoint,
                args.dataset.parent.resolve(),
            )
        ref_compile, ref_compile_source = compile_command(ref_dir / "scratch")
        direct_compile, direct_compile_source = compile_command(direct_dir / "scratch")
        cases.append({
            "target_id": shared[name]["direct"]["target_id"], "case": name,
            "staged_tree": str(prepared), "staging_record": record_kind,
            "inventory_sha256": sha256(inventory_path),
            "staged_files": len(inventory),
            "byte_identical_to_some_zkbugs_dataset_file": len(inventory) - len(nonidentical),
            "nonidentical_files": nonidentical, "artifacts": artifacts,
            "compile_commands": {"zkbugs": ref_compile, "corpus": direct_compile},
            "compile_command_sources": {"zkbugs": ref_compile_source, "corpus": direct_compile_source},
            "tool_commands": commands, "analyzer_inputs": analyzer_inputs,
        })
    out.mkdir(parents=True, exist_ok=True)
    (out / "sources.json").write_text(json.dumps(cases, indent=2, ensure_ascii=False) + "\n")
    files = sum(case["staged_files"] for case in cases)
    exact = sum(case["byte_identical_to_some_zkbugs_dataset_file"] for case in cases)
    artifacts_equal = sum(all(item["identical"] for item in case["artifacts"].values()) for case in cases)
    confirmed = sum(item["confirmation"] in {"artifact_bytes_equal", "entrypoint_bytes_equal"}
                    for case in cases for item in case["analyzer_inputs"].values())
    lines = [
        "# Controlled source audit", "",
        f"Cases: {len(cases)}; staged Circom files: {files}; byte matches against any prepared zkbugs dataset file: {exact}.",
        f"Cases with byte-identical R1CS and SYM: {artifacts_equal}/{len(cases)}.",
        f"Recorded analyzer arguments with verified artifact or entrypoint bytes: {confirmed}/{len(cases) * len(selected_tools)}.",
        "These are distinct claims: artifact equality says nothing about a source parser; a dataset-wide byte match does not establish that the matching file was used by the reference command; an entrypoint match alone does not establish transitive include closure.",
        "Each tool's command and the precise extent of its input confirmation are in sources.json.",
        "Files with only matching noncomment lines remain nonidentical source bytes.", "",
    ]
    for case in cases:
        for item in case["nonidentical_files"]:
            lines.append(f"- `{case['case']}`: `{item['file']}`; same noncomment lines in {len(item['same_noncomment_lines'])} reference file(s).")
    (out / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Audited {len(cases)} cases, {exact}/{files} dataset byte matches, {artifacts_equal} artifact pairs")


if __name__ == "__main__":
    main()
