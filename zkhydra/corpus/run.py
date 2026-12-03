"""Run manifest targets through zkHydra's shared tool executor."""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import os
import re
import subprocess
from pathlib import Path

from zkhydra.core import (
    ARTIFACT_TOOLS,
    _run_units,
    execute_tools,
    precompile_circuit,
)
from zkhydra.corpus.manifest import (
    ManifestError,
    load_manifest,
)
from zkhydra.corpus.stage import stage_variant
from zkhydra.tools.base import Input, ToolStatus
from zkhydra.utils.logger import setup_logging
from zkhydra.utils.tools_resolver import resolve_tools


def _compiler_runtime() -> str | None:
    try:
        result = subprocess.run(
            ["circom", "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _runtime_versions() -> dict[str, str | None]:
    commands = {
        "circom": ["circom", "--version"],
        "circomspect": ["circomspect", "--version"],
        "circom_civer": ["civer_circom", "--version"],
        "zkfuzz": ["zkfuzz", "--version"],
        "julia": ["julia", "--version"],
        "z3": ["z3", "--version"],
        "cvc5": ["cvc5", "--version"],
    }
    versions = {}
    for name, command in commands.items():
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, check=False, timeout=5
            )
            version = (result.stdout or result.stderr).strip().splitlines()
            versions[name] = version[0] if result.returncode == 0 and version else None
        except (OSError, subprocess.TimeoutExpired):
            versions[name] = None
    return versions


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tool_row(result, *, precompiled: bool = False) -> dict:
    raw_path = getattr(result, "raw_output_file", None)
    raw = ""
    if raw_path and Path(raw_path).is_file():
        raw = Path(raw_path).read_text(encoding="utf-8", errors="replace").lower()
    if result.status == ToolStatus.TIMEOUT:
        outcome = "timeout"
    elif "cannot determine whether the circuit is properly constrained" in raw:
        outcome = "indeterminate"
    elif "error[p1003]" in raw and "not supported by the compiler" in raw:
        outcome = "unsupported_profile"
    elif precompiled and (
        ("error[p1000]" in raw and "unrecognized token" in raw)
        or ("error[p1012]" in raw and "illegal expression" in raw)
    ):
        # A source accepted by the shared Circom compiler can still use syntax
        # that an analyzer's embedded parser does not understand.
        outcome = "unsupported_profile"
    elif "error[p1000]" in raw or "could not open include" in raw:
        outcome = "input_error" if result.status == ToolStatus.FAILED else "diagnostic_only"
    elif result.status == ToolStatus.FAILED:
        outcome = "tool_error"
    elif result.findings_count and re.search(
        r"number of timeout components[^\n]*:\s*[1-9]\d*", raw
    ):
        outcome = "partial_with_findings"
    elif result.findings_count:
        outcome = "completed_with_findings"
    else:
        outcome = "completed_without_findings"
    return {
        "status": result.status.value,
        "outcome": outcome,
        "findings_count": result.findings_count,
        "error": getattr(result, "error", None),
        "raw_output_file": getattr(result, "raw_output_file", None),
    }


def _process_target(
    unit: dict,
    *,
    tools: list[str],
    timeout: int,
    output: Path,
    log_level: str,
    in_worker: bool,
) -> dict:
    target_dir = output / unit["case"] / unit["mode"]
    target_dir.mkdir(parents=True, exist_ok=True)
    if in_worker:
        setup_logging(
            log_level,
            target_dir,
            file_logging=True,
            log_filename="run.log",
            console=False,
        )
    input_paths: Input = unit["input"]
    compile_status = "not_requested"
    compile_error = None
    if ARTIFACT_TOOLS.intersection(tools):
        compiled = precompile_circuit(
            input_paths,
            target_dir / "scratch",
            timeout,
            compiler_flags=tuple(unit["compiler"]["flags"]),
        )
        if compiled is None:
            compile_log = target_dir / "scratch" / "compile.log"
            compile_text = compile_log.read_text(encoding="utf-8") if compile_log.exists() else ""
            compile_status = "timeout" if "[circom compile timed out]" in compile_text else "failed"
            compile_error = str(compile_log)
            logging.warning("%s: precompile failed", unit["bug_name"])
        else:
            compile_status = "compiled"
            input_paths = compiled
    # Artifact consumers must never silently compile a different circuit after
    # the shared compile fails. Source-based tools can still produce evidence.
    runnable_tools = [
        name for name in tools
        if compile_status not in {"failed", "timeout"} or name not in ARTIFACT_TOOLS
    ]
    registry = {}
    unavailable_tools = {}
    for name in runnable_tools:
        try:
            loaded = resolve_tools([name])
            if name in loaded:
                registry[name] = loaded[name]
            else:
                unavailable_tools[name] = "tool is not registered"
        except (Exception, SystemExit) as exc:
            unavailable_tools[name] = f"{type(exc).__name__}: {exc}"
            logging.exception("%s: tool is unavailable", name)
    results = execute_tools(registry, input_paths, target_dir, timeout)
    tool_rows = {
        name: _tool_row(result, precompiled=compile_status == "compiled")
        for name, result in results.items()
    }
    for name, error in unavailable_tools.items():
        tool_rows[name] = {
            "status": "failed",
            "outcome": "tool_error",
            "findings_count": 0,
            "error": error,
            "raw_output_file": None,
        }
    for name in tools:
        if name in ARTIFACT_TOOLS and compile_status in {"failed", "timeout"}:
            tool_rows[name] = {
                "status": "failed" if compile_status == "failed" else "timeout",
                "outcome": "input_error" if compile_status == "failed" else "timeout",
                "findings_count": 0,
                "error": "shared circuit compilation failed",
                "raw_output_file": compile_error,
            }
    row = {
        "case": unit["case"],
        "target_id": unit["target_id"],
        "mode": unit["mode"],
        "status": "processed",
        "source": unit["source"],
        "staging": unit.get("staging"),
        "compiler": unit["compiler"],
        "precompile": compile_status,
        "precompile_log": compile_error,
        "tools": tool_rows,
    }
    (target_dir / "target.json").write_text(
        json.dumps(row, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return {"bug_name": unit["bug_name"], **row}


def run_corpus(
    manifest_path: Path,
    *,
    cache: Path,
    mode: str,
    tools: list[str],
    timeout: int,
    output: Path,
    jobs: int = 1,
    selectors: set[str] | None = None,
    log_level: str = "INFO",
) -> dict:
    """Validate all selected entrypoints before starting any tool."""
    if mode not in {"direct", "original", "both"}:
        raise ManifestError(f"unknown corpus mode: {mode}")
    manifest = load_manifest(manifest_path)
    cases = manifest.selected(selectors)
    modes = ("direct", "original") if mode == "both" else (mode,)
    units: list[dict] = []
    unavailable: list[dict] = []
    for selected_mode in modes:
        for case in cases:
            variant = getattr(case, selected_mode)
            if variant is None:
                unavailable.append(
                    {
                        "case": case.name,
                        "mode": selected_mode,
                        "reason": case.original_unavailable,
                    }
                )
                continue
            input_paths = stage_variant(
                manifest, cache, case, variant, selected_mode
            )
            staged_tree = Path(input_paths.codebase).resolve()
            inventory_path = staged_tree / "sources.json"
            if not inventory_path.is_file():
                raise ManifestError(f"{case.name}: missing staged source inventory: {inventory_path}")
            units.append(
                {
                    "bug_name": f"{case.name}/{selected_mode}",
                    "case": case.name,
                    "target_id": variant.target_id,
                    "mode": selected_mode,
                    "input": input_paths,
                    "staging": {
                        "tree": str(staged_tree),
                        "entrypoint": input_paths.circuit_file,
                        "inventory": str(inventory_path),
                        "inventory_sha256": _file_sha256(inventory_path),
                    },
                    "source": {
                        "repository": case.repo,
                        "commit": case.commit,
                        "report": case.report,
                        "entrypoint": variant.entrypoint,
                    },
                    "compiler": {
                        "version": case.compiler,
                        "prime": case.prime,
                        "flags": case.flags,
                    },
                }
            )
    output.mkdir(parents=True, exist_ok=True)
    worker = functools.partial(
        _process_target,
        tools=tools,
        timeout=timeout,
        output=output,
        log_level=log_level,
    )
    rows, errors = _run_units(
        units, worker, jobs, extra_error_fields={"mode": mode}
    )
    by_name = {unit["bug_name"]: unit for unit in units}
    for error in errors:
        unit = by_name[error["bug_name"]]
        error.update(
            case=unit["case"],
            target_id=unit["target_id"],
            mode=unit["mode"],
        )
    summary = {
        "mode": mode,
        "manifest": str(manifest_path.resolve()),
        "runtime_circom": _compiler_runtime(),
        "run": {
            "manifest_sha256": _file_sha256(manifest_path),
            "image_id": os.environ.get("ZKHYDRA_IMAGE_ID"),
            "git_head": os.environ.get("ZKHYDRA_GIT_HEAD"),
            "tools": tools,
            "versions": _runtime_versions(),
            "random_seed": None,
            "timeout_seconds": timeout,
            "jobs": jobs,
        },
        "total_targets": len(units),
        "processed": len(rows),
        "errors": len(errors),
        "unavailable": unavailable,
        "targets": rows + errors,
    }
    (output / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return summary
