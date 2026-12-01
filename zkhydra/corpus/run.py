"""Run manifest targets through zkHydra's shared tool executor."""

from __future__ import annotations

import functools
import json
import logging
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
from zkhydra.tools.base import Input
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
    if ARTIFACT_TOOLS.intersection(tools):
        compiled = precompile_circuit(
            input_paths,
            target_dir / "scratch",
            timeout,
            compiler_flags=tuple(unit["compiler"]["flags"]),
        )
        if compiled is None:
            compile_status = "failed"
            logging.warning("%s: precompile failed", unit["bug_name"])
        else:
            compile_status = "verified"
            input_paths = compiled
    results = execute_tools(
        resolve_tools(tools), input_paths, target_dir, timeout
    )
    row = {
        "case": unit["case"],
        "target_id": unit["target_id"],
        "mode": unit["mode"],
        "status": "processed",
        "source": unit["source"],
        "compiler": unit["compiler"],
        "precompile": compile_status,
        "tools": {
            name: {
                "status": result.status.value,
                "findings_count": result.findings_count,
            }
            for name, result in results.items()
        },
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
            units.append(
                {
                    "bug_name": f"{case.name}/{selected_mode}",
                    "case": case.name,
                    "target_id": variant.target_id,
                    "mode": selected_mode,
                    "input": input_paths,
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
