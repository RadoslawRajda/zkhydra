"""Small, human-edited corpus manifest and pinned source resolution."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zkhydra.corpus.git_source import (
    GitSourceError,
    ensure_git_checkout,
    verify_git_checkout,
)
from zkhydra.corpus.npm_source import NpmSourceError, ensure_npm_source


class ManifestError(ValueError):
    """The manifest or a prepared source does not satisfy its contract."""


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_TARGET = re.compile(r"target-[0-9]{3}\Z")


@dataclass(frozen=True)
class Variant:
    target_id: str
    entrypoint: str
    include: tuple[str, ...]
    maps: dict[str, str]
    overrides: dict[str, str]
    strip_main: tuple[str, ...]


@dataclass(frozen=True)
class Case:
    name: str
    repo: str
    commit: str
    report: str | None
    compiler: str
    prime: str
    flags: tuple[str, ...]
    license: str | None
    direct: Variant
    original: Variant | None
    original_unavailable: str | None
    source_compat: str | None


@dataclass(frozen=True)
class Source:
    repo: str | None = None
    commit: str | None = None
    url: str | None = None
    integrity: str | None = None
    setup: str | None = None


@dataclass(frozen=True)
class Manifest:
    root: Path
    sources: dict[str, Source]
    cases: tuple[Case, ...]

    def selected(self, names: set[str] | None = None) -> tuple[Case, ...]:
        if names is None:
            return self.cases
        selected = tuple(case for case in self.cases if case.name in names)
        if {case.name for case in selected} != names:
            raise ManifestError(
                f"unknown cases: {sorted(names - {case.name for case in selected})}"
            )
        return selected


def _ref(value: str, aliases: set[str]) -> None:
    if not isinstance(value, str) or ":" not in value:
        raise ManifestError(f"source reference needs alias:path: {value!r}")
    alias, path = value.split(":", 1)
    relative = Path(path)
    if (
        alias not in aliases
        or not path
        or relative.is_absolute()
        or ".." in relative.parts
    ):
        raise ManifestError(f"unsafe or unknown source reference: {value!r}")


def _variant(data: Any, aliases: set[str]) -> Variant:
    if not isinstance(data, dict) or set(data) - {
        "target_id",
        "entrypoint",
        "include",
        "maps",
        "overrides",
        "strip_main",
    }:
        raise ManifestError(
            "variant needs target_id, entrypoint and optional include"
        )
    target_id = data.get("target_id")
    if not isinstance(target_id, str) or not _TARGET.fullmatch(target_id):
        raise ManifestError(f"invalid target ID: {target_id!r}")
    entrypoint = data.get("entrypoint")
    _ref(entrypoint, aliases)
    include = data.get("include", [])
    if not isinstance(include, list):
        raise ManifestError(f"{target_id}: include must be a list")
    for path in include:
        _ref(path, aliases)
    maps = data.get("maps", {})
    if not isinstance(maps, dict):
        raise ManifestError(f"{target_id}: maps must be a table")
    for prefix, ref in maps.items():
        if (
            not isinstance(prefix, str)
            or not prefix
            or Path(prefix).is_absolute()
        ):
            raise ManifestError(f"{target_id}: invalid include map prefix")
        _ref(ref, aliases)
    overrides = data.get("overrides", {})
    if not isinstance(overrides, dict):
        raise ManifestError(f"{target_id}: overrides must be a table")
    for include_path, ref in overrides.items():
        if (
            not isinstance(include_path, str)
            or not include_path
            or Path(include_path).is_absolute()
        ):
            raise ManifestError(f"{target_id}: invalid override path")
        _ref(ref, aliases)
    strip_main = data.get("strip_main", [])
    if not isinstance(strip_main, list) or any(
        not isinstance(path, str) or not path or Path(path).is_absolute()
        for path in strip_main
    ):
        raise ManifestError(f"{target_id}: strip_main must list include paths")
    return Variant(
        target_id,
        entrypoint,
        tuple(include),
        maps,
        overrides,
        tuple(strip_main),
    )


def load_manifest(path: Path) -> Manifest:
    """Validate the author-facing format without fetching anything."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError(f"cannot read {path}: {exc}") from exc
    if (
        set(data) != {"schema_version", "sources", "cases"}
        or data["schema_version"] != 1
    ):
        raise ManifestError("unsupported manifest schema")
    raw_sources = data["sources"]
    if not isinstance(raw_sources, dict) or not isinstance(data["cases"], list):
        raise ManifestError("sources and cases must be tables")
    sources: dict[str, Source] = {}
    for alias, source in raw_sources.items():
        if alias in {"project", "local"} or not _NAME.fullmatch(alias):
            raise ManifestError(f"invalid source alias: {alias}")
        if not isinstance(source, dict):
            raise ManifestError(f"{alias}: source must be a table")
        if set(source) in ({"repo", "commit"}, {"repo", "commit", "setup"}):
            if (
                not isinstance(source["repo"], str)
                or not isinstance(source["commit"], str)
                or not _COMMIT.fullmatch(source["commit"])
                or source.get("setup") not in {None, "zkbugs"}
            ):
                raise ManifestError(f"{alias}: invalid Git source")
            sources[alias] = Source(
                repo=source["repo"],
                commit=source["commit"],
                setup=source.get("setup"),
            )
        elif set(source) == {"url", "integrity"}:
            if (
                not isinstance(source["url"], str)
                or not isinstance(source["integrity"], str)
                or not source["integrity"].startswith("sha512-")
            ):
                raise ManifestError(f"{alias}: invalid npm source")
            sources[alias] = Source(
                url=source["url"], integrity=source["integrity"]
            )
        else:
            raise ManifestError(
                f"{alias}: expected Git commit or npm integrity"
            )
    cases: list[Case] = []
    ids: set[str] = set()
    for item in data["cases"]:
        if not isinstance(item, dict) or set(item) - {
            "name",
            "repo",
            "commit",
            "report",
            "license",
            "compiler",
            "prime",
            "flags",
            "source_compat",
            "direct",
            "original",
        }:
            raise ManifestError("case has unsupported fields")
        name, repo, commit = (
            item.get("name"),
            item.get("repo"),
            item.get("commit"),
        )
        if (
            not isinstance(name, str)
            or not _NAME.fullmatch(name)
            or not isinstance(repo, str)
            or not isinstance(commit, str)
            or not _COMMIT.fullmatch(commit)
            or name in {case.name for case in cases}
        ):
            raise ManifestError(f"invalid or repeated case: {name!r}")
        report = item.get("report")
        if report is not None and (
            not isinstance(report, str) or not report.startswith("https://")
        ):
            raise ManifestError(f"{name}: report must be an HTTPS URL")
        aliases = set(sources) | {"project", "local"}
        direct = _variant(item.get("direct"), aliases)
        raw_original = item.get("original")
        unavailable = None
        if isinstance(raw_original, dict) and set(raw_original) == {
            "unavailable"
        }:
            unavailable = raw_original["unavailable"]
            if not isinstance(unavailable, str) or not unavailable:
                raise ManifestError(f"{name}: unavailable reason is required")
            original = None
        else:
            original = _variant(raw_original, aliases)
        for variant in (direct, original):
            if variant is None:
                continue
            if variant.target_id in ids:
                raise ManifestError(f"duplicate target ID: {variant.target_id}")
            ids.add(variant.target_id)
        flags = item.get("flags", ["--O0", "--r1cs", "--sym"])
        if not isinstance(flags, list) or any(
            not isinstance(flag, str) for flag in flags
        ):
            raise ManifestError(f"{name}: compiler flags must be strings")
        source_compat = item.get("source_compat")
        if source_compat is not None and (
            not isinstance(source_compat, str)
            or source_compat not in {
                "zkbugs_zkopru_circom2",
                "zkbugs_telepathy_circom2",
            }
        ):
            raise ManifestError(f"{name}: unsupported source compatibility profile")
        cases.append(
            Case(
                name,
                repo,
                commit,
                report,
                item.get("compiler", "2.1.6"),
                item.get("prime", "bn128"),
                tuple(flags),
                item.get("license"),
                direct,
                original,
                unavailable,
                source_compat,
            )
        )
    if not cases:
        raise ManifestError("manifest has no cases")
    return Manifest(path.parent.resolve(), sources, tuple(cases))


def _checkout_name(repo: str, commit: str) -> str:
    from hashlib import sha256

    return f"git-{sha256(repo.encode()).hexdigest()[:16]}-{commit}"


def prepare(
    manifest: Manifest, cache: Path, names: set[str] | None = None
) -> None:
    """Fetch only selected pinned repositories; existing checkouts are reused."""
    requested: set[tuple[str, str]] = set()
    npm_requested: set[str] = set()
    for case in manifest.selected(names):
        for variant in (case.direct, case.original):
            if variant is None:
                continue
            for ref in (
                variant.entrypoint,
                *variant.include,
                *variant.maps.values(),
                *variant.overrides.values(),
            ):
                alias = ref.split(":", 1)[0]
                if alias == "project":
                    requested.add((case.repo, case.commit))
                elif alias in manifest.sources:
                    source = manifest.sources[alias]
                    if source.repo is not None and source.commit is not None:
                        requested.add((source.repo, source.commit))
                    else:
                        npm_requested.add(alias)
    for repo, commit in sorted(requested):
        try:
            ensure_git_checkout(
                repo, commit, cache / "external" / _checkout_name(repo, commit)
            )
        except GitSourceError as exc:
            raise ManifestError(str(exc)) from exc
    for alias in sorted(npm_requested):
        source = manifest.sources[alias]
        try:
            ensure_npm_source(alias, source.url, source.integrity, cache)
        except NpmSourceError as exc:
            raise ManifestError(str(exc)) from exc
    _prepare_zkbugs_codebases(manifest, cache, manifest.selected(names))
    _materialize_zkbugs_tree(manifest, cache, manifest.selected(names))
    for case in manifest.selected(names):
        for variant in (case.direct, case.original):
            if variant is not None:
                from zkhydra.corpus.stage import stage_variant

                stage_variant(
                    manifest,
                    cache,
                    case,
                    variant,
                    "direct" if variant is case.direct else "original",
                )


def _prepare_zkbugs_codebases(
    manifest: Manifest, cache: Path, cases: tuple[Case, ...]
) -> None:
    """Materialize only codebase checkouts referenced by selected targets."""
    zkbugs = manifest.sources.get("zkbugs")
    if zkbugs is None or zkbugs.repo is None or zkbugs.commit is None:
        return
    root = cache / "external" / _checkout_name(zkbugs.repo, zkbugs.commit)
    requests: set[tuple[str, str, str]] = set()
    codebase_sources: dict[str, tuple[str, str]] = {}
    for config in (root / "dataset/circom").rglob("zkbugs_config.json"):
        try:
            data = json.loads(config.read_text())
            entry = next(iter(data.values()))
            codebase = entry["Codebase"]
            repo = entry["Project"]
            commit = entry["Commit"]
        except (OSError, ValueError, KeyError, TypeError, StopIteration):
            continue
        if (
            isinstance(codebase, str)
            and isinstance(repo, str)
            and isinstance(commit, str)
        ):
            if "/releases/" in repo:
                repo = "/".join(repo.split("/")[:5])
            codebase_sources[codebase] = (repo, commit)
    for case in cases:
        for variant in (case.direct, case.original):
            if variant is None:
                continue
            refs = (
                variant.entrypoint,
                *variant.include,
                *variant.maps.values(),
                *variant.overrides.values(),
            )
            for ref in refs:
                if not ref.startswith("zkbugs:dataset/codebases/circom/"):
                    continue
                relative = ref.split(":", 1)[1]
                parts = Path(relative).parts
                # dataset/codebases/circom/<org>/<repo>/<commit>/...
                if len(parts) < 6 or parts[:3] != (
                    "dataset",
                    "codebases",
                    "circom",
                ):
                    continue
                commit = parts[5]
                if not re.fullmatch(r"[0-9a-f]{40}", commit):
                    continue
                codebase = str(Path(*parts[:6]))
                source = codebase_sources.get(codebase)
                if source is not None and source[1] == commit:
                    requests.add(
                        (
                            codebase,
                            source[0],
                            commit,
                        )
                    )

    for relative_root, repo, commit in sorted(requests):
        destination = root / relative_root
        try:
            ensure_git_checkout(repo, commit, destination)
        except GitSourceError as exc:
            raise ManifestError(str(exc)) from exc


def _materialize_zkbugs_tree(
    manifest: Manifest, cache: Path, cases: tuple[Case, ...]
) -> None:
    """Export only referenced dataset files from the pinned zkbugs Git tree."""
    source = manifest.sources.get("zkbugs")
    if source is None or source.repo is None or source.commit is None:
        return
    checkout = cache / "external" / _checkout_name(source.repo, source.commit)
    try:
        verify_git_checkout(source.commit, checkout)
    except GitSourceError as exc:
        raise ManifestError(str(exc)) from exc
    requested: set[str] = set()
    for case in cases:
        for variant in (case.direct, case.original):
            if variant is None:
                continue
            for ref in (
                variant.entrypoint,
                *variant.include,
                *variant.maps.values(),
                *variant.overrides.values(),
            ):
                if ref.startswith("zkbugs:dataset/circom/"):
                    requested.add(ref.split(":", 1)[1])
    for relative in sorted(requested):
        source_file = checkout / relative
        if source_file.is_file():
            continue
        result = subprocess.run(
            ["git", "show", f"{source.commit}:{relative}"],
            cwd=checkout,
            capture_output=True,
            check=False,
        )
        if result.returncode:
            raise ManifestError(
                f"zkbugs source missing at pinned commit {source.commit}: {relative}"
            )
        # Some manifest references name include roots (directories), such as
        # circomlib/circuits. Those are materialized from dependency sources.
        if result.stdout.startswith(b"tree "):
            continue
        source_file.parent.mkdir(parents=True, exist_ok=True)
        source_file.write_bytes(result.stdout)


def resolve_ref(manifest: Manifest, cache: Path, case: Case, ref: str) -> Path:
    """Resolve a checked-out or tracked path and require that it exists."""
    alias, relative = ref.split(":", 1)
    if alias == "local":
        source_root = manifest.root
    else:
        if alias == "project":
            source_root = (
                cache / "external" / _checkout_name(case.repo, case.commit)
            )
        else:
            source = manifest.sources[alias]
            source_root = (
                cache / "external" / _checkout_name(source.repo, source.commit)
                if source.repo is not None and source.commit is not None
                else cache / "npm" / alias
            )
    path = source_root / relative
    if not path.resolve().is_relative_to(source_root.resolve()):
        raise ManifestError(f"{case.name}: source escapes its checkout: {ref}")
    if not path.exists():
        raise ManifestError(f"{case.name}: missing source {ref} at {path}")
    return path
