"""Build a small, sealed circuit workspace from pinned source files."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from zkhydra.corpus.manifest import (
    Case,
    Manifest,
    ManifestError,
    Variant,
    resolve_ref,
)
from zkhydra.corpus.source_compat import transform_source
from zkhydra.tools.base import Input

_INCLUDE = re.compile(r'^\s*include\s+"([^"]+)"\s*;', re.MULTILINE)
_MAIN = re.compile(rb"(?m)^[ \t]*component[ \t]+main\b")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strip_terminal_main(data: bytes, source: Path) -> bytes:
    """Remove a single terminal main declaration from an included circuit."""
    matches = list(_MAIN.finditer(data))
    if len(matches) != 1:
        raise ManifestError(f"{source}: expected one component main")
    start = matches[0].start()
    depth = {ord("("): 0, ord("["): 0, ord("{"): 0}
    closing = {ord(")"): ord("("), ord("]"): ord("["), ord("}"): ord("{")}
    cursor = start
    while cursor < len(data):
        if data[cursor : cursor + 2] == b"//":
            end = data.find(b"\n", cursor + 2)
            cursor = len(data) if end < 0 else end + 1
            continue
        if data[cursor : cursor + 2] == b"/*":
            end = data.find(b"*/", cursor + 2)
            if end < 0:
                raise ManifestError(f"{source}: unterminated comment")
            cursor = end + 2
            continue
        character = data[cursor]
        if character in (ord('"'), ord("'")):
            quote = character
            cursor += 1
            while cursor < len(data):
                if data[cursor] == ord("\\"):
                    cursor += 2
                elif data[cursor] == quote:
                    cursor += 1
                    break
                else:
                    cursor += 1
            else:
                raise ManifestError(f"{source}: unterminated string")
            continue
        if character in depth:
            depth[character] += 1
        elif character in closing:
            opening = closing[character]
            depth[opening] -= 1
            if depth[opening] < 0:
                raise ManifestError(f"{source}: unbalanced main declaration")
        elif character == ord(";") and not any(depth.values()):
            tail = re.sub(
                rb"/\*.*?\*/|//[^\n]*", b"", data[cursor + 1 :], flags=re.DOTALL
            )
            if tail.strip():
                raise ManifestError(f"{source}: code follows component main")
            return data[:start]
        cursor += 1
    raise ManifestError(f"{source}: incomplete component main")


def stage_variant(
    manifest: Manifest,
    cache: Path,
    case: Case,
    variant: Variant,
    mode: str,
) -> Input:
    """Resolve includes and atomically stage only the circuit source closure."""
    source = resolve_ref(manifest, cache, case, variant.entrypoint)
    if not source.is_file() or source.suffix != ".circom":
        raise ManifestError(f"{case.name}: invalid entrypoint: {source}")
    search_roots = [
        resolve_ref(manifest, cache, case, ref) for ref in variant.include
    ]
    mapped_roots = {
        prefix: resolve_ref(manifest, cache, case, ref)
        for prefix, ref in variant.maps.items()
    }
    overrides = {
        name: resolve_ref(manifest, cache, case, ref)
        for name, ref in variant.overrides.items()
    }
    if any(not root.is_dir() for root in search_roots):
        raise ManifestError(f"{case.name}: include root is not a directory")
    aliases = {
        ref.split(":", 1)[0]
        for ref in (
            variant.entrypoint,
            *variant.include,
            *variant.maps.values(),
            *variant.overrides.values(),
        )
    }
    allowed_roots = [
        resolve_ref(manifest, cache, case, f"{alias}:.").resolve()
        for alias in aliases
    ]
    circomlib_root = None
    # Keep Circomlib imports pinned to the same checkout used by zkbugs when
    # that source is available. The npm tarball is not byte-identical to the
    # pinned zkbugs tree and can change whether historical circuits compile.
    circomlib_refs = [
        "zkbugs:dataset/circom/dependencies/circomlib/circuits",
        "circomlib024:circuits",
    ]
    for circomlib_ref in circomlib_refs:
        source_alias = circomlib_ref.split(":", 1)[0]
        if source_alias not in manifest.sources:
            continue
        try:
            candidate = resolve_ref(manifest, cache, case, circomlib_ref)
        except ManifestError:
            continue
        if candidate.is_dir():
            circomlib_root = candidate.resolve()
            allowed_roots.append(circomlib_root)
            break
    result_root = cache / "prepared" / case.name / mode
    result_root.mkdir(parents=True, exist_ok=True)

    def within_allowed_root(path: Path) -> bool:
        resolved = path.resolve()
        return any(resolved.is_relative_to(root) for root in allowed_roots)

    with tempfile.TemporaryDirectory(prefix=".stage-", dir=result_root) as tmp:
        staging = Path(tmp)
        # A fixed depth keeps parent-relative includes inside the workspace.
        entrypoint = staging / "src/a/b/c/d/e" / source.name
        files: dict[str, dict[str, str]] = {}
        staged_sources: dict[tuple[Path, str], Path] = {}
        used_overrides: set[str] = set()
        used_transforms: set[str] = set()

        def copy_closure(
            original: Path, destination: Path, strip_main: bool = False
        ) -> None:
            destination = Path(os.path.normpath(destination))
            if not any(
                original.resolve().is_relative_to(root)
                for root in allowed_roots
            ):
                raise ManifestError(
                    f"{case.name}: include escapes pinned source: {original}"
                )
            resolved = destination.resolve(strict=False)
            if not resolved.is_relative_to(staging.resolve()):
                raise ManifestError(
                    f"{case.name}: include escapes staged workspace"
                )
            raw_data = original.read_bytes()
            data = transform_source(case.source_compat, original, raw_data)
            compatibility_applied = data != raw_data
            if strip_main:
                data = _strip_terminal_main(data, original)
            relative = destination.relative_to(staging).as_posix()
            digest = hashlib.sha256(data).hexdigest()
            if relative in files:
                if files[relative]["sha256"] != digest:
                    raise ManifestError(
                        f"{case.name}: conflicting include at {relative}"
                    )
                return
            try:
                source_id = (
                    "cache:"
                    + original.absolute()
                    .relative_to(cache.absolute())
                    .as_posix()
                )
            except ValueError:
                source_id = (
                    "local:"
                    + original.absolute().relative_to(manifest.root).as_posix()
                )
            source_key = (original.resolve(), digest)
            canonical = staged_sources.get(source_key)
            record = {"sha256": digest, "source": source_id}
            if compatibility_applied:
                record["source_compat"] = case.source_compat
            if canonical is not None:
                record["alias"] = canonical.relative_to(staging).as_posix()
            else:
                staged_sources[source_key] = destination
            files[relative] = record
            destination.parent.mkdir(parents=True, exist_ok=True)
            if canonical is None:
                destination.write_bytes(data)
            else:
                destination.symlink_to(
                    os.path.relpath(canonical, destination.parent)
                )
            for name in _INCLUDE.findall(data.decode("utf-8")):
                include = Path(name)
                if include.is_absolute():
                    raise ManifestError(
                        f"{case.name}: absolute include {name!r}"
                    )
                candidates = [overrides[name]] if name in overrides else []
                if name in overrides:
                    used_overrides.add(name)
                for prefix, root in sorted(
                    mapped_roots.items(), key=lambda item: -len(item[0])
                ):
                    if name == prefix or name.startswith(prefix + "/"):
                        if name == prefix and root.is_file():
                            candidates.append(root)
                        elif root.is_dir():
                            candidates.append(
                                root / name.removeprefix(prefix).lstrip("/")
                            )
                marker = "circomlib/circuits/"
                include_name = include.as_posix()
                if marker in include_name and circomlib_root is not None:
                    candidates.append(
                        circomlib_root / include_name.split(marker, 1)[1]
                    )
                candidates.extend(
                    [
                        original.parent / include,
                        *(root / include for root in search_roots),
                    ]
                )
                found = next(
                    (
                        path
                        for path in candidates
                        if path.is_file() and within_allowed_root(path)
                    ),
                    None,
                )
                if found is None:
                    raise ManifestError(
                        f"{case.name}: missing include {name!r} from {original}"
                    )
                copy_closure(
                    found,
                    destination.parent / include,
                    strip_main=name in variant.strip_main,
                )
                if name in variant.strip_main:
                    used_transforms.add(name)

        copy_closure(source, entrypoint)
        if used_overrides != set(overrides):
            raise ManifestError(
                f"{case.name}: unused overrides: {sorted(set(overrides) - used_overrides)}"
            )
        if used_transforms != set(variant.strip_main):
            raise ManifestError(
                f"{case.name}: unused strip_main paths: "
                f"{sorted(set(variant.strip_main) - used_transforms)}"
            )
        fingerprint = hashlib.sha256(
            json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:20]
        final = result_root / fingerprint
        if not final.exists():
            (staging / "sources.json").write_text(
                json.dumps(files, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.rename(staging, final)
        else:
            recorded = json.loads(
                (final / "sources.json").read_text(encoding="utf-8")
            )
            if recorded != files or any(
                not (final / name).is_file()
                or _digest(final / name) != record["sha256"]
                or (
                    "alias" in record
                    and (final / name).resolve()
                    != (final / record["alias"]).resolve()
                )
                for name, record in files.items()
            ):
                raise ManifestError(
                    f"{case.name}: prepared cache differs at {final}"
                )
    # Tool adapters may change their working directory (Picus does this).
    # Keep staged input paths independent of the caller's current directory.
    final_entrypoint = (final / entrypoint.relative_to(staging)).resolve()
    return Input(
        circuit_dir=str(final_entrypoint.parent),
        circuit_file=str(final_entrypoint),
        mode=mode,
        target=variant.target_id,
        bug_dir=str(manifest.root / "cases" / case.name),
        codebase=str(final.resolve()),
        prime=case.prime,
    )
