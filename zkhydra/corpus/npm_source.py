"""Fetch and verify pinned npm source archives used by Circom cases."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path


class NpmSourceError(ValueError):
    """An npm archive or extracted source differs from its pinned integrity."""


def ensure_npm_source(
    alias: str, url: str, integrity: str, cache: Path
) -> None:
    """Keep the verified archive and its Circom files in an ignored cache."""
    if not integrity.startswith("sha512-"):
        raise NpmSourceError(f"{alias}: expected sha512 npm integrity")
    expected = base64.b64decode(integrity.removeprefix("sha512-"))
    if len(expected) != 64:
        raise NpmSourceError(f"{alias}: invalid sha512 digest")
    archive = cache / "npm/tarballs" / (expected.hex() + ".tgz")
    archive.parent.mkdir(parents=True, exist_ok=True)
    if archive.is_file():
        data = archive.read_bytes()
    else:
        response = subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--location", url],
            capture_output=True,
            check=False,
            timeout=180,
        )
        if response.returncode:
            raise NpmSourceError(
                f"{alias}: archive download failed: {response.stderr.decode(errors='replace').strip()}"
            )
        data = response.stdout
    if hashlib.sha512(data).digest() != expected:
        raise NpmSourceError(f"{alias}: npm integrity mismatch")
    if not archive.exists():
        with tempfile.NamedTemporaryFile(
            dir=archive.parent, delete=False
        ) as handle:
            handle.write(data)
            temporary = Path(handle.name)
        os.rename(temporary, archive)
    destination = cache / "npm" / alias
    if destination.exists():
        try:
            files = json.loads((destination / "sources.json").read_text())
        except (OSError, ValueError) as exc:
            raise NpmSourceError(
                f"{alias}: incomplete extracted archive"
            ) from exc
        if any(
            not (destination / name).is_file()
            or hashlib.sha256((destination / name).read_bytes()).hexdigest()
            != digest
            for name, digest in files.items()
        ):
            raise NpmSourceError(f"{alias}: extracted source changed")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".npm-", dir=destination.parent
    ) as tmp:
        stage = Path(tmp)
        files: dict[str, str] = {}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            for member in tar.getmembers():
                parts = Path(member.name).parts
                if not parts or parts[0] != "package" or ".." in parts:
                    raise NpmSourceError(
                        f"{alias}: unsafe archive path {member.name}"
                    )
                if member.issym() or member.islnk():
                    raise NpmSourceError(
                        f"{alias}: archive links are unsupported"
                    )
                if not member.isfile() or not member.name.endswith(".circom"):
                    continue
                relative = Path(*parts[1:])
                content = tar.extractfile(member).read()
                target = stage / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                files[relative.as_posix()] = hashlib.sha256(content).hexdigest()
        if not files:
            raise NpmSourceError(f"{alias}: archive has no Circom source files")
        (stage / "sources.json").write_text(
            json.dumps(files, indent=2, sort_keys=True) + "\n"
        )
        os.rename(stage, destination)
