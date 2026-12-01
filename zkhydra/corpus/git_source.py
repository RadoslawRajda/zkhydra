"""Fetch one immutable Git source into the ignored corpus cache."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path


class GitSourceError(ValueError):
    """The pinned Git revision cannot be prepared or verified."""


def _git(*args: str, cwd: Path | None = None) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise GitSourceError(f"git {args[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def ensure_git_checkout(repo: str, commit: str, destination: Path) -> None:
    """Atomically create a detached checkout, or verify an existing one."""
    if destination.exists():
        if (
            not destination.is_dir()
            or _git("rev-parse", "HEAD", cwd=destination) != commit
        ):
            raise GitSourceError(
                f"cached checkout has wrong revision: {destination}"
            )
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".checkout-", dir=destination.parent
    ) as tmp:
        stage = Path(tmp)
        _git("init", "-q", cwd=stage)
        _git("fetch", "--depth", "1", repo, commit, cwd=stage)
        _git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=stage)
        if _git("rev-parse", "HEAD", cwd=stage) != commit:
            raise GitSourceError(
                f"fetched revision differs from {commit}: {repo}"
            )
        os.rename(stage, destination)
