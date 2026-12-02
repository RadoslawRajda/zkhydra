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


def verify_git_checkout(commit: str, destination: Path) -> None:
    """Verify the pinned revision and all tracked working-tree files.

    Generated zkbugs codebases are ignored/untracked inside the parent
    checkout, so they do not invalidate the pinned dataset files.
    """
    if not destination.is_dir() or not (destination / ".git").exists():
        raise GitSourceError(f"cached checkout is not a Git repository: {destination}")
    if _git("rev-parse", "HEAD", cwd=destination) != commit:
        raise GitSourceError(f"cached checkout has wrong revision: {destination}")
    result = subprocess.run(
        [
            "git", "diff", "--quiet", "--no-ext-diff",
            "--ignore-submodules=all", commit, "--",
        ],
        cwd=destination,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 1:
        raise GitSourceError(
            f"cached checkout has modified tracked files: {destination}"
        )
    if result.returncode:
        raise GitSourceError(
            f"cannot verify cached checkout {destination}: {result.stderr.strip()}"
        )


def ensure_git_checkout(repo: str, commit: str, destination: Path) -> None:
    """Atomically create a detached checkout, or verify an existing one."""
    if destination.exists():
        if destination.is_symlink():
            target = destination.resolve()
            verify_git_checkout(commit, target)
            return
        verify_git_checkout(commit, destination)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".checkout-", dir=destination.parent
    ) as tmp:
        stage = Path(tmp)
        _git("init", "-q", cwd=stage)
        _git("fetch", "--depth", "1", repo, commit, cwd=stage)
        _git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=stage)
        verify_git_checkout(commit, stage)
        if destination.is_symlink():
            destination.unlink()
        elif destination.exists():
            raise GitSourceError(
                f"checkout destination appeared during fetch: {destination}"
            )
        os.rename(stage, destination)
