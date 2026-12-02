"""Pinned Git caches reject edits to tracked source bytes."""

import subprocess
import tempfile
import unittest
from pathlib import Path

from zkhydra.corpus.git_source import GitSourceError, ensure_git_checkout


def git(directory: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=directory, text=True, capture_output=True, check=True
    )
    return result.stdout.strip()


class GitSourceTests(unittest.TestCase):
    def test_tracked_tampering_fails_but_generated_codebase_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            upstream = root / "upstream"
            upstream.mkdir()
            git(upstream, "init", "-q")
            git(upstream, "config", "user.name", "Corpus Test")
            git(upstream, "config", "user.email", "test@example.invalid")
            (upstream / ".gitignore").write_text("dataset/codebases/\n")
            (upstream / "circuit.circom").write_text("template Example() {}\n")
            git(upstream, "add", ".")
            git(upstream, "commit", "-qm", "fixture")
            commit = git(upstream, "rev-parse", "HEAD")
            cache = root / "cache"
            ensure_git_checkout(str(upstream), commit, cache)

            generated = cache / "dataset/codebases/project/file.circom"
            generated.parent.mkdir(parents=True)
            generated.write_text("template Generated() {}\n")
            ensure_git_checkout(str(upstream), commit, cache)

            (cache / "circuit.circom").write_text("template Tampered() {}\n")
            with self.assertRaisesRegex(GitSourceError, "modified tracked files"):
                ensure_git_checkout(str(upstream), commit, cache)


if __name__ == "__main__":
    unittest.main()
