"""A contributor can add both modes using only a manifest and local source."""

import base64
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from zkhydra.corpus.manifest import (
    ManifestError,
    load_manifest,
    prepare,
)
from zkhydra.corpus.npm_source import NpmSourceError, ensure_npm_source
from zkhydra.corpus.stage import _strip_terminal_main, stage_variant

CORPUS_MANIFEST = (
    Path(__file__).resolve().parents[1]
    / "corpora/circom-security/manifest.toml"
)


class CorpusInventoryTests(unittest.TestCase):
    def test_migrated_target_inventory(self):
        manifest = load_manifest(CORPUS_MANIFEST)
        self.assertEqual(len(manifest.cases), 46)
        targets = [
            variant.target_id
            for case in manifest.cases
            for variant in (case.direct, case.original)
            if variant is not None
        ]
        self.assertEqual(
            set(targets), {f"target-{number:03d}" for number in range(1, 92)}
        )
        self.assertEqual(len(targets), 91)
        unavailable = [
            case.name for case in manifest.cases if case.original is None
        ]
        self.assertEqual(unavailable, ["SignFp-nonunique-sign"])


def git(*args: str, cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


class ManifestWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "upstream"
        self.repo.mkdir()
        git("init", "-q", cwd=self.repo)
        git("config", "user.email", "test@example.invalid", cwd=self.repo)
        git("config", "user.name", "Corpus Test", cwd=self.repo)
        (self.repo / "original.circom").write_text(
            "pragma circom 2.1.6;\ncomponent main = A();\n"
        )
        git("add", ".", cwd=self.repo)
        git("commit", "-qm", "fixture", cwd=self.repo)
        self.commit = git("rev-parse", "HEAD", cwd=self.repo)
        self.corpus = self.root / "corpus"
        (self.corpus / "cases/example").mkdir(parents=True)
        (self.corpus / "cases/example/circuit.circom").write_text(
            "pragma circom 2.1.6;\ncomponent main = B();\n"
        )
        self.manifest_path = self.corpus / "manifest.toml"
        self.cache = self.corpus / "cache/manifest-sources"
        self.write_manifest()

    def write_manifest(
        self,
        *,
        commit: str | None = None,
        original: str = "project:original.circom",
    ):
        self.manifest_path.write_text(
            f'''schema_version = 1
[sources.fixture]
repo = "{self.repo}"
commit = "{commit or self.commit}"
[[cases]]
name = "example"
repo = "{self.repo}"
commit = "{commit or self.commit}"
[cases.direct]
target_id = "target-101"
entrypoint = "local:cases/example/circuit.circom"
[cases.original]
target_id = "target-102"
entrypoint = "{original}"
'''
        )

    def test_prepare_resolves_both_modes_and_reuses_cache(self):
        manifest = load_manifest(self.manifest_path)
        prepare(manifest, self.cache)
        case = manifest.cases[0]
        direct = stage_variant(
            manifest, self.cache, case, case.direct, "direct"
        )
        original = stage_variant(
            manifest, self.cache, case, case.original, "original"
        )
        self.assertEqual((direct.mode, direct.target), ("direct", "target-101"))
        self.assertEqual(
            (original.mode, original.target), ("original", "target-102")
        )
        self.assertEqual(Path(direct.circuit_file).name, "circuit.circom")
        self.assertEqual(Path(original.circuit_file).name, "original.circom")
        direct_stage = stage_variant(
            manifest, self.cache, case, case.direct, "direct"
        )
        original_stage = stage_variant(
            manifest, self.cache, case, case.original, "original"
        )
        self.assertTrue(Path(direct_stage.circuit_file).is_file())
        self.assertTrue(Path(original_stage.circuit_file).is_file())
        self.assertEqual(
            Path(direct_stage.circuit_file),
            Path(
                stage_variant(
                    manifest, self.cache, case, case.direct, "direct"
                ).circuit_file
            ),
        )
        self.repo.rename(self.root / "upstream-moved")
        prepare(manifest, self.cache)

    def test_wrong_revision_and_missing_entrypoint_fail(self):
        self.write_manifest(commit="0" * 40)
        with self.assertRaises(ManifestError):
            prepare(load_manifest(self.manifest_path), self.cache)
        self.write_manifest(original="project:missing.circom")
        with self.assertRaisesRegex(ManifestError, "missing source"):
            prepare(load_manifest(self.manifest_path), self.cache)

    def test_missing_include_and_changed_prepared_file_fail(self):
        wrapper = self.corpus / "cases/example/circuit.circom"
        wrapper.write_text('include "absent.circom";\ncomponent main = B();\n')
        manifest = load_manifest(self.manifest_path)
        with self.assertRaisesRegex(ManifestError, "missing include"):
            prepare(manifest, self.cache)
        wrapper.write_text("component main = B();\n")
        prepare(manifest, self.cache)
        staged = stage_variant(
            manifest,
            self.cache,
            manifest.cases[0],
            manifest.cases[0].direct,
            "direct",
        )
        Path(staged.circuit_file).write_text("tampered")
        with self.assertRaisesRegex(ManifestError, "prepared cache differs"):
            stage_variant(
                manifest,
                self.cache,
                manifest.cases[0],
                manifest.cases[0].direct,
                "direct",
            )

    def test_original_unavailable_is_explicit(self):
        source = self.manifest_path.read_text()
        source = source.replace(
            'target_id = "target-102"\nentrypoint = "project:original.circom"',
            'unavailable = "Source generator is not public."',
        )
        self.manifest_path.write_text(source)
        case = load_manifest(self.manifest_path).cases[0]
        self.assertIsNone(case.original)
        self.assertEqual(
            case.original_unavailable, "Source generator is not public."
        )

    def test_public_cli_runs_both_manifest_variants(self):
        from zkhydra.main import main

        prepare(load_manifest(self.manifest_path), self.cache)
        output = self.root / "output"
        argv = [
            "zkhydra",
            "corpus",
            "--manifest",
            str(self.manifest_path),
            "--corpus-mode",
            "both",
            "--tools",
            "circomspect",
            "--output",
            str(output),
        ]
        fake_result = SimpleNamespace(
            status=SimpleNamespace(value="success"), findings_count=0
        )
        with (
            patch.object(sys, "argv", argv),
            patch("zkhydra.corpus.run.resolve_tools", return_value={}),
            patch(
                "zkhydra.corpus.run.execute_tools",
                return_value={"circomspect": fake_result},
            ),
        ):
            main()
        self.assertTrue((output / "example/direct/target.json").is_file())
        self.assertTrue((output / "example/original/target.json").is_file())
        summary = json.loads((output / "summary.json").read_text())
        self.assertEqual(summary["processed"], 2)
        self.assertEqual(summary["errors"], 0)
        self.assertEqual(
            {target["target_id"] for target in summary["targets"]},
            {"target-101", "target-102"},
        )

    def test_public_cli_defaults_to_direct(self):
        from zkhydra.cli import parse_args

        with patch.object(
            sys,
            "argv",
            [
                "zkhydra",
                "corpus",
                "--manifest",
                str(self.manifest_path),
                "--tools",
                "circomspect",
            ],
        ):
            self.assertEqual(parse_args().corpus_mode, "direct")


class SourcePreparationTests(unittest.TestCase):
    def test_pinned_npm_archive_and_cache_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "package.tgz"
            content = b"pragma circom 2.1.6;\n"
            with tarfile.open(archive, "w:gz") as tar:
                member = tarfile.TarInfo("package/circuits/example.circom")
                member.size = len(content)
                tar.addfile(member, io.BytesIO(content))
            integrity = (
                "sha512-"
                + base64.b64encode(
                    hashlib.sha512(archive.read_bytes()).digest()
                ).decode()
            )
            cache = root / "cache"
            ensure_npm_source("fixture", archive.as_uri(), integrity, cache)
            ensure_npm_source("fixture", archive.as_uri(), integrity, cache)
            extracted = cache / "npm/fixture/circuits/example.circom"
            self.assertEqual(extracted.read_bytes(), content)
            extracted.write_text("tampered")
            with self.assertRaisesRegex(NpmSourceError, "changed"):
                ensure_npm_source("fixture", archive.as_uri(), integrity, cache)

    def test_strip_main_requires_terminal_declaration(self):
        source = Path("example.circom")
        self.assertEqual(
            _strip_terminal_main(
                b"template A() {}\ncomponent main = A();\n", source
            ),
            b"template A() {}\n",
        )
        with self.assertRaisesRegex(ManifestError, "code follows"):
            _strip_terminal_main(
                b"component main = A();\ntemplate B() {}\n", source
            )


if __name__ == "__main__":
    unittest.main()
