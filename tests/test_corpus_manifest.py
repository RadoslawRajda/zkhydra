"""A contributor can add both modes using only a manifest and local source."""

import base64
import hashlib
import io
import json
import os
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
        relative_cache = Path(os.path.relpath(self.cache, Path.cwd()))
        relative_stage = stage_variant(
            manifest, relative_cache, case, case.direct, "direct"
        )
        self.assertTrue(Path(relative_stage.circuit_file).is_absolute())
        self.assertTrue(Path(relative_stage.circuit_dir).is_absolute())
        self.assertTrue(Path(relative_stage.codebase).is_absolute())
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

    def test_same_pinned_include_uses_aliases_without_breaking_relatives(self):
        (self.repo / "shared.circom").write_text(
            'include "nested.circom";\ntemplate Shared() {}\n'
        )
        (self.repo / "nested.circom").write_text("template Nested() {}\n")
        git("add", ".", cwd=self.repo)
        git("commit", "-qm", "shared include fixture", cwd=self.repo)
        commit = git("rev-parse", "HEAD", cwd=self.repo)
        wrapper = self.corpus / "cases/example/circuit.circom"
        wrapper.write_text(
            'include "left/shared.circom";\n'
            'include "right/shared.circom";\n'
            "component main = Shared();\n"
        )
        self.write_manifest(commit=commit)
        manifest_text = self.manifest_path.read_text()
        self.manifest_path.write_text(
            manifest_text.replace(
                'entrypoint = "local:cases/example/circuit.circom"',
                'entrypoint = "local:cases/example/circuit.circom"\n'
                'overrides = { "left/shared.circom" = '
                '"project:shared.circom", "right/shared.circom" = '
                '"project:shared.circom" }',
            )
        )
        manifest = load_manifest(self.manifest_path)
        prepare(manifest, self.cache)
        staged = stage_variant(
            manifest,
            self.cache,
            manifest.cases[0],
            manifest.cases[0].direct,
            "direct",
        )
        staged_root = Path(staged.codebase)
        source_root = Path(staged.circuit_file).parent
        left = source_root / "left/shared.circom"
        right = source_root / "right/shared.circom"
        left_nested = source_root / "left/nested.circom"
        right_nested = source_root / "right/nested.circom"
        self.assertTrue(right.is_symlink())
        self.assertTrue(right_nested.is_symlink())
        self.assertTrue(left.samefile(right))
        self.assertTrue(left_nested.samefile(right_nested))
        recorded = json.loads((staged_root / "sources.json").read_text())
        right_relative = right.relative_to(staged_root).as_posix()
        self.assertEqual(
            recorded[right_relative]["alias"],
            left.relative_to(staged_root).as_posix(),
        )
        self.assertEqual(
            Path(
                stage_variant(
                    manifest,
                    self.cache,
                    manifest.cases[0],
                    manifest.cases[0].direct,
                    "direct",
                ).codebase
            ),
            staged_root,
        )

    def test_prepare_materializes_only_manifest_zkbugs_codebases(self):
        project_repo = self.root / "zkproject"
        project_repo.mkdir()
        git("init", "-q", cwd=project_repo)
        git("config", "user.email", "test@example.invalid", cwd=project_repo)
        git("config", "user.name", "Corpus Test", cwd=project_repo)
        (project_repo / "circuit.circom").write_text(
            "pragma circom 2.1.6;\ncomponent main = Project();\n"
        )
        git("add", ".", cwd=project_repo)
        git("commit", "-qm", "project", cwd=project_repo)
        project_commit = git("rev-parse", "HEAD", cwd=project_repo)

        zkbugs_repo = self.root / "zkbugs"
        zkbugs_repo.mkdir()
        git("init", "-q", cwd=zkbugs_repo)
        git("config", "user.email", "test@example.invalid", cwd=zkbugs_repo)
        git("config", "user.name", "Corpus Test", cwd=zkbugs_repo)
        wrapper = (
            zkbugs_repo / "dataset/circom/group/project/issue/circuit.circom"
        )
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text(
            'pragma circom 2.1.6;\ninclude "../'
            + project_commit
            + '/circuit.circom";\n'
        )
        (wrapper.parent / "zkbugs_config.json").write_text(
            json.dumps(
                {
                    "fixture": {
                        "Project": str(project_repo),
                        "Commit": project_commit,
                        "Codebase": (
                            "dataset/codebases/circom/group/"
                            f"{project_repo.name}/{project_commit}"
                        ),
                    }
                }
            )
        )
        git("add", ".", cwd=zkbugs_repo)
        git("commit", "-qm", "dataset", cwd=zkbugs_repo)
        zkbugs_commit = git("rev-parse", "HEAD", cwd=zkbugs_repo)
        manifest_path = self.corpus / "zkbugs-manifest.toml"
        manifest_path.write_text(
            f'''schema_version = 1
[sources.zkbugs]
repo = "{zkbugs_repo}"
commit = "{zkbugs_commit}"
setup = "zkbugs"
[[cases]]
name = "project_issue"
repo = "{project_repo}"
commit = "{project_commit}"
[cases.direct]
target_id = "target-103"
entrypoint = "zkbugs:dataset/codebases/circom/group/{project_repo.name}/{project_commit}/circuit.circom"
[cases.original]
unavailable = "Fixture tests a direct target only."
'''
        )
        manifest = load_manifest(manifest_path)
        prepare(manifest, self.cache)
        codebase = (
            self.cache
            / "external"
            / f"git-{hashlib.sha256(str(zkbugs_repo).encode()).hexdigest()[:16]}-{zkbugs_commit}"
            / f"dataset/codebases/circom/group/{project_repo.name}/{project_commit}/circuit.circom"
        )
        self.assertEqual(
            codebase.read_text(), (project_repo / "circuit.circom").read_text()
        )
        prepare(manifest, self.cache)
        cached_wrapper = (
            self.cache
            / "external"
            / f"git-{hashlib.sha256(str(zkbugs_repo).encode()).hexdigest()[:16]}-{zkbugs_commit}"
            / wrapper.relative_to(zkbugs_repo)
        )
        cached_wrapper.write_text("tampered tracked wrapper\n")
        with self.assertRaisesRegex(ManifestError, "modified tracked files"):
            prepare(manifest, self.cache)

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
        for target in summary["targets"]:
            staging = target["staging"]
            inventory = Path(staging["inventory"])
            self.assertTrue(inventory.is_file())
            self.assertEqual(hashlib.sha256(inventory.read_bytes()).hexdigest(),
                             staging["inventory_sha256"])
            self.assertTrue(Path(staging["entrypoint"]).is_file())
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
            recorded = cache / "npm/fixture/sources.json"
            hashes = json.loads(recorded.read_text())
            hashes["circuits/example.circom"] = hashlib.sha256(
                extracted.read_bytes()
            ).hexdigest()
            recorded.write_text(json.dumps(hashes))
            with self.assertRaisesRegex(NpmSourceError, "changed"):
                ensure_npm_source("fixture", archive.as_uri(), integrity, cache)
            extracted.write_bytes(content)
            hashes["circuits/example.circom"] = hashlib.sha256(content).hexdigest()
            recorded.write_text(json.dumps(hashes))
            extra = cache / "npm/fixture/circuits/extra.circom"
            extra.write_bytes(content)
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
