"""Synthetic Git fixtures only: never load corpus, labels, or analyzer outputs."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / 'scripts/check_prereg.sh'
HYPOTHESES = 'hypotheses/hypotheses.yaml'


class PreregistrationGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='prereg-gate-')
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Gate fixture')
        self.git('config', 'user.email', 'gate@example.invalid')
        self.write('README', 'Synthetic gate fixture\n')
        self.commit('initial fixture')

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.repo, check=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message):
        self.git('add', '-A')
        self.git('commit', '--allow-empty', '-qm', message)

    def freeze(self, annotated=False):
        self.write(HYPOTHESES, 'fixture: frozen\n')
        self.commit('freeze synthetic hypotheses')
        if annotated:
            self.git('tag', '-a', 'hypotheses-frozen', '-m', 'fixture freeze')
        else:
            self.git('tag', 'hypotheses-frozen')

    def gate(self, succeeds, expected='', cwd=None):
        result = subprocess.run(['sh', str(GATE)],
                                cwd=cwd or self.repo, capture_output=True,
                                text=True)
        self.assertEqual(result.returncode == 0, succeeds,
                         result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)
        return result

    def test_clean_pretag_and_normalized_rows_are_allowed(self):
        self.gate(True, 'clean pre-freeze')
        self.write('results/runs.csv', 'fixture only\n')
        self.write(HYPOTHESES, 'fixture: draft\n')
        self.gate(True, 'clean pre-freeze')
        nested = self.repo / 'nested'
        nested.mkdir()
        self.gate(True, cwd=nested)

    def test_existing_nonaggregate_report_paths_are_allowed(self):
        for path in ('reports/circom-direct-evaluation.md',
                     'reports/circom-direct-experiment.md',
                     'reports/detection-gap/telepathy-patched-control-feasibility.md'):
            self.write(path, 'synthetic existing report\n')
        self.gate(True)

    def test_untagged_reserved_artifacts_fail_including_ignored_files(self):
        self.write('.gitignore', 'results/\nfigures/\nreports/\n')
        for path in ('results/family_by_tool.csv',
                     'results/nested/arbitrary-name.json',
                     'figures/family_by_method.svg',
                     'reports/detection-gap/family_report.md',
                     'reports/arbitrary-name.md'):
            with self.subTest(path=path):
                self.write(path, 'synthetic artifact; gate must not read\n')
                self.gate(False, path)
                (self.repo / path).unlink()

    def test_index_artifact_is_not_hidden_by_worktree_deletion(self):
        self.write('results/family_by_tool.csv', 'synthetic\n')
        self.git('add', 'results/family_by_tool.csv')
        (self.repo / 'results/family_by_tool.csv').unlink()
        self.gate(False, 'results/family_by_tool.csv')

    def test_symlinked_artifact_directory_fails(self):
        (self.repo / 'figures').symlink_to(self.repo / 'not-present',
                                         target_is_directory=True)
        self.gate(False, 'figures')

    def test_descendant_of_lightweight_or_annotated_freeze_allows_artifacts(self):
        for annotated in (False, True):
            with self.subTest(annotated=annotated):
                self.freeze(annotated=annotated)
                self.gate(True, 'frozen hypotheses verified')
                self.write('results/family_by_tool.csv', 'synthetic\n')
                self.commit('synthetic post-freeze artifact')
                self.gate(True, 'frozen hypotheses verified')
                self.git('tag', '-d', 'hypotheses-frozen')

    def test_tag_on_another_lineage_fails_even_without_artifacts(self):
        before = self.git('rev-parse', 'HEAD').stdout.decode().strip()
        self.freeze()
        self.git('checkout', '--detach', before)
        self.gate(False, 'not an ancestor')

    def test_tag_missing_hypotheses_fails(self):
        self.git('tag', 'hypotheses-frozen')
        self.gate(False, 'freeze tag must contain')

    def test_noncommit_tag_fails(self):
        blob = self.git('rev-parse', 'HEAD:README').stdout.decode().strip()
        self.git('tag', 'hypotheses-frozen', blob)
        self.gate(False, 'must point to a commit')

    def test_working_hypotheses_bytes_and_presence_are_frozen(self):
        self.freeze()
        self.write(HYPOTHESES, 'fixture: frozen\r\n')
        self.gate(False, 'working hypotheses differ')
        (self.repo / HYPOTHESES).unlink()
        self.gate(False, 'must be a regular file')

    def test_staged_changes_cannot_hide_behind_restored_working_file(self):
        self.freeze()
        self.write(HYPOTHESES, 'fixture: changed\n')
        self.git('add', HYPOTHESES)
        self.write(HYPOTHESES, 'fixture: frozen\n')
        self.gate(False, 'staged hypotheses differ')

    def test_committed_changes_cannot_hide_behind_restored_working_file(self):
        self.freeze()
        self.write(HYPOTHESES, 'fixture: changed\n')
        self.commit('synthetic deviation')
        self.write(HYPOTHESES, 'fixture: frozen\n')
        self.gate(False, 'committed hypotheses differ')

    def test_symlinked_hypotheses_fail(self):
        self.freeze()
        (self.repo / HYPOTHESES).unlink()
        self.write('other.yaml', 'fixture: frozen\n')
        (self.repo / HYPOTHESES).symlink_to('../other.yaml')
        self.gate(False, 'must be a regular file')

    def test_all_recipe_has_no_prerequisites_and_runs_gate_first(self):
        text = (ROOT / 'Makefile').read_text()
        lines = text.splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith('all:'))
        self.assertEqual(lines[start].split('#', 1)[0].strip(), 'all:')
        self.assertEqual(lines[start + 1], '\t@sh scripts/check_prereg.sh')
        self.assertIn('all', lines[0].split())

    def test_all_stops_before_analysis_when_final_runs_are_missing(self):
        self.freeze()
        self.write('Makefile', (ROOT / 'Makefile').read_text())
        self.write('scripts/check_prereg.sh', GATE.read_text())
        self.write('data/cases_meta.csv', 'fixture only\n')
        # Both downstream entry points would succeed if inadvertently invoked.
        sentinel = "from pathlib import Path\nPath('entered-analysis').touch()\n"
        self.write('scripts/detection_gap/validate_runs.py', sentinel)
        self.write('scripts/analyze.py', sentinel)
        result = subprocess.run(
            ['make', 'all'], cwd=self.repo, capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('frozen hypotheses verified', result.stdout)
        self.assertIn('Missing final adjudicated runs: results/runs_final.csv', result.stderr)
        self.assertFalse((self.repo / 'entered-analysis').exists())


if __name__ == '__main__':
    unittest.main()
