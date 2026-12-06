import importlib.util
import pathlib
import unittest
import sys
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('parse_runs', ROOT/'scripts/detection_gap/parse_runs.py')
parser = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parser)
sys.path.insert(0, str(ROOT/'scripts/detection_gap'))
from validate_runs import validate
RAW = ROOT/'data/raw/output'

# These point into the unmodified snapshot, not hand-written stand-ins.
EXAMPLES = {
    'circomspect': [('sealed-swap-zero-secret', 'no_report'), ('veridise_incorrect_initialization_in_membership_circuits', 'reported')],
    'circom_civer': [('sealed-swap-zero-secret', 'tool_failure'), ('veridise_arrayxor_is_under_constrained', 'reported')],
    'conscs': [('sealed-swap-zero-secret', 'no_report'), ('oxor-M-01-deposit-threshold-mismatch', 'reported')],
    'picus': [('sealed-swap-zero-secret', 'no_report'), ('SignFp-nonunique-sign', 'reported')],
    'ecneproject': [('sealed-swap-zero-secret', 'no_report'), ('oxor-M-01-deposit-threshold-mismatch', 'reported')],
    'zkfuzz': [('sealed-swap-zero-secret', 'tool_failure'), ('veridise_missing_range_checks_on_comparison_circuits', 'reported')],
}

class RunTests(unittest.TestCase):
    def test_real_tool_examples(self):
        for tool, examples in EXAMPLES.items():
            for case, expected in examples:
                with self.subTest(tool=tool, case=case):
                    directory = RAW/parser.RUNS['direct']/case/'direct'
                    target = parser.load(directory/'target.json')
                    self.assertEqual(parser.parse_tool(tool, target, directory/tool)[0], expected)

    def test_real_conscs_no_verdict(self):
        for mode in ('direct', 'original'):
            with self.subTest(mode=mode):
                directory = RAW/parser.RUNS[mode]/'koukyosyumei_clamp_comparator_overflow'/mode
                target = parser.load(directory/'target.json')
                outcome, failure, count, _, note = parser.parse_tool('conscs', target, directory/'conscs')
                self.assertEqual((outcome, failure, count), ('tool_failure', 'other', ''))
                self.assertIn('NOT SURE', note)
                self.assertTrue((directory/'conscs'/'raw.txt').is_file())

    def test_matrix_and_special_cases(self):
        manifest = ROOT/'corpora/circom-security/manifest.toml'
        rows = parser.generate(manifest, RAW)
        cases = {r['case_id'] for r in rows}
        validate(rows, cases)
        self.assertEqual(len(rows), 46*6*2*2)
        short = [r for r in rows if 'analyzer not invoked' in r['notes']]
        self.assertEqual(len(short), 12)
        self.assertTrue(all(r['completeness'] == 'shared_compile_short_circuit' for r in short))
        self.assertEqual(sum(r['completeness'] == 'recorded_output' and r['mode'] == 'original' for r in rows), 258)
        self.assertEqual(sum(r['completeness'] == 'unavailable' for r in rows), 6)
        self.assertEqual({r['failure_type'] for r in short}, {'compile_error', 'timeout'})
        self.assertTrue(all(r['raw_outcome'] == 'tool_failure' and r['raw_findings_path'] for r in short))
        for mode in ('direct', 'original'):
            for scope, count in (('full_project', 39), ('local_wrapper', 6), ('unavailable', 1)):
                self.assertEqual(len([r for r in rows if r['version']=='vulnerable' and r['mode']==mode and r['input_scope']==scope]), count * 6)
        direct_signfp = [r for r in rows if r['case_id']=='SignFp-nonunique-sign' and r['mode']=='direct' and r['version']=='vulnerable']
        self.assertTrue(all(r['input_scope']=='unavailable' and r['raw_outcome'] != 'not_run' for r in direct_signfp))
        unavailable = [r for r in rows if r['version']=='vulnerable' and r['mode']=='original' and r['input_scope']=='unavailable']
        self.assertEqual(len(unavailable), 6)
        self.assertTrue(all(r['raw_outcome']=='not_run' and r['notes'] for r in unavailable))
        self.assertTrue(all(r['raw_outcome']=='not_run' for r in rows if r['version']=='patched'))
        environment = ('git_head', 'image_digest', 'manifest_sha256', 'seed', 'container_output_root', 'snapshot_output_root')
        for row in rows:
            if row['raw_outcome'] == 'not_run':
                self.assertTrue(all(row[key] == 'unknown' for key in environment))
                self.assertEqual((row['runtime_s'], row['tool_version']), ('unknown', 'unknown'))
            else:
                self.assertEqual(row['git_head'], parser.HEAD)
                self.assertEqual(row['image_digest'], parser.IMAGE)
                self.assertEqual(row['manifest_sha256'], parser.MANIFEST_HASH)
                if row['tool'] != 'zkfuzz':
                    self.assertEqual(row['seed'], 'unknown')
                elif row['seed'] != 'unknown':
                    output = parser.load(ROOT / row['snapshot_output_root'] / row['case_id'] / row['mode'] / 'zkfuzz/tool_output.json')
                    self.assertIn('Random Seed: ' + row['seed'], output['stdout'])
                self.assertEqual(row['container_output_root'], '/zkhydra/output/' + row['run_id'])
                self.assertEqual(row['snapshot_output_root'], 'data/raw/output/' + row['run_id'])
                if row['tool'] == 'circom_civer':
                    self.assertEqual(row['tool_version'], 'unknown')
        import csv
        with (ROOT/'data/patched_map_at_normalization.csv').open(newline='', encoding='utf-8') as f:
            patches = {r['case_id']: r for r in csv.DictReader(f)}
        for row in rows:
            if row['version'] == 'patched':
                phrase = 'Candidate fix reference documented but no validated control' if patches[row['case_id']]['patched_available'] == 'yes' else 'No documented fix reference'
                self.assertIn(phrase, row['notes'])

if __name__ == '__main__':
    unittest.main()


def test_validation_rejects_missing_reason_and_duplicate():
    rows = parser.generate(ROOT/'corpora/circom-security/manifest.toml', RAW)
    cases = {r['case_id'] for r in rows}
    unrun = next(r for r in rows if r['raw_outcome'] == 'not_run')
    unrun['not_run_reason'] = ''
    with pytest.raises(ValueError, match='not-run reason'):
        validate(rows, cases)
    rows = parser.generate(ROOT/'corpora/circom-security/manifest.toml', RAW)
    rows[-1] = rows[0].copy()
    with pytest.raises(ValueError, match='duplicate'):
        validate(rows, cases)
