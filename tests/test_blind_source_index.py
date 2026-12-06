import csv
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('blind_worktree', Path(__file__).resolve().parents[1] / 'scripts/blind_worktree.py')
blind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(blind)


class SourceIndexValidationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'index.csv'
        self.ids = [f'case-{i}' for i in range(46)]
        self.rows = [[i, 'https://example.org/audit.pdf', '', 'UNVERIFIED: source absent'] for i in self.ids]

    def write(self):
        with self.path.open('w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['case_id', 'direct_primary_url', 'source_code_url', 'evidence_note'])
            writer.writerows(self.rows)

    def test_valid_index(self):
        self.write()
        blind.validate_source_index(self.path, self.ids)

    def test_pinned_hosted_audit_pdf_allowed(self):
        self.rows[0][1] = ('https://github.com/zksecurity/zkbugs/blob/'
                           'a0eed744ba1a816acaa2fae597f4e79b4fd01aea/'
                           'reports/documents/audit.pdf')
        self.write()
        blind.validate_source_index(self.path, self.ids)

    def test_missing_or_duplicate_case_rejected(self):
        self.rows[-1][0] = self.ids[0]
        self.write()
        with self.assertRaises(SystemExit):
            blind.validate_source_index(self.path, self.ids)

    def test_forbidden_urls_rejected(self):
        for url in ('https://github.com/zksecurity/zkbugs/blob/main/x',
                    'https://example.org/%72esults/data',
                    'https://example.org/evaluation', 'http://example.org/audit.pdf'):
            with self.subTest(url=url):
                self.rows[0][1] = url
                self.write()
                with self.assertRaises(SystemExit):
                    blind.validate_source_index(self.path, self.ids)

    def test_blank_url_requires_unverified(self):
        self.rows[0][3] = 'No note'
        self.write()
        with self.assertRaises(SystemExit):
            blind.validate_source_index(self.path, self.ids)


    def test_committed_index_uses_screened_reports(self):
        labels = Path(__file__).resolve().parents[1] / 'labels'
        with (labels / 'human_labels.template.csv').open(newline='') as f:
            case_ids = [row['case_id'] for row in csv.DictReader(f)]
        index = labels / 'primary_source_index.csv'
        blind.validate_source_index(index, case_ids)
        with index.open(newline='') as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([row['case_id'] for row in rows], case_ids)
        with (labels / 'source_screening_log.csv').open(newline='') as f:
            entries = list(csv.DictReader(f))
        states = {row['url']: row['status'] for row in entries}
        self.assertEqual(len(states), len(entries))
        for row in rows:
            if row['direct_primary_url']:
                with self.subTest(case_id=row['case_id']):
                    self.assertEqual(states.get(row['direct_primary_url']), 'SCREENED')


if __name__ == '__main__':
    unittest.main()
