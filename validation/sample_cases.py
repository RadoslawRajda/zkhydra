"""Reproduce the optional blind sample using source metadata only."""
import argparse
import csv
import random
from pathlib import Path

SEED = 20261206
ROOT = Path(__file__).resolve().parents[1]


def sample_cases(root=ROOT):
    with (root / 'data/cases_manifest.csv').open(newline='') as handle:
        rows = list(csv.DictReader(handle))
    with (root / 'labels/human_labels.template.csv').open(newline='') as handle:
        template = [row['case_id'] for row in csv.DictReader(handle)]
    ids = [row['case_id'] for row in rows]
    if len(ids) != 46 or len(set(ids)) != 46 or set(ids) != set(template) or len(template) != 46:
        raise ValueError('Expected 46 unique manifest IDs matching the template')
    groups = {source: sorted(row['case_id'] for row in rows if row['source'] == source)
              for source in ('manual', 'zkbugs')}
    if {source: len(group) for source, group in groups.items()} != {'manual': 16, 'zkbugs': 30}:
        raise ValueError('Unexpected source populations; review sampling design explicitly')
    rng = random.Random(SEED)
    selected = rng.sample(groups['manual'], 8) + rng.sample(groups['zkbugs'], 7)
    rng.shuffle(selected)
    return selected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='check the committed sample without writing')
    args = parser.parse_args()
    expected = ''.join(case_id + '\n' for case_id in sample_cases())
    destination = ROOT / 'validation/human_sample_cases.txt'
    if args.check:
        if destination.read_text() != expected:
            raise SystemExit('Sample differs from the fixed-seed design')
        print('Sample verified: 15 unique IDs; 8 manual, 7 zkbugs; seed 20261206')
    else:
        destination.write_text(expected)


if __name__ == '__main__':
    main()
