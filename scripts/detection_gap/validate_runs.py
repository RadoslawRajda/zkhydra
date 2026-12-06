#!/usr/bin/env python3
"""Validate the normalized grid and its execution provenance independently."""
import argparse
import csv
from pathlib import Path
import tomllib

from parse_runs import FIELDS, HEAD, IMAGE, MANIFEST_HASH, ROOT, RUNS, TOOLS


def validate(rows, case_ids):
    if len(case_ids) != 46 or len(set(case_ids)) != 46:
        raise ValueError('Expected 46 unique manifest cases')
    expected = {(c, t, m, v) for c in case_ids for t in TOOLS for m in RUNS for v in ('vulnerable', 'patched')}
    keys = [(r['case_id'], r['tool'], r['mode'], r['version']) for r in rows]
    if len(keys) != len(set(keys)) or set(keys) != expected:
        raise ValueError('Incomplete or duplicate case/tool/mode/version coverage')
    for r in rows:
        if set(FIELDS) - r.keys():
            raise ValueError('Missing required columns')
        if r['method'] != TOOLS[r['tool']] or r['input_scope'] not in ('full_project', 'local_wrapper', 'unavailable'):
            raise ValueError(f'Invalid method or scope: {r}')
        if r['raw_outcome'] not in ('reported', 'no_report', 'tool_failure', 'not_run') or r['failure_type'] not in ('compile_error', 'timeout', 'unsupported_feature', 'crash', 'oom', 'other', 'none'):
            raise ValueError(f'Invalid outcome or failure: {r}')
        if r['adjudicated_outcome'] or (r['raw_outcome'] == 'tool_failure') != (r['failure_type'] != 'none'):
            raise ValueError(f'Invalid failure or adjudication: {r}')
        unrun = r['raw_outcome'] == 'not_run'
        if unrun != bool(r['not_run_reason']) or (unrun and not r['notes']):
            raise ValueError(f'Missing or inconsistent not-run reason: {r}')
        env = ('git_head', 'image_digest', 'manifest_sha256', 'seed', 'container_output_root', 'snapshot_output_root', 'runtime_s', 'tool_version')
        if unrun:
            if any(r[k] != 'unknown' for k in env) or r['completeness'] not in ('unavailable', 'not_run'):
                raise ValueError(f'Unrun row claims execution: {r}')
            if (r['completeness'] == 'unavailable') != (r['not_run_reason'] == 'unavailable'):
                raise ValueError(f'Invalid unavailable status: {r}')
        else:
            if (r['git_head'], r['image_digest'], r['manifest_sha256']) != (HEAD, IMAGE, MANIFEST_HASH) or r['run_id'] != RUNS[r['mode']]:
                raise ValueError(f'Execution provenance mismatch: {r}')
            if r['container_output_root'] != '/zkhydra/output/' + r['run_id'] or r['snapshot_output_root'] != 'data/raw/output/' + r['run_id']:
                raise ValueError(f'Output mapping mismatch: {r}')
            if r['completeness'] not in ('recorded_output', 'shared_compile_short_circuit'):
                raise ValueError(f'Invalid completeness: {r}')
            if r['completeness'] == 'shared_compile_short_circuit' and (r['failure_type'] not in ('compile_error', 'timeout') or not r['raw_findings_path']):
                raise ValueError(f'Invalid short-circuit: {r}')
        if r['raw_outcome'] in ('reported', 'no_report'):
            try:
                count = int(r['n_findings'])
            except (TypeError, ValueError):
                raise ValueError(f'Invalid finding count: {r}') from None
            if count < 0 or (count > 0) != (r['raw_outcome'] == 'reported'):
                raise ValueError(f'Inconsistent finding count: {r}')
        elif str(r['n_findings']):
            raise ValueError(f'Failure or unrun has finding count: {r}')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--input', type=Path, default=ROOT/'results/runs.csv')
    p.add_argument('--manifest', type=Path, default=ROOT/'corpora/circom-security/manifest.toml')
    args = p.parse_args()
    with args.input.open(newline='', encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    cases = [c['name'] for c in tomllib.loads(args.manifest.read_text())['cases']]
    validate(rows, cases)
    print(f'Validated {len(rows)} rows')


if __name__ == '__main__':
    main()
