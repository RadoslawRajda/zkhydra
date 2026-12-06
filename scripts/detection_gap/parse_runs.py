#!/usr/bin/env python3
"""Normalize the selected corpus run records without adjudicating findings."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[2]
TOOLS = {'circomspect': 'static', 'circom_civer': 'symbolic', 'conscs': 'symbolic', 'picus': 'symbolic', 'ecneproject': 'symbolic', 'zkfuzz': 'fuzzing'}
RUNS = {m: f'circom-security-{m}-20261206T013713Z' for m in ('direct', 'original')}
FIELDS = ['case_id','tool','method','mode','version','raw_outcome','adjudicated_outcome','failure_type','n_findings','raw_findings_path','runtime_s','tool_version','input_scope','run_id','notes','provenance','git_head','image_id','manifest_sha256','random_seed','container_output_root','snapshot_output_root']
MANIFEST_HASH = '21092785b36fa7c320a46b459379891e2e633b8300c0203860488a5c99441e6d'
HEAD = '2c632bd2075f5da0add93a98044295eadf9816ee'
IMAGE = 'sha256:2a439a6a810a6ee01726ae10410cf96b97bfc79e8250b00d055a9d4fd9b3cd79'


def load(path):
    with path.open(encoding='utf-8') as f:
        return json.load(f)


def rel(path):
    return path.relative_to(ROOT).as_posix()


def parse_tool(tool, target, tool_dir):
    """Use each tool's own saved parser results, keeping status separate from findings.

    The run's tool-specific parsers produce results.json; do not infer a report
    from generic words in stdout (Ecne's intermediate 'Bad Constraints', for
    example, is not its final unsoundness verdict).
    """
    row = target['tools'][tool]
    result_path = tool_dir / 'results.json'
    output_path = tool_dir / 'tool_output.json'
    outcome = row['outcome']
    runtime = ''
    if output_path.exists():
        output = load(output_path)
        runtime = output.get('execution_time')
        if runtime is None:
            runtime = ''
    elif target['precompile'] not in ('failed', 'timeout') or tool not in ('conscs', 'picus', 'ecneproject'):
        raise ValueError(f'Unexpected missing tool output: {output_path}')
    if outcome in ('completed_with_findings', 'partial_with_findings', 'completed_without_findings'):
        if not result_path.exists():
            raise ValueError(f'Missing parsed results: {result_path}')
        result = load(result_path)
        findings = result['findings']
        if len(findings) != row['findings_count'] or bool(findings) != (outcome != 'completed_without_findings'):
            raise ValueError(f'Inconsistent findings: {result_path}')
        if tool == 'conscs':
            parsed_path = tool_dir / 'parsed.json'
            if not parsed_path.exists():
                raise ValueError(f'Missing ConsCS verdicts: {parsed_path}')
            verdicts = load(parsed_path)['findings']
            if any('NOT SURE' in verdict['type'].upper() for verdict in verdicts):
                if not findings:
                    return 'tool_failure', 'other', '', runtime, outcome + '; ConsCS NOT SURE: no verdict'
                outcome += '; ConsCS also reported NOT SURE'
        return ('reported' if findings else 'no_report', 'none', len(findings), runtime, outcome)
    if outcome == 'timeout':
        failure = 'timeout'
    elif outcome == 'unsupported_profile':
        failure = 'unsupported_feature'
    elif outcome == 'input_error' or (not output_path.exists() and target['precompile'] == 'failed'):
        failure = 'compile_error'
    else:
        failure = 'other'
    return 'tool_failure', failure, '', runtime, outcome


def generate(manifest_path, raw_root, patched_map_path=ROOT/'data/patched_map.csv'):
    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    if digest != MANIFEST_HASH:
        raise ValueError('Manifest hash does not match the selected runs')
    manifest = tomllib.loads(manifest_path.read_text())
    with patched_map_path.open(newline='', encoding='utf-8') as f:
        patch_rows = list(csv.DictReader(f))
    patch_map = {r['case_id']: r for r in patch_rows}
    if len(patch_map) != len(patch_rows) or set(patch_map) != {c['name'] for c in manifest['cases']}:
        raise ValueError('Patch map has duplicate or missing case IDs')
    if any(r['patched_available'] not in ('yes', 'no') or (r['patched_available'] == 'yes') != bool(r['fix_ref'].strip()) for r in patch_rows):
        raise ValueError('Patch map has inconsistent fix references')
    summaries = {}
    for mode, name in RUNS.items():
        summary = load(raw_root / name / 'summary.json')
        run = summary['run']
        if summary['mode'] != mode or (run['manifest_sha256'], run['git_head'], run['image_id']) != (MANIFEST_HASH, HEAD, IMAGE) or set(run['tools']) != set(TOOLS):
            raise ValueError(f'Run provenance mismatch: {name}')
        summaries[mode] = summary
    rows = []
    for case in manifest['cases']:
        for mode, name in RUNS.items():
            spec = case[mode]
            original = case['original']
            scope = 'unavailable' if original.get('unavailable') else ('local_wrapper' if original['entrypoint'].startswith('local:') else 'full_project')
            target_dir = raw_root / name / case['name'] / mode
            target_path = target_dir / 'target.json'
            target = load(target_path) if not spec.get('unavailable') else None
            if target and (target['case'] != case['name'] or target['mode'] != mode or target['target_id'] != spec['target_id']):
                raise ValueError(f'Target identity mismatch: {target_path}')
            for version in ('vulnerable', 'patched'):
                for tool, method in TOOLS.items():
                    row = dict.fromkeys(FIELDS, '')
                    row.update(runtime_s='unknown', tool_version='unknown', git_head='unknown', image_id='unknown', manifest_sha256='unknown', random_seed='unknown', container_output_root='unknown', snapshot_output_root='unknown')
                    row.update(case_id=case['name'], tool=tool, method=method, mode=mode, version=version, input_scope=scope, failure_type='none')
                    if version == 'patched':
                        reason = ('Candidate fix reference documented but no validated control' if patch_map[case['name']]['patched_available'] == 'yes' else 'No documented fix reference')
                        row.update(raw_outcome='not_run', notes=reason + '; no patched-version run selected.')
                    elif target is None:
                        row.update(raw_outcome='not_run', notes='Original input unavailable: ' + spec['unavailable'], run_id=name, provenance=rel(raw_root / name / 'summary.json'))
                    else:
                        tool_dir = target_dir / tool
                        outcome, failure, count, runtime, native = parse_tool(tool, target, tool_dir)
                        raw = tool_dir / 'raw.txt'
                        run = summaries[mode]['run']
                        row.update(raw_outcome=outcome, failure_type=failure, n_findings=count, runtime_s=runtime if runtime != '' else 'unknown', run_id=name,
                                   git_head=run['git_head'], image_id=run['image_id'], manifest_sha256=run['manifest_sha256'],
                                   random_seed=run['random_seed'] if run['random_seed'] is not None else 'unknown',
                                   container_output_root='/zkhydra/output/' + name, snapshot_output_root=rel(raw_root / name),
                                   tool_version=(run['versions'].get(tool) or 'unknown') if tool != 'circom_civer' else 'unknown', provenance=rel(target_path),
                                   raw_findings_path=rel(raw) if raw.exists() else '', notes='Recorded tool outcome: ' + native)
                        if tool == 'circom_civer':
                            row['notes'] += '; recorded Circom compiler: ' + (summaries[mode]['run']['versions'].get(tool) or 'unknown')
                        if not (tool_dir / 'tool_output.json').exists():
                            log = target_dir / 'scratch' / 'compile.log'
                            row['raw_findings_path'] = rel(log) if log.exists() else ''
                            row['notes'] += '; analyzer not invoked because shared compilation ' + target['precompile']
                        if scope == 'local_wrapper':
                            row['notes'] += '; original partner is a local wrapper; exclude from true original comparisons'
                    rows.append(row)
    return rows


def validate(rows, case_ids):
    expected = {(c,t,m,v) for c in case_ids for t in TOOLS for m in RUNS for v in ('vulnerable','patched')}
    keys = [(r['case_id'],r['tool'],r['mode'],r['version']) for r in rows]
    if len(keys) != len(set(keys)) or set(keys) != expected:
        raise ValueError('Incomplete or duplicate case/tool/mode/version coverage')
    for r in rows:
        env_fields = ('git_head', 'image_id', 'manifest_sha256', 'random_seed', 'container_output_root', 'snapshot_output_root')
        if r['raw_outcome'] == 'not_run' and any(r[key] != 'unknown' for key in (*env_fields, 'runtime_s', 'tool_version')):
            raise ValueError(f'Unrun row claims an execution environment: {r}')
        if r['raw_outcome'] != 'not_run' and (r['git_head'], r['image_id'], r['manifest_sha256']) != (HEAD, IMAGE, MANIFEST_HASH):
            raise ValueError(f'Execution provenance mismatch: {r}')
        if r['raw_outcome'] not in ('reported','no_report','tool_failure','not_run') or r['failure_type'] not in ('compile_error','timeout','unsupported_feature','crash','other','none') or r['input_scope'] not in ('full_project','local_wrapper','unavailable'):
            raise ValueError(f'Invalid enum: {r}')
        if r['adjudicated_outcome'] or (r['raw_outcome'] == 'not_run' and not r['notes']) or (r['raw_outcome'] == 'tool_failure') != (r['failure_type'] != 'none'):
            raise ValueError(f'Invalid outcome: {r}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, default=ROOT/'corpora/circom-security/manifest.toml')
    parser.add_argument('--raw-root', type=Path, default=ROOT/'data/raw/output')
    parser.add_argument('--patched-map', type=Path, default=ROOT/'data/patched_map.csv')
    parser.add_argument('--output', type=Path, default=ROOT/'results/runs.csv')
    args = parser.parse_args()
    rows = generate(args.manifest, args.raw_root, args.patched_map)
    cases = [c['name'] for c in tomllib.loads(args.manifest.read_text())['cases']]
    validate(rows, cases)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, lineterminator='\n')
        writer.writeheader(); writer.writerows(rows)
    print(f'Validated and wrote {len(rows)} rows to {args.output}')

if __name__ == '__main__':
    main()
