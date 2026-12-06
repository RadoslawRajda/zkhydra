#!/usr/bin/env python3
"""Analyze finalized case and run tables; see docs/analysis_pipeline.md."""
from __future__ import annotations

import argparse
import csv
import itertools
import math
from collections import Counter, defaultdict
from pathlib import Path
import subprocess

UNKNOWN = {'', 'unknown', 'unverified', 'unclear'}
OUTCOMES = {'detected_strict', 'detected_loose', 'out_of_scope_by_design', 'in_scope_missed', 'false_alarm', 'tool_failure', 'not_run', ''}
FAILURES = {'compile_error', 'timeout', 'unsupported_feature', 'crash', 'oom', 'other', 'none'}


def wilson(k, n, z=1.959963984540054):
    if n < 0 or k < 0 or k > n:
        raise ValueError('invalid binomial count')
    if not n:
        return None, None
    p = k / n
    d = 1 + z*z/n
    c = (p + z*z/(2*n))/d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return max(0., c-h), min(1., c+h)


def read_csv(path, required):
    with Path(path).open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError(f'{path}: missing or duplicate header')
        missing = set(required) - set(reader.fieldnames)
        if missing:
            raise ValueError(f'{path}: missing columns {sorted(missing)}')
        return [dict(row) for row in reader]


def prepare(cases, runs, manifest):
    def index(rows, name):
        result = {}
        for row in rows:
            key = row['case_id'].strip()
            if not key or key in result:
                raise ValueError(f'{name}: empty or duplicate case_id {key!r}')
            result[key] = row
        return result
    ci, mi = index(cases, 'cases'), index(manifest, 'manifest')
    if set(ci) != set(mi):
        raise ValueError('final cases and manifest must contain exactly the same case IDs')
    seen, joined = set(), []
    for r in runs:
        key = tuple(r[k].strip() for k in ('case_id', 'tool', 'mode', 'version'))
        if not all(key) or key in seen:
            raise ValueError(f'duplicate or empty run key: {key}')
        seen.add(key)
        if key[0] not in ci:
            raise ValueError(f'run has unknown case: {key[0]}')
        if r['adjudicated_outcome'] not in OUTCOMES:
            raise ValueError(f'{key}: invalid adjudicated_outcome')
        if r['raw_outcome'] not in {'reported', 'no_report', 'tool_failure', 'not_run'}:
            raise ValueError(f'{key}: invalid raw_outcome')
        if r['failure_type'] not in FAILURES:
            raise ValueError(f'{key}: invalid failure_type')
        if not r['adjudicated_outcome'] and (not r['review_status'].strip() or not r['review_reason'].strip()):
            raise ValueError(f'{key}: blank adjudication needs review status and reason')
        if r['raw_outcome'] in {'tool_failure', 'not_run'} and r['adjudicated_outcome'] not in {'', r['raw_outcome']}:
            raise ValueError(f'{key}: inconsistent failure/not_run adjudication')
        if r['adjudicated_outcome'] in {'tool_failure', 'not_run'} and r['adjudicated_outcome'] != r['raw_outcome']:
            raise ValueError(f'{key}: inconsistent execution outcome')
        if r['adjudicated_outcome'] == 'false_alarm' and (r['version'] != 'patched' or ci[key[0]].get('patched_control_validated', '').lower() != 'yes'):
            raise ValueError(f'{key}: false_alarm requires a validated patched control')
        if r['adjudicated_outcome'] in {'detected_strict', 'detected_loose', 'false_alarm'} and r['raw_outcome'] != 'reported':
            raise ValueError(f'{key}: positive adjudication requires a native report')
        if r['raw_outcome'] != 'tool_failure' and r['failure_type'] != 'none':
            raise ValueError(f'{key}: failure type on non-failure')
        if r['raw_outcome'] == 'tool_failure' and r['failure_type'] == 'none':
            raise ValueError(f'{key}: failure missing failure type')
        families = {x.strip() for x in ci[key[0]]['family'].split(';') if x.strip()}
        if families and not families <= set('ABCDEF') and not (len(families) == 1 and next(iter(families)).lower() in UNKNOWN):
            raise ValueError(f'{key[0]}: invalid family')
        joined.append({**r, '_case': ci[key[0]], '_manifest': mi[key[0]], '_families': families & set('ABCDEF')})
    expected = {'circomspect':'static', 'circom_civer':'symbolic', 'conscs':'symbolic', 'ecneproject':'symbolic', 'picus':'symbolic', 'zkfuzz':'fuzzing'}
    direct = {(r['case_id'], r['tool']): r for r in joined if r['mode'] == 'direct' and r['version'] == 'vulnerable'}
    if set(direct) != {(c, t) for c in ci for t in expected}:
        raise ValueError('direct vulnerable grid must include each case and all six configured tools')
    if any(r['method'] != expected[t] for (c,t),r in direct.items()):
        raise ValueError('tool/method mapping differs from preregistration')
    return ci, mi, joined


def detected(r, definition):
    o = r['adjudicated_outcome']
    if o in {'', 'tool_failure', 'not_run'}: return None
    return o == 'detected_strict' or (definition == 'loose' and o == 'detected_loose')


def stats(rows, definition):
    vals = [detected(r, definition) for r in rows]
    k = sum(v is True for v in vals)
    n = sum(v is not None for v in vals)
    lo, hi = wilson(k, n)
    total = len(rows)
    failed = sum(r['raw_outcome'] == 'tool_failure' for r in rows)
    not_run = sum(r['raw_outcome'] == 'not_run' for r in rows)
    unresolved = total - n - failed - not_run
    return dict(cases=total, known=n, positive=k, unresolved=unresolved, failures=failed, not_run=not_run, conditional_n=total-failed, lower=k/total if total else '', upper=(k+unresolved+not_run)/total if total else '', recall=k/n if n else '', ci_low=lo if lo is not None else '', ci_high=hi if hi is not None else '')


def tool_rows(rows):
    groups = defaultdict(list)
    for r in rows:
        if r['version'] != 'vulnerable' or r['mode'] != 'direct': continue
        for f in r['_families']:
            for split, value in [('all', 'all'), ('confidence', r['_case']['confidence'] or 'unknown'), ('source', r['_manifest']['source'] or 'unknown')]:
                groups[(f, r['method'], r['tool'], split, value)].append(r)
    out = []
    for (f, method, tool, split, value), group in sorted(groups.items()):
        for definition in ('strict', 'loose'):
            out.append(dict(family=f, method=method, tool=tool, split=split, split_value=value, definition=definition, **stats(group, definition)))
    return out


def method_rows(rows):
    groups = defaultdict(list)
    for r in rows:
        if r['version'] == 'vulnerable' and r['mode'] == 'direct':
            for family in r['_families']:
                groups[(family, r['method'], r['case_id'])].append(r)
    combined = defaultdict(list)
    for (family, method, case), rs in groups.items():
        for definition in ('strict', 'loose'):
            values = [detected(r, definition) for r in rs]
            # A positive is established by any tool; a negative requires all expected
            # tools in the method to have known negative outcomes.
            v = True if True in values else (False if all(x is False for x in values) else None)
            combined[(family, method, definition)].append(v)
    out = []
    for (f, method, definition), values in sorted(combined.items()):
        k, n = values.count(True), sum(v is not None for v in values)
        lo, hi = wilson(k, n)
        out.append(dict(family=f, method=method, definition=definition, cases=len(values), known=n, positive=k, unknown=len(values)-n, recall=k/n if n else '', ci_low=lo if lo is not None else '', ci_high=hi if hi is not None else ''))
    return out


def greedy_cover(sets):
    uncovered = set().union(*sets.values()) if sets else set()
    selected = []
    while uncovered:
        tool = min(sets, key=lambda x: (-len(sets[x] & uncovered), x))
        gain = sets[tool] & uncovered
        if not gain: break
        selected.append((tool, len(gain)))
        uncovered -= gain
    return selected


def analyze(cases, manifest, rows, hypotheses=None):
    result = {'family_tool.csv': tool_rows(rows), 'family_method.csv': method_rows(rows)}
    direct = [r for r in rows if r['mode'] == 'direct' and r['version'] == 'vulnerable']
    failures = Counter((r['tool'], r['method'], r['raw_outcome'], r['failure_type']) for r in rows)
    result['failures.csv'] = [dict(tool=t, method=m, raw_outcome=o, failure_type=f, count=n) for (t,m,o,f),n in sorted(failures.items())]
    bykey = {(r['case_id'], r['tool'], r['mode'], r['version']): r for r in rows}
    paired = []
    for d in direct:
        o = bykey.get((d['case_id'], d['tool'], 'original', 'vulnerable'))
        if not o or o['input_scope'] != 'full_project': continue
        if d['raw_outcome'] == 'not_run' or o['raw_outcome'] == 'not_run': continue
        paired.append(dict(case_id=d['case_id'], tool=d['tool'], method=d['method'], direct_outcome=d['adjudicated_outcome'], original_outcome=o['adjudicated_outcome'], direct_raw=d['raw_outcome'], original_raw=o['raw_outcome'], direct_failure=d['failure_type'], original_failure=o['failure_type']))
    result['paired.csv'] = paired
    pair_groups = defaultdict(list)
    for pair in paired:
        pair_groups[pair['tool']].append(pair)
        pair_groups['ALL'].append(pair)
    paired_summary = []
    for tool, group in sorted(pair_groups.items()):
        item = dict(tool=tool, pairs=len(group))
        for side in ('direct','original'):
            vals = [p[side+'_outcome'] for p in group]
            item[side+'_strict'] = vals.count('detected_strict')
            item[side+'_unknown'] = vals.count('')
            item[side+'_failure'] = vals.count('tool_failure') + sum(p[side+'_raw']=='tool_failure' and not p[side+'_outcome'] for p in group)
        paired_summary.append(item)
    result['paired_summary.csv'] = paired_summary
    # A patched row enters only with explicit, independently validated eligibility.
    result['patched.csv'] = [dict(case_id=r['case_id'], tool=r['tool'], mode=r['mode'], outcome=r['adjudicated_outcome'], raw_outcome=r['raw_outcome']) for r in rows if r['version']=='patched' and r['_case'].get('patched_control_validated', '').lower() == 'yes' and r['raw_outcome'] not in {'not_run', 'tool_failure'}]
    sets = defaultdict(set)
    bycase = defaultdict(list)
    for r in direct:
        bycase[r['case_id']].append(r)
        if detected(r, 'strict') is True: sets[r['tool']].add(r['case_id'])
    tools = sorted({r['tool'] for r in direct})
    result['complementarity.csv'] = [dict(tool_a=a, tool_b=b, both=len(sets[a]&sets[b]), only_a=len(sets[a]-sets[b]), only_b=len(sets[b]-sets[a]), union=len(sets[a]|sets[b])) for a,b in itertools.combinations(tools,2)]
    result['set_cover.csv'] = [dict(step=i, tool=t, newly_covered=n) for i,(t,n) in enumerate(greedy_cover(sets),1)]
    result['gaps.csv'] = [dict(case_id=c, family=cases[c]['family'], status='unresolved' if any(detected(r,'strict') is None for r in rs) else 'no_strict_detection') for c,rs in sorted(bycase.items()) if not any(detected(r,'strict') is True for r in rs)]
    population = Counter((c['family'] or 'unknown', c['confidence'] or 'unknown', next((r['_manifest']['source'] for r in direct if r['case_id'] == cid), 'unknown')) for cid,c in cases.items())
    result['corpus.csv'] = [dict(family=f, confidence=conf, source=source, cases=n) for (f,conf,source),n in sorted(population.items())]
    if hypotheses is not None:
        result['hypothesis_observations.csv'] = []
        for row in result['family_tool.csv']:
            if row['split'] != 'all' or row['definition'] != 'strict': continue
            prediction = hypotheses['family_tool'][row['family']][row['tool']]['coverage']
            result['hypothesis_observations.csv'].append(dict(family=row['family'], tool=row['tool'], proxy_prediction=prediction, positive=row['positive'], known=row['known'], unresolved=row['unresolved'], assessment='untested' if not row['known'] else 'inconclusive_proxy_prediction_is_not_a_recall_prediction'))
    return result


def write_csv(path, rows, columns):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction='raise'); w.writeheader(); w.writerows(rows)


COLUMNS = {
 'family_tool.csv':'family method tool split split_value definition cases known positive unresolved failures not_run conditional_n lower upper recall ci_low ci_high',
 'family_method.csv':'family method definition cases known positive unknown recall ci_low ci_high',
 'failures.csv':'tool method raw_outcome failure_type count',
 'paired_summary.csv':'tool pairs direct_strict direct_unknown direct_failure original_strict original_unknown original_failure',
 'paired.csv':'case_id tool method direct_outcome original_outcome direct_raw original_raw direct_failure original_failure',
 'patched.csv':'case_id tool mode outcome raw_outcome',
 'complementarity.csv':'tool_a tool_b both only_a only_b union',
 'set_cover.csv':'step tool newly_covered',
 'gaps.csv':'case_id family status',
 'corpus.csv':'family confidence source cases',
 'hypothesis_observations.csv':'family tool proxy_prediction positive known unresolved assessment',
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cases', required=True, type=Path, help='final cases_meta.csv')
    p.add_argument('--runs', required=True, type=Path, help='final runs_final.csv')
    p.add_argument('--manifest', required=True, type=Path)
    p.add_argument('--output-dir', required=True, type=Path)
    args = p.parse_args()
    root = Path(__file__).resolve().parents[1]
    subprocess.run(['git', 'rev-parse', '--verify', 'refs/tags/hypotheses-frozen^{commit}'], cwd=root, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(['sh', str(root/'scripts/check_prereg.sh')], cwd=root, check=True)
    if args.cases.name != 'cases_meta.csv' or args.runs.name != 'runs_final.csv':
        p.error('requires finalized files named cases_meta.csv and runs_final.csv')
    cases = read_csv(args.cases, ['case_id','family','confidence','patched_control_validated'])
    runs = read_csv(args.runs, ['case_id','tool','method','mode','version','raw_outcome','adjudicated_outcome','failure_type','input_scope','review_status','review_reason'])
    manifest = read_csv(args.manifest, ['case_id','source'])
    ci, _, rows = prepare(cases, runs, manifest)
    import yaml
    with (root/'hypotheses/hypotheses.yaml').open(encoding='utf-8') as f:
        hypotheses = yaml.safe_load(f)
    result = analyze(ci, manifest, rows, hypotheses)
    output = args.output_dir.resolve()
    if any((output / name).resolve() in {args.cases.resolve(), args.runs.resolve(), args.manifest.resolve()} for name in result):
        p.error('output would overwrite an input')
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, data in result.items(): write_csv(args.output_dir/name, data, COLUMNS[name].split())
    print(f'Wrote {len(result)} tables to {args.output_dir}')

if __name__ == '__main__': main()
