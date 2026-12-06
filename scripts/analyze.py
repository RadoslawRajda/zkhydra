#!/usr/bin/env python3
"""Analyze finalized case and run tables; see docs/analysis_pipeline.md."""
from __future__ import annotations

import argparse
import csv
import io
import itertools
import math
from collections import Counter, defaultdict
from pathlib import Path
import subprocess

UNKNOWN = {'', 'unknown', 'unverified', 'unclear'}
FAMILIES = set('ABCDEF')
OUTCOMES = {'detected_strict', 'detected_loose', 'out_of_scope_by_design', 'in_scope_missed', 'false_alarm', 'tool_failure', 'not_run', ''}
FAILURES = {'compile_error', 'timeout', 'unsupported_feature', 'crash', 'oom', 'other', 'none'}
CASE_COLUMNS = ('case_id', 'source', 'family', 'label_confidence', 'patched_version_available')
MANIFEST_COLUMNS = ('case_id', 'source', 'dsl')
RUN_COLUMNS = (
    'case_id', 'tool', 'method', 'mode', 'version', 'raw_outcome',
    'adjudicated_outcome', 'failure_type', 'input_scope', 'review_status', 'review_reason',
)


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


def index_cases(rows, name):
    result = {}
    for row in rows:
        key = row['case_id'].strip()
        if not key or key in result:
            raise ValueError(f'{name}: empty or duplicate case_id {key!r}')
        result[key] = row
    return result


def validate_manifest_scope(manifest, canonical_manifest):
    sources = {case_id: row['source'] for case_id, row in index_cases(manifest, 'manifest').items()}
    canonical_sources = {
        case_id: row['source']
        for case_id, row in index_cases(canonical_manifest, 'benchmark manifest').items()
    }
    if Counter(canonical_sources.values()) != {'zkbugs': 30, 'manual': 16}:
        raise ValueError('benchmark manifest must contain 30 zkbugs and 16 manual cases')
    if sources != canonical_sources:
        raise ValueError('manifest must preserve the 46 benchmark case IDs and their source assignments')


def validated_patch(case):
    return case.get('patched_control_validated', '').strip().lower() == 'yes'


def prepare(cases, runs, manifest):
    ci, mi = index_cases(cases, 'cases'), index_cases(manifest, 'manifest')
    if set(ci) != set(mi):
        raise ValueError('final cases and manifest must contain exactly the same case IDs')
    case_families = {}
    for case_id, case in ci.items():
        if case['source'] != mi[case_id]['source']:
            raise ValueError(f'{case_id}: case source differs from manifest')
        if case['patched_version_available'].strip().lower() not in {'yes', 'no'}:
            raise ValueError(f'{case_id}: invalid patched_version_available')
        if case.get('patched_control_validated', '').strip().lower() not in {'', 'yes', 'no'}:
            raise ValueError(f'{case_id}: invalid patched_control_validated')
        families = {value.strip() for value in case['family'].split(';') if value.strip()}
        if len(families) == 1 and next(iter(families)).lower() in UNKNOWN:
            families.clear()
        if not families <= FAMILIES:
            raise ValueError(f'{case_id}: invalid family')
        case_families[case_id] = families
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
        if r['adjudicated_outcome'] == 'false_alarm' and (r['version'] != 'patched' or not validated_patch(ci[key[0]])):
            raise ValueError(f'{key}: false_alarm requires a validated patched control')
        if r['adjudicated_outcome'] in {'detected_strict', 'detected_loose', 'false_alarm'} and r['raw_outcome'] != 'reported':
            raise ValueError(f'{key}: positive adjudication requires a native report')
        if r['raw_outcome'] != 'tool_failure' and r['failure_type'] != 'none':
            raise ValueError(f'{key}: failure type on non-failure')
        if r['raw_outcome'] == 'tool_failure' and r['failure_type'] == 'none':
            raise ValueError(f'{key}: failure missing failure type')
        joined.append({**r, '_case': ci[key[0]], '_manifest': mi[key[0]], '_families': case_families[key[0]]})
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
    n = len(rows)
    known = sum(v is not None for v in vals)
    failed = sum(r['raw_outcome'] == 'tool_failure' for r in rows)
    not_run = sum(r['raw_outcome'] == 'not_run' for r in rows)
    unresolved = n - known - failed - not_run
    cond = n - failed
    el, eh = wilson(k, n)
    cl, ch = wilson(k, cond)
    return dict(cases=n, known=known, positive=k, unresolved=unresolved,
                failures=failed, not_run=not_run, conditional_n=cond,
                effective_recall=k/n if n else '', effective_ci_low=el if el is not None else '', effective_ci_high=eh if eh is not None else '',
                conditional_recall=k/cond if cond else '', conditional_ci_low=cl if cl is not None else '', conditional_ci_high=ch if ch is not None else '',
                failure_rate=failed/n if n else '', lower=k/n if n else '', upper=(k+unresolved+not_run)/n if n else '')


def analysis_views(rows):
    """Materialize one case/tool per view; missing original runs remain not-run."""
    direct = [r for r in rows if r['version']=='vulnerable' and r['mode']=='direct']
    originals = {(r['case_id'],r['tool']): r for r in rows if r['version']=='vulnerable' and r['mode']=='original'}
    for r in direct:
        yield 'direct', r
        if r['_manifest'].get('original_input_scope', r['input_scope']) == 'full_project':
            original = originals.get((r['case_id'],r['tool']))
            if original is None:
                original = {**r, 'mode':'original', 'raw_outcome':'not_run', 'adjudicated_outcome':'not_run'}
            yield 'original_full_project', original


def tool_rows(rows):
    groups = defaultdict(list)
    for view, r in analysis_views(rows):
        for f in r['_families']:
            for split, value in [('all', 'all'), ('confidence', r['_case']['label_confidence'] or 'unknown'), ('source', r['_manifest']['source'] or 'unknown')]:
                groups[(view, f, r['method'], r['tool'], split, value)].append(r)
    out = []
    for (view, f, method, tool, split, value), group in sorted(groups.items()):
        for definition in ('strict', 'loose'):
            out.append(dict(view=view, family=f, method=method, tool=tool, split=split, split_value=value, definition=definition, **stats(group, definition)))
    return out


def method_rows(rows):
    groups = defaultdict(list)
    for view, r in analysis_views(rows):
        for family in r['_families']:
            for split, value in [('all','all'), ('confidence',r['_case']['label_confidence'] or 'unknown'), ('source',r['_manifest']['source'] or 'unknown')]:
                groups[(view, family, r['method'], split, value, r['case_id'])].append(r)
    combined = defaultdict(list)
    for (view, family, method, split, value, case), rs in groups.items():
        for definition in ('strict', 'loose'):
            vals = [detected(r, definition) for r in rs]
            # A method failure means every constituent tool failed. An unknown
            # component can still detect the case unless another already did.
            if True in vals:
                out, raw = 'detected_strict', 'reported'
            elif all(r['raw_outcome']=='tool_failure' for r in rs):
                out, raw = 'tool_failure', 'tool_failure'
            elif any(r['raw_outcome']=='not_run' for r in rs):
                out, raw = 'not_run', 'not_run'
            elif None in vals:
                out, raw = '', 'reported'
            else:
                out, raw = 'in_scope_missed', 'no_report'
            combined[(view, family, method, split, value, definition)].append({'adjudicated_outcome':out, 'raw_outcome':raw})
    return [dict(view=view, family=f, method=m, split=split, split_value=value, definition=definition, **stats(rs, 'strict'))
            for (view,f,m,split,value,definition),rs in sorted(combined.items())]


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
    result['patched.csv'] = [dict(case_id=r['case_id'], tool=r['tool'], mode=r['mode'], outcome=r['adjudicated_outcome'], raw_outcome=r['raw_outcome']) for r in rows if r['version']=='patched' and validated_patch(r['_case']) and r['raw_outcome'] not in {'not_run', 'tool_failure'}]
    sets = defaultdict(set)
    bycase = defaultdict(list)
    for r in direct:
        bycase[r['case_id']].append(r)
        if detected(r, 'strict') is True: sets[r['tool']].add(r['case_id'])
    tools = sorted({r['tool'] for r in direct})
    result['complementarity.csv'] = [dict(tool_a=a, tool_b=b, both=len(sets[a]&sets[b]), only_a=len(sets[a]-sets[b]), only_b=len(sets[b]-sets[a]), union=len(sets[a]|sets[b])) for a,b in itertools.combinations(tools,2)]
    result['set_cover.csv'] = [dict(step=i, tool=t, newly_covered=n) for i,(t,n) in enumerate(greedy_cover(sets),1)]
    result['gaps.csv'] = [dict(case_id=c, family=cases[c]['family'], status='unresolved' if any(detected(r,'strict') is None for r in rs) else 'no_strict_detection') for c,rs in sorted(bycase.items()) if not any(detected(r,'strict') is True for r in rs)]
    population = Counter(
        (case['family'] or 'unknown', case['label_confidence'] or 'unknown', case['source'])
        for case in cases.values()
    )
    result['corpus.csv'] = [dict(family=f, confidence=conf, source=source, cases=n) for (f,conf,source),n in sorted(population.items())]
    if hypotheses is not None:
        result['hypothesis_observations.csv'] = []
        for row in result['family_tool.csv']:
            if row['view'] != 'direct' or row['split'] != 'all' or row['definition'] != 'strict': continue
            prediction = hypotheses['family_tool'][row['family']][row['tool']]['coverage']
            result['hypothesis_observations.csv'].append(dict(family=row['family'], tool=row['tool'], proxy_prediction=prediction, positive=row['positive'], known=row['known'], unresolved=row['unresolved'], assessment='untested' if not row['known'] else 'inconclusive_proxy_prediction_is_not_a_recall_prediction'))
    if hypotheses is not None:
        result['prediction_endpoints.csv'] = [dict(id=p['id'], prediction=p['prediction'], endpoint=p.get('endpoint', p['contrary_observation']), contrary_observation=p['contrary_observation'], status='not_testable', reason='Endpoint-specific eligibility, native evidence, stage or verdict adjudication has not been supplied; recall alone does not establish this prediction.') for p in hypotheses['predictions']]
    return result


def write_csv(path, rows, columns):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=columns, extrasaction='raise'); w.writeheader(); w.writerows(rows)


COLUMNS = {
 'family_tool.csv':'view family method tool split split_value definition cases known positive unresolved failures not_run conditional_n effective_recall effective_ci_low effective_ci_high conditional_recall conditional_ci_low conditional_ci_high failure_rate lower upper',
 'family_method.csv':'view family method split split_value definition cases known positive unresolved failures not_run conditional_n effective_recall effective_ci_low effective_ci_high conditional_recall conditional_ci_low conditional_ci_high failure_rate lower upper',
 'failures.csv':'tool method raw_outcome failure_type count',
 'paired_summary.csv':'tool pairs direct_strict direct_unknown direct_failure original_strict original_unknown original_failure',
 'paired.csv':'case_id tool method direct_outcome original_outcome direct_raw original_raw direct_failure original_failure',
 'patched.csv':'case_id tool mode outcome raw_outcome',
 'complementarity.csv':'tool_a tool_b both only_a only_b union',
 'set_cover.csv':'step tool newly_covered',
 'gaps.csv':'case_id family status',
 'corpus.csv':'family confidence source cases',
 'hypothesis_observations.csv':'family tool proxy_prediction positive known unresolved assessment',
 'prediction_endpoints.csv':'id prediction endpoint contrary_observation status reason',
 'sok_extrapolation.csv':'population_count status estimate lower_bound upper_bound assumptions reason',
 'representativeness.csv':'population dimension category count denominator source',
}


def write_markdown(path, rows, columns):
    def cell(value):
        return str(value).replace('|', r'\|').replace('\n', ' ')
    with path.open('w', encoding='utf-8') as f:
        f.write('| ' + ' | '.join(columns) + ' |\n')
        f.write('| ' + ' | '.join(['---'] * len(columns)) + ' |\n')
        for row in rows:
            f.write('| ' + ' | '.join(cell(row.get(c,'')) for c in columns) + ' |\n')


def write_figures(output, rows):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
    except ImportError:
        (output/'figures_unavailable.txt').write_text('Matplotlib is unavailable; CSV and Markdown tables contain the same estimates.\n', encoding='utf-8')
        return
    selected = [r for r in rows if r['view']=='direct' and r['split']=='all' and r['definition']=='strict']
    fig, ax = plt.subplots(figsize=(max(8, len(selected)*0.4), 5))
    ax.bar(range(len(selected)), [r['effective_recall'] for r in selected])
    ax.set_xticks(range(len(selected)), [r['family']+':'+r['tool'] for r in selected], rotation=90)
    ax.set_ylabel('Effective strict recall (detected / all cases)')
    ax.set_ylim(0, 1)
    fig.tight_layout()
    fig.savefig(output/'family_tool_strict.png', dpi=160)
    fig.savefig(output/'family_tool_strict.pdf')
    plt.close(fig)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cases', required=True, type=Path, help='final cases_meta.csv')
    p.add_argument('--runs', required=True, type=Path, help='final runs_final.csv')
    p.add_argument('--manifest', required=True, type=Path)
    p.add_argument('--output-dir', required=True, type=Path)
    p.add_argument('--sok-population', type=Path, default=Path(__file__).resolve().parents[1]/'data/sok_population.csv')
    args = p.parse_args()
    root = Path(__file__).resolve().parents[1]
    subprocess.run(['git', 'rev-parse', '--verify', 'refs/tags/hypotheses-frozen^{commit}'], cwd=root, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(['sh', str(root/'scripts/check_prereg.sh')], cwd=root, check=True)
    if args.cases.name != 'cases_meta.csv' or args.runs.name != 'runs_final.csv':
        p.error('requires finalized files named cases_meta.csv and runs_final.csv')
    cases = read_csv(args.cases, CASE_COLUMNS)
    runs = read_csv(args.runs, RUN_COLUMNS)
    manifest = read_csv(args.manifest, MANIFEST_COLUMNS)
    frozen_manifest = subprocess.check_output(
        ['git', 'show', 'refs/tags/hypotheses-frozen:data/cases_manifest.csv'],
        cwd=root,
        encoding='utf-8-sig',
    )
    validate_manifest_scope(manifest, csv.DictReader(io.StringIO(frozen_manifest)))
    ci, _, rows = prepare(cases, runs, manifest)
    import yaml
    with (root/'hypotheses/hypotheses.yaml').open(encoding='utf-8') as f:
        hypotheses = yaml.safe_load(f)
    result = analyze(ci, manifest, rows, hypotheses)
    population = read_csv(args.sok_population, ['dimension','layer','sok_id','source_category','count','count_status','mapping_to_working_family'])
    totals = [r for r in population if r['dimension']=='population' and r['count_status']=='exact']
    if len(totals) != 1 or not totals[0]['count'].isdigit():
        raise ValueError('SoK population requires exactly one exact population count')
    unmapped = [r for r in population if r['dimension']=='vulnerability_type' and r['mapping_to_working_family']=='UNVERIFIED']
    strata = ', '.join(f"{r['sok_id']}={r['count']}" for r in unmapped)
    result['sok_extrapolation.csv'] = [dict(population_count=totals[0]['count'], status='not_estimable', estimate='', lower_bound='', upper_bound='', assumptions='Transportability of benchmark recall and a complete non-overlapping population crosswalk are required.', reason=f'Unmapped types: {strata}. Working families overlap across type and root-cause axes, so adding counts double-counts cases.')]
    result['representativeness.csv'] = []
    for dimension in ('dsl','source'):
        counts = Counter(r[dimension] or 'unknown' for r in manifest)
        result['representativeness.csv'].extend(dict(population='benchmark', dimension=dimension, category=key, count=n, denominator=len(manifest), source='case manifest') for key,n in sorted(counts.items()))
    circom = [r for r in population if r['dimension']=='circuit_framework' and r['source_category']=='Circom']
    circuit = [r for r in population if r['dimension']=='layer' and r['layer']=='Circuit']
    if len(circom)!=1 or len(circuit)!=1: raise ValueError('SoK circuit framework counts missing or ambiguous')
    result['representativeness.csv'].append(dict(population='SoK circuit', dimension='framework', category='Circom', count=circom[0]['count'], denominator=circuit[0]['count'], source='data/sok_population.csv'))
    output = args.output_dir.resolve()
    if any((output / name).resolve() in {args.cases.resolve(), args.runs.resolve(), args.manifest.resolve(), args.sok_population.resolve()} for name in result):
        p.error('output would overwrite an input')
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, data in result.items():
        columns = COLUMNS[name].split()
        write_csv(args.output_dir/name, data, columns)
        write_markdown(args.output_dir/Path(name).with_suffix('.md'), data, columns)
    write_figures(args.output_dir, result['family_tool.csv'])
    print(f'Wrote {len(result)} tables to {args.output_dir}')

if __name__ == '__main__': main()
