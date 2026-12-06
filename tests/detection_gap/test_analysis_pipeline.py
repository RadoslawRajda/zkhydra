import csv
import importlib.util
import math
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('analysis_pipeline', ROOT / 'scripts/analyze.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

TOOLS = {'circomspect':'static', 'circom_civer':'symbolic', 'conscs':'symbolic', 'ecneproject':'symbolic', 'picus':'symbolic', 'zkfuzz':'fuzzing'}

def fixture():
    cases = [dict(case_id='c1', source='synthetic', family='A;B', label_confidence='high', patched_version_available='yes')]
    manifest = [dict(case_id='c1', source='synthetic')]
    runs = [dict(case_id='c1', tool=t, method=m, mode='direct', version='vulnerable', raw_outcome='reported', adjudicated_outcome='detected_strict', failure_type='none', input_scope='full_project', review_status='done', review_reason='') for t,m in TOOLS.items()]
    return cases, manifest, runs


def synthetic_runs(manifest):
    template = fixture()[2][0]
    return [
        dict(
            template, case_id=case['case_id'], tool=tool, method=method,
            input_scope=case['original_input_scope'], raw_outcome='no_report',
            adjudicated_outcome='', review_status='pending', review_reason='synthetic review',
        )
        for case in manifest
        for tool, method in TOOLS.items()
    ]


def test_committed_metadata_joins_without_assuming_labels_or_control_validation():
    cases = a.read_csv(ROOT / 'data/cases_meta.csv', a.CASE_COLUMNS)
    manifest = a.read_csv(ROOT / 'data/cases_manifest.csv', a.MANIFEST_COLUMNS)
    a.validate_manifest_scope(manifest, manifest)
    ci, _, rows = a.prepare(cases, synthetic_runs(manifest), manifest)

    assert len(ci) == 46
    assert set(ci) == {case['case_id'] for case in manifest}
    assert Counter(case['source'] for case in ci.values()) == {'zkbugs': 30, 'manual': 16}
    assert len(rows) == 46 * len(TOOLS)
    candidates = [case for case in ci.values() if case['patched_version_available'] == 'yes']
    assert candidates and all(not a.validated_patch(case) for case in candidates)
    unresolved = [row for row in rows if row['_case']['family'] == 'UNVERIFIED']
    assert unresolved and all(not row['_families'] for row in unresolved)
    assert all(row['_case']['label_confidence'] == 'UNVERIFIED' for row in unresolved)

    with pytest.raises(ValueError, match='exactly the same case IDs'):
        a.prepare(cases[:-1], [], manifest)
    wrong_source = 'manual' if cases[0]['source'] == 'zkbugs' else 'zkbugs'
    with pytest.raises(ValueError, match='case source differs from manifest'):
        a.prepare([dict(cases[0], source=wrong_source), *cases[1:]], [], manifest)
    with pytest.raises(ValueError, match='46 benchmark case IDs'):
        a.validate_manifest_scope(manifest[:-1], manifest)
    with pytest.raises(ValueError, match='46 benchmark case IDs'):
        a.validate_manifest_scope([dict(manifest[0], case_id='unlisted'), *manifest[1:]], manifest)


def test_cli_accepts_metadata_header_and_preserves_unverified_cases(tmp_path, monkeypatch):
    # Keep the committed header and benchmark IDs, with synthetic labels and outcomes.
    with (ROOT / 'data/cases_meta.csv').open(newline='', encoding='utf-8') as f:
        columns = csv.DictReader(f).fieldnames
    manifest_path = ROOT / 'data/cases_manifest.csv'
    manifest = a.read_csv(manifest_path, a.MANIFEST_COLUMNS)
    cases = [
        dict(
            case_id=case['case_id'], source=case['source'], dsl=case['dsl'],
            family='A', label_confidence='high', patched_version_available='yes',
        )
        for case in manifest
    ]
    cases[0].update(family='UNVERIFIED', label_confidence='UNVERIFIED', sok_category='synthetic category')
    cases_path, runs_path = tmp_path / 'cases_meta.csv', tmp_path / 'runs_final.csv'
    a.write_csv(cases_path, cases, columns)
    a.write_csv(runs_path, synthetic_runs(manifest), a.RUN_COLUMNS)
    output = tmp_path / 'analysis'
    figure_dir = tmp_path / 'figures'
    figure_calls = []
    monkeypatch.setattr(a, 'write_figures', lambda *args: figure_calls.append(args[0]))
    # This fixture tests the metadata join, not scientific endpoint generation.
    monkeypatch.setattr(a, 'prediction_endpoints', lambda *_: [])
    monkeypatch.setattr(sys, 'argv', [
        'analyze.py', '--cases', str(cases_path), '--runs', str(runs_path),
        '--manifest', str(manifest_path), '--output-dir', str(output),
        '--figure-dir', str(figure_dir),
    ])
    a.main()
    assert figure_calls == [figure_dir]
    assert figure_dir.is_dir()

    corpus = a.read_csv(output / 'corpus.csv', ('family', 'confidence', 'source', 'cases'))
    assert sum(int(row['cases']) for row in corpus) == 46
    assert dict(family='UNVERIFIED', confidence='UNVERIFIED', source=cases[0]['source'], cases='1') in corpus
    for name in ('family_tool.csv', 'family_method.csv'):
        rows = a.read_csv(output / name, ('family', 'split', 'split_value'))
        assert {row['family'] for row in rows} == {'A'}
        assert {row['split_value'] for row in rows if row['split'] == 'confidence'} == {'high'}
        assert {row['split_value'] for row in rows if row['split'] == 'source'} == {'manual', 'zkbugs'}
    assert not a.read_csv(output / 'patched.csv', ('case_id', 'tool'))


def test_wilson():
    assert a.wilson(0,0) == (None,None)
    lo, hi = a.wilson(5,10)
    assert math.isclose(lo, 0.236593, abs_tol=1e-6)
    assert math.isclose(hi, 0.763407, abs_tol=1e-6)
    with pytest.raises(ValueError): a.wilson(11,10)

def test_join_grid_and_duplicate_rejected():
    cases, manifest, runs = fixture()
    ci, _, rows = a.prepare(cases, runs, manifest)
    assert len(rows) == 6 and rows[0]['_families'] == {'A','B'}
    with pytest.raises(ValueError): a.prepare(cases, runs + [runs[0]], manifest)
    with pytest.raises(ValueError): a.prepare(cases, runs[:-1], manifest)
    with pytest.raises(ValueError): a.prepare(cases, runs, [])

def test_denominators_and_unknowns():
    cases, manifest, runs = fixture()
    runs[1].update(raw_outcome='tool_failure', failure_type='timeout', adjudicated_outcome='tool_failure')
    runs[2].update(raw_outcome='not_run', adjudicated_outcome='not_run')
    runs[3].update(adjudicated_outcome='', review_status='review', review_reason='ambiguous')
    _, _, rows = a.prepare(cases, runs, manifest)
    s = a.stats(rows, 'strict')
    assert (s['cases'], s['known'], s['positive'], s['failures'], s['not_run'], s['unresolved'], s['conditional_n']) == (6,3,3,1,1,1,5)
    assert s['lower'] == .5 and s['upper'] == 5/6
    runs[3]['review_reason'] = ''
    with pytest.raises(ValueError): a.prepare(cases, runs, manifest)

def test_inclusive_loose_and_method_deduplicates():
    cases, manifest, runs = fixture()
    runs[1]['adjudicated_outcome']='detected_loose'
    ci, _, rows = a.prepare(cases, runs, manifest)
    assert a.detected(rows[1], 'strict') is False
    assert a.detected(rows[1], 'loose') is True
    summary = a.method_rows(rows)
    assert all(r['cases'] == 1 for r in summary)
    result = a.analyze(ci, manifest, rows)
    assert len(result['set_cover.csv']) == 1
    assert len(result['corpus.csv']) == 1

def test_cover_and_patched_validation():
    assert a.greedy_cover({'b':{1,2},'a':{1,2},'c':{3}}) == [('a',2),('c',1)]
    cases, manifest, runs = fixture()
    patched = dict(runs[0], version='patched', adjudicated_outcome='false_alarm')
    for value in (None, '', 'no'):
        if value is not None:
            cases[0]['patched_control_validated'] = value
        with pytest.raises(ValueError, match='false_alarm requires a validated patched control'):
            a.prepare(cases, runs + [patched], manifest)
        candidate = dict(patched, adjudicated_outcome='', review_reason='control unverified')
        ci, _, rows = a.prepare(cases, runs + [candidate], manifest)
        assert not a.analyze(ci, manifest, rows)['patched.csv']
    cases[0]['patched_control_validated'] = 'yes'
    ci, _, rows = a.prepare(cases, runs+[patched], manifest)
    assert len(a.analyze(ci, manifest, rows)['patched.csv']) == 1


@pytest.mark.parametrize('bad_outcome', ['unknown', 'TP_strict', 'candidate_loose'])
def test_review_proposals_and_aliases_are_not_d8_outcomes(bad_outcome):
    cases, manifest, runs = fixture()
    runs[0]['adjudicated_outcome'] = bad_outcome
    with pytest.raises(ValueError, match='invalid adjudicated_outcome'):
        a.prepare(cases, runs, manifest)


@pytest.mark.parametrize('column', ['review_status', 'review_reason'])
def test_blank_adjudication_requires_review_fields(column):
    cases, manifest, runs = fixture()
    runs[0].update(adjudicated_outcome='', review_status='pending', review_reason='synthetic review')
    runs[0][column] = ' '
    with pytest.raises(ValueError, match='blank adjudication needs review status and reason'):
        a.prepare(cases, runs, manifest)

def test_effective_conditional_and_wilson_with_unresolved():
    cases, manifest, runs = fixture()
    runs[1].update(raw_outcome='tool_failure', failure_type='timeout', adjudicated_outcome='tool_failure')
    runs[2].update(raw_outcome='not_run', adjudicated_outcome='not_run')
    runs[3].update(adjudicated_outcome='', review_status='review', review_reason='ambiguous')
    runs[4]['adjudicated_outcome'] = 'in_scope_missed'
    _, _, rows = a.prepare(cases, runs, manifest)
    s = a.stats(rows, 'strict')
    assert s['positive'] == 2 and s['effective_recall'] == 2/6
    assert s['conditional_recall'] == 2/5 and s['failure_rate'] == 1/6
    assert (s['effective_ci_low'], s['effective_ci_high']) == a.wilson(2,6)
    assert (s['conditional_ci_low'], s['conditional_ci_high']) == a.wilson(2,5)
    assert s['unresolved'] == 1 and s['not_run'] == 1

def test_method_failure_unknown_and_original_view():
    cases, manifest, runs = fixture()
    for r in runs:
        if r['method'] == 'symbolic':
            r.update(raw_outcome='tool_failure', failure_type='timeout', adjudicated_outcome='tool_failure')
    # Missing original rows are not-run, not false negatives or excluded.
    _, _, rows = a.prepare(cases, runs, manifest)
    methods = a.method_rows(rows)
    one = next(r for r in methods if r['family']=='A' and r['method']=='symbolic' and r['view']=='direct' and r['definition']=='strict' and r['split']=='all')
    assert one['cases']==1 and one['failures']==1 and one['conditional_n']==0
    original = next(r for r in methods if r['family']=='A' and r['method']=='symbolic' and r['view']=='original_full_project' and r['definition']=='strict' and r['split']=='all')
    assert original['not_run']==1 and original['known']==0

def test_prediction_endpoints_are_explicit():
    cases, manifest, runs = fixture()
    ci, _, rows = a.prepare(cases, runs, manifest)
    hypothesis = {'family_tool': {f:{t:{'coverage':'partial'} for t in TOOLS} for f in 'AB'}, 'predictions': [{'id':f'P{i}', 'prediction':'premise', 'endpoint':'exact endpoint', 'contrary_observation':'counterevidence'} for i in range(1,9)]}
    result = a.analyze(ci, manifest, rows, hypothesis)
    assert len(result['prediction_endpoints.csv']) == 8
    assert all(r['endpoint']=='exact endpoint' and r['status']=='not_testable' for r in result['prediction_endpoints.csv'])
