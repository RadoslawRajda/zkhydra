import importlib.util
import math
from pathlib import Path
import pytest

spec = importlib.util.spec_from_file_location('analysis_pipeline', Path(__file__).parents[2] / 'scripts/analyze.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

TOOLS = {'circomspect':'static', 'circom_civer':'symbolic', 'conscs':'symbolic', 'ecneproject':'symbolic', 'picus':'symbolic', 'zkfuzz':'fuzzing'}

def fixture():
    cases = [dict(case_id='c1', family='A;B', confidence='high', patched_control_validated='no')]
    manifest = [dict(case_id='c1', source='synthetic')]
    runs = [dict(case_id='c1', tool=t, method=m, mode='direct', version='vulnerable', raw_outcome='reported', adjudicated_outcome='detected_strict', failure_type='none', input_scope='full_project', review_status='done', review_reason='') for t,m in TOOLS.items()]
    return cases, manifest, runs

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
    with pytest.raises(ValueError): a.prepare(cases, runs+[patched], manifest)
    cases[0]['patched_control_validated']='yes'
    ci, _, rows = a.prepare(cases, runs+[patched], manifest)
    assert len(a.analyze(ci, manifest, rows)['patched.csv']) == 1
