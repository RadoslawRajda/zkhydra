"""Frozen endpoint joins and the exploratory SoK crosswalk."""

import copy
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('analysis_pipeline_endpoints', ROOT / 'scripts/analyze.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def endpoint_inputs():
    hypotheses = yaml.safe_load((ROOT / 'hypotheses/hypotheses.yaml').read_text())
    scientific = json.loads((ROOT / 'results/scientific/endpoints.json').read_text())
    scientific['baseline']['runs_final_sha256'] = hashlib.sha256(
        (ROOT / 'results/runs_final.csv').read_bytes()
    ).hexdigest()
    scientific['P8']['finalization'] = 'joined_runs_final'
    scientific['P8']['status'] = 'inconclusive'
    operability = json.loads((ROOT / 'results/operability/endpoints.json').read_text())
    return hypotheses, scientific, operability


def test_eight_frozen_endpoints_require_exact_final_input():
    hypotheses, scientific, operability = endpoint_inputs()
    rows = a.prediction_endpoints(
        hypotheses, scientific, operability,
        ROOT / 'results/scientific/endpoints.json',
        ROOT / 'results/operability/endpoints.json',
        ROOT / 'results/runs_final.csv',
    )
    assert len(rows) == 8
    by_id = {r['id']: r for r in rows}
    assert by_id['P5_static_rule_specificity']['status'] == 'confirmed'
    assert by_id['P6_full_project_operability']['status'] == 'confirmed'
    assert by_id['P7_full_project_resources']['status'] == 'confirmed'
    assert by_id['P8_full_project_attribution']['status'] == 'inconclusive'
    assert all(r['evidence_path'].startswith('results/') for r in rows)

    scientific['baseline']['runs_final_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='different runs_final'):
        a.prediction_endpoints(
            hypotheses, scientific, operability,
            'results/scientific/endpoints.json', 'results/operability/endpoints.json',
            ROOT / 'results/runs_final.csv',
        )


def test_contradictions_list_only_independently_recorded_counterevidence():
    _, scientific, operability = endpoint_inputs()
    assert a.prediction_contradictions(scientific, operability) == []
    scientific = copy.deepcopy(scientific)
    operability = copy.deepcopy(operability)
    scientific['P1']['eligible_outcomes']['contradicted'] = 1
    operability['P6']['status'] = 'contradicted'
    rows = a.prediction_contradictions(scientific, operability)
    assert {r['prediction'] for r in rows} == {'P1', 'P6'}
    assert all(r['evidence_path'].startswith('results/') for r in rows)


def test_disjoint_sok_scenario_and_unverified_strata():
    cases = {r['case_id']: r for r in csv.DictReader((ROOT / 'data/cases_meta.csv').open())}
    runs = list(csv.DictReader((ROOT / 'results/runs_final.csv').open()))
    population = list(csv.DictReader((ROOT / 'data/sok_population.csv').open()))
    result, family_rows = a.sok_gap_scenario(cases, runs, population, 'strict', 'all')
    assert (result['population_count'], result['crosswalk_mapped'], result['crosswalk_unverified']) == (141, 120, 21)
    assert (result['assumption_only_cases'], result['rate_unidentified']) == (23, 0)
    assert len(family_rows) == 6
    assert sum(r['sok_cases'] for r in family_rows) == 120
    assert 0 <= result['sensitivity_lower'] <= result['point_lower'] <= result['point_upper'] <= result['sensitivity_upper'] <= 1
    backend = next(r for r in family_rows if r['family'] == 'F')
    assert backend['benchmark_cases'] == 0
    assert backend['rate_basis'] == 'frozen_no_proxy_assumption'
    assert backend['missed_point'] == 1.0
    assert backend['missed_wilson_low'] == backend['missed_wilson_high'] == ''
    without_c = copy.deepcopy(cases)
    for case in without_c.values():
        if case['family'] == 'C':
            case['family'] = 'UNVERIFIED'
    no_rate, _ = a.sok_gap_scenario(without_c, runs, population, 'strict', 'all')
    assert no_rate['rate_unidentified'] == 3
    assert no_rate['point_lower'] < result['point_lower']
    assert no_rate['point_upper'] == result['point_upper']
    altered = copy.deepcopy(population)
    next(r for r in altered if r['sok_id'] == 'R1')['count'] = '15'
    with pytest.raises(ValueError, match='not a disjoint'):
        a.sok_gap_scenario(cases, runs, altered, 'strict', 'all')


def test_method_scope_is_conservative_and_loose_is_not_strict():
    tools = {'circomspect': 'static', 'circom_civer': 'symbolic', 'conscs': 'symbolic',
             'ecneproject': 'symbolic', 'picus': 'symbolic', 'zkfuzz': 'fuzzing'}
    case = {'case_id': 'example', 'source': 'synthetic', 'family': 'A',
            'label_confidence': 'high', 'patched_version_available': 'no'}
    manifest = {'case_id': 'example', 'source': 'synthetic', 'original_input_scope': 'full_project'}
    base = [dict(case_id='example', tool=tool, method=method, mode='direct',
                 version='vulnerable', raw_outcome='no_report',
                 adjudicated_outcome='out_of_scope_by_design', failure_type='none',
                 input_scope='full_project', review_status='done', review_reason='')
            for tool, method in tools.items()]

    def symbolic_result(rows):
        _, _, joined = a.prepare([case], rows, [manifest])
        return next(r for r in a.method_rows(joined)
                    if r['view'] == 'direct' and r['method'] == 'symbolic'
                    and r['split'] == 'all' and r['definition'] == 'strict')

    result = symbolic_result(base)
    assert (result['out_of_scope_by_design'], result['in_scope_missed']) == (1, 0)
    mixed = copy.deepcopy(base)
    mixed[1]['adjudicated_outcome'] = 'in_scope_missed'
    assert symbolic_result(mixed)['in_scope_missed'] == 1
    mixed[1].update(adjudicated_outcome='', review_status='pending', review_reason='unresolved')
    result = symbolic_result(mixed)
    assert result['in_scope_missed'] == 0 and result['unresolved'] == 1
    mixed[1].update(raw_outcome='reported', adjudicated_outcome='detected_loose')
    result = symbolic_result(mixed)
    assert (result['detected_strict'], result['detected_loose'], result['positive']) == (0, 1, 0)
    mixed[1].update(raw_outcome='tool_failure', failure_type='timeout', adjudicated_outcome='tool_failure')
    result = symbolic_result(mixed)
    assert result['in_scope_missed'] == 0 and result['unresolved'] == 1


def test_signature_and_failure_counts_deduplicate_cases():
    base = [{'case_id': case, 'tool': tool,
             'adjudicated_outcome': 'detected_strict' if case == 'a' and tool in {'picus', 'conscs'} else 'out_of_scope_by_design'}
            for case in ('a', 'b') for tool in ('picus', 'conscs')]
    signatures = a.detection_signatures(base)
    assert sum(r['cases'] for r in signatures) == 2
    assert {r['signature']: r['cases'] for r in signatures} == {'(none)': 1, 'conscs|picus': 1}


def test_failure_taxonomy_has_mode_and_explicit_unverified_family():
    tools = {'circomspect': 'static', 'circom_civer': 'symbolic', 'conscs': 'symbolic',
             'ecneproject': 'symbolic', 'picus': 'symbolic', 'zkfuzz': 'fuzzing'}
    cases = [dict(case_id='overlap', source='synthetic', family='A;B',
                  label_confidence='high', patched_version_available='no'),
             dict(case_id='unknown', source='synthetic', family='UNVERIFIED',
                  label_confidence='UNVERIFIED', patched_version_available='no')]
    manifest = [dict(case_id=c['case_id'], source='synthetic', original_input_scope='full_project') for c in cases]
    runs = []
    for case in cases:
        for tool, method in tools.items():
            failure = tool == 'picus'
            runs.append(dict(case_id=case['case_id'], tool=tool, method=method,
                             mode='direct', version='vulnerable',
                             raw_outcome='tool_failure' if failure else 'no_report',
                             adjudicated_outcome='tool_failure' if failure else 'out_of_scope_by_design',
                             failure_type='timeout' if failure else 'none',
                             input_scope='full_project', review_status='done', review_reason=''))
    ci, _, joined = a.prepare(cases, runs, manifest)
    taxonomy = a.analyze(ci, manifest, joined)['failure_taxonomy.csv']
    assert {(r['family'], r['mode'], r['failure_type'], r['run_cells']) for r in taxonomy} == {
        ('A', 'direct', 'timeout', 1), ('B', 'direct', 'timeout', 1),
        ('UNVERIFIED', 'direct', 'timeout', 1),
    }


def test_signature_pdf_is_reproducible(tmp_path):
    pytest.importorskip('matplotlib')
    family_tool = [{'view': 'direct', 'split': 'all', 'definition': 'strict',
                    'family': 'A', 'tool': 'picus', 'cases': 2,
                    'detected_strict': 1, 'effective_recall': 0.5}]
    signatures = [{'signature': '(none)', 'cases': 1},
                  {'signature': 'conscs|picus', 'cases': 1}]
    a.write_figures(tmp_path, family_tool, signatures)
    before = {name: (tmp_path / name).read_bytes() for name in ('detection_signatures.pdf', 'family_tool_strict.pdf')}
    a.write_figures(tmp_path, family_tool, signatures)
    assert before == {name: (tmp_path / name).read_bytes() for name in before}
