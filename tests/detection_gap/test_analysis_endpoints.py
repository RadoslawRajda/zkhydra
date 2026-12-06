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
    assert len(family_rows) == 6
    assert sum(r['sok_cases'] for r in family_rows) == 120
    assert 0 <= result['sensitivity_lower'] <= result['point_lower'] <= result['point_upper'] <= result['sensitivity_upper'] <= 1
    backend = next(r for r in family_rows if r['family'] == 'F')
    assert backend['benchmark_cases'] == 0
    assert backend['rate_basis'] == 'frozen_no_proxy_assumption'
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
