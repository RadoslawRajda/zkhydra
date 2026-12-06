#!/usr/bin/env python3
"""Render the Polish thesis report from finalized, replayable artifacts."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ANALYSIS = ROOT / "results/phase5"
DEFAULT_OUTPUT = ROOT / "REPORT.md"


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError(f"Missing or duplicate CSV header: {path}")
        return list(reader)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def number(value: float, digits: int) -> str:
    return f"{value:.{digits}f}".replace(".", ",")


def pct(value: float | str, digits: int = 1) -> str:
    return f"{number(100 * float(value), digits)}%"


def interval(low: float | str, high: float | str) -> str:
    if low == "" or high == "":
        return "niedostępny"
    return f"{pct(low)}–{pct(high)}"


def pp_interval(low: float, high: float) -> str:
    return f"{number(100 * low, 1)}–{number(100 * high, 1)} p.p."


def kappa_interval(low: float, high: float) -> str:
    return f"{number(low, 3)}–{number(high, 3)}"


def status(value: str) -> str:
    return {
        "confirmed": "potwierdzona w badanym zakresie",
        "contradicted": "sprzeczna z obserwacją",
        "inconclusive": "nierozstrzygnięta",
        "not_testable": "brak podstaw do testu",
        "not_estimable": "nieoszacowalna",
    }.get(value, value or "nieustalona")


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "Brak kwalifikujących się wierszy.\n"
    def cell(value: str) -> str:
        return str(value).replace("|", "\\|").replace("\n", " ")
    out = ["| " + " | ".join(map(cell, headers)) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    out.extend("| " + " | ".join(map(cell, row)) + " |" for row in rows)
    return "\n".join(out) + "\n"


def row_index(rows: list[dict[str, str]], names: tuple[str, ...]) -> dict[tuple[str, ...], dict[str, str]]:
    result = {}
    for row in rows:
        key = tuple(row[name] for name in names)
        if key in result:
            raise ValueError(f"Duplicate table key: {key}")
        result[key] = row
    return result


def validate_inputs(root: Path, analysis_dir: Path, science_path: Path) -> dict:
    cases = read_csv(root / "data/cases_meta.csv")
    manifest = read_csv(root / "data/cases_manifest.csv")
    runs_path = root / "results/runs_final.csv"
    runs = read_csv(runs_path)
    patches = read_csv(root / "data/patched_map.csv")
    sok_population = read_csv(root / "data/sok_population.csv")
    kappa = read_json(root / "review/kappa_summary.json")
    operations = read_json(root / "results/operability/endpoints.json")
    science = read_json(science_path)
    hypotheses = yaml.safe_load((root / "hypotheses/hypotheses.yaml").read_text(encoding="utf-8"))
    if set(hypotheses["family_method"]) != set("ABCDEF"):
        raise ValueError("Frozen family-method matrix is incomplete")
    selected = read_csv(root / "review/independent_sample.csv")
    independent = read_csv(root / "review/independent_adjudication.csv")
    primary = read_csv(root / "review/adjudication_log.csv")
    keys = ("case_id", "tool", "mode", "version")
    ci = row_index(cases, ("case_id",))
    mi = row_index(manifest, ("case_id",))
    ri = row_index(runs, keys)
    pi = row_index(patches, ("case_id",))
    si = row_index(selected, keys)
    ii = row_index(independent, keys)
    pri = row_index(primary, keys)
    if not (set(ci) == set(mi) == set(pi)):
        raise ValueError("Case metadata, manifest and patch map disagree")
    if len(ri) != len(cases) * 6 * 2 * 2:
        raise ValueError("Final run ledger does not contain the expected case/tool/mode/version grid")
    if set(si) != set(ii) or not set(ii) <= set(pri):
        raise ValueError("Independent review sample is incomplete")
    run_hash = sha256(runs_path)
    science_hash = science.get("baseline", {}).get("runs_final_sha256")
    if science_hash != run_hash or science.get("P8", {}).get("finalization") != "joined_runs_final":
        raise ValueError("Scientific endpoints are stale relative to runs_final.csv")
    prediction = read_csv(analysis_dir / "prediction_endpoints.csv")
    if len(prediction) != 8 or {row["id"].split("_", 1)[0] for row in prediction} != {f"P{i}" for i in range(1, 9)}:
        raise ValueError("Prediction endpoint table lacks frozen P1–P8 rows")
    return {
        "cases": cases, "manifest": manifest, "runs": runs, "patches": patches, "sok_population": sok_population,
        "kappa": kappa, "ops": operations, "science": science, "hypotheses": hypotheses,
        "independent": independent, "primary": primary, "resolution": read_csv(root / "review/disagreement_resolution.csv"),
        "analysis": analysis_dir, "prediction": prediction,
        "runs_hash": run_hash, "science_hash": sha256(science_path),
    }


def verify_analysis(root: Path, analysis_dir: Path) -> None:
    """Recompute every published CSV with the frozen analyzer before reporting."""
    with tempfile.TemporaryDirectory(prefix="report-analysis-") as temporary:
        out = Path(temporary)
        env = os.environ.copy()
        env["MPLCONFIGDIR"] = str(out / "matplotlib")
        (out / "cache").mkdir()
        env["XDG_CACHE_HOME"] = str(out / "cache")
        subprocess.run(
            [sys.executable, str(root / "scripts/analyze.py"),
             "--cases", str(root / "data/cases_meta.csv"),
             "--runs", str(root / "results/runs_final.csv"),
             "--manifest", str(root / "data/cases_manifest.csv"),
             "--output-dir", str(out)],
            cwd=root, env=env, check=True, stdout=subprocess.DEVNULL,
        )
        current = sorted(analysis_dir.glob("*.csv"))
        generated = sorted(out.glob("*.csv"))
        if {p.name for p in current} != {p.name for p in generated}:
            raise ValueError("Phase 5 CSV inventory differs from regenerated analysis")
        for path in current:
            if path.read_bytes() != (out / path.name).read_bytes():
                raise ValueError(f"Stale Phase 5 table: {path.name}")


def render(inputs: dict) -> str:
    cases = inputs["cases"]
    manifest = inputs["manifest"]
    runs = inputs["runs"]
    kappa = inputs["kappa"]
    ops = inputs["ops"]
    science = inputs["science"]
    analysis = inputs["analysis"]
    direct = [r for r in runs if r["mode"] == "direct" and r["version"] == "vulnerable"]
    vulnerable = [r for r in runs if r["version"] == "vulnerable"]
    execution = {}
    for mode in ("direct", "original"):
        records = [r for r in vulnerable if r["mode"] == mode]
        count = Counter(r["completeness"] for r in records)
        run_ids = {r["run_id"] for r in records if r["run_id"]}
        if len(run_ids) != 1:
            raise ValueError(f"Canonical {mode} run ID is not unique")
        execution[mode] = [mode, next(iter(run_ids)),
                           str(len({r["case_id"] for r in records if r["completeness"] != "unavailable"})),
                           str(count["recorded_output"]), str(count["shared_compile_short_circuit"]),
                           str(count["unavailable"])]
    short_cases = {r["case_id"] for r in vulnerable if r["completeness"] == "shared_compile_short_circuit"}
    source_heads = {r["git_head"] for r in vulnerable if r["git_head"] != "unknown"}
    images = {r["image_digest"] for r in vulnerable if r["image_digest"] != "unknown"}
    if len(source_heads) != 1 or len(images) != 1:
        raise ValueError("Canonical vulnerable runs lack a single source and image identity")
    source_counts = Counter(r["source"] for r in cases)
    dsl_counts = Counter(r["dsl"].lower() for r in cases)
    scopes = Counter(r["original_input_scope"] for r in manifest)
    layers = Counter(r["layer"] or "UNVERIFIED" for r in cases)
    families = Counter(r["family"] or "UNVERIFIED" for r in cases)
    project_count = len({r["project"] for r in cases})
    patch_candidates = sum(r["patched_available"] == "yes" for r in inputs["patches"])
    validated_patches = sum(r.get("patched_control_validated", "").lower() == "yes" for r in cases)
    outcomes = Counter(r["adjudicated_outcome"] or "unresolved" for r in vulnerable)
    direct_positive_cases = {r["case_id"] for r in direct if r["adjudicated_outcome"] == "detected_strict"}
    direct_loose_cases = {r["case_id"] for r in direct if r["adjudicated_outcome"] in {"detected_strict", "detected_loose"}}
    source_rows = []
    for source in sorted(source_counts):
        ids = {c["case_id"] for c in cases if c["source"] == source}
        source_rows.append([source, str(len(ids)), str(len(ids & direct_positive_cases)), str(len(ids & direct_loose_cases))])
    kappa_table = []
    for dimension, label in (("family", "rodzina"), ("sok_category", "kategoria SoK"), ("layer", "warstwa")):
        for stratum, scope in (("all_cases", "wszystkie, także wspólne UNVERIFIED"),
                               ("mutually_classifiable", "obie oceny klasyfikowalne")):
            item = kappa[stratum][dimension]
            kappa_table.append([label, scope, str(item["n"]), number(item["kappa"], 3),
                                kappa_interval(*item["bootstrap_percentile_95_ci"])])
    pr = row_index(inputs["primary"], ("case_id", "tool", "mode", "version"))
    resolution = row_index(inputs["resolution"], ("case_id", "tool", "mode", "version"))
    pair = []
    for p in inputs["independent"]:
        key = tuple(p[k] for k in ("case_id", "tool", "mode", "version"))
        current = pr[key]["decision"] or "unresolved"
        original = resolution[key]["primary_decision"] if key in resolution else current
        if key in resolution and resolution[key]["final_decision"] != current:
            raise ValueError(f"Reconciliation log differs from final review: {key}")
        pair.append((p["adjudicated_outcome"] or "unresolved", original))
    agreed = sum(a == b for a, b in pair)
    review_count = len(pair)
    phase5 = {name: read_csv(analysis / f"{name}.csv") for name in (
        "family_method", "family_tool", "failures", "paired_summary", "patched",
        "gaps", "corpus", "representativeness", "sok_extrapolation",
        "prediction_endpoints", "prediction_contradictions", "set_cover",
        "failure_taxonomy", "detection_signatures", "sok_gap_by_family",
    )}
    def analysis_rows(name: str) -> list[list[str]]:
        source = phase5[name]
        strict = [r for r in source if r["view"] == "direct" and r["split"] == "all" and r["definition"] == "strict"]
        loose = row_index([r for r in source if r["view"] == "direct" and r["split"] == "all" and r["definition"] == "loose"], ("family", "method") if name == "family_method" else ("family", "tool"))
        table = []
        for row in strict:
            key = (row["family"], row["method"]) if name == "family_method" else (row["family"], row["tool"])
            lr = loose[key]
            label = row["method"] if name == "family_method" else row["tool"]
            table.append([row["family"], label, row["cases"], row["positive"], lr["positive"],
                          f"{pct(row['effective_recall'])} [{interval(row['effective_ci_low'], row['effective_ci_high'])}]",
                          f"{pct(lr['effective_recall'])} [{interval(lr['effective_ci_low'], lr['effective_ci_high'])}]",
                          f"{pct(row['conditional_recall'])} [{interval(row['conditional_ci_low'], row['conditional_ci_high'])}]" if row["conditional_recall"] else "niedostępny",
                          row["in_scope_missed"], row["out_of_scope_by_design"],
                          row["tool_failure"], row["unresolved"]])
        return table
    method_table = analysis_rows("family_method")
    tool_table = analysis_rows("family_tool")
    strict_methods = row_index(
        [r for r in phase5["family_method"] if r["view"] == "direct" and r["split"] == "all" and r["definition"] == "strict"],
        ("family", "method"),
    )
    loose_methods = row_index(
        [r for r in phase5["family_method"] if r["view"] == "direct" and r["split"] == "all" and r["definition"] == "loose"],
        ("family", "method"),
    )
    synthesis = []
    for family, methods in inputs["hypotheses"]["family_method"].items():
        for method, claim in methods.items():
            key = (family, method)
            row = strict_methods.get(key)
            loose = loose_methods.get(key)
            theoretical = {"covered": "pełny proxy", "partial": "częściowy proxy",
                           "not_covered": "brak zidentyfikowanego proxy"}[claim["coverage"]]
            synthesis.append([family, method, theoretical,
                              row["cases"] if row else "0", row["positive"] if row else "—",
                              loose["positive"] if loose else "—", row["unresolved"] if row else "—"] )
    high_confidence = [r for r in phase5["family_method"] if r["view"] == "direct" and r["split"] == "confidence"
                       and r["split_value"] == "high" and r["definition"] == "strict"]
    high_table = [[r["family"], r["method"], r["cases"], r["positive"],
                   f"{pct(r['effective_recall'])} [{interval(r['effective_ci_low'], r['effective_ci_high'])}]",
                   r["unresolved"]] for r in high_confidence]
    failure_rows = sorted(
        [[r["tool"], r["failure_type"], r["count"]] for r in phase5["failures"] if r["raw_outcome"] == "tool_failure"],
        key=lambda r: (r[0], r[1]),
    )
    failure_mode_family = Counter()
    failure_type = Counter()
    for item in phase5["failure_taxonomy"]:
        count = int(item["run_cells"])
        failure_mode_family[(item["mode"], item["family"])] += count
        failure_type[item["failure_type"]] += count
    failure_mode_rows = [[mode, family, str(count)] for (mode, family), count in sorted(failure_mode_family.items())]
    failure_type_rows = [[name, str(count)] for name, count in sorted(failure_type.items())]
    prediction_rows = []
    for row in phase5["prediction_endpoints"]:
        key = row["id"].split("_", 1)[0]
        if key in {"P1", "P2"}:
            item = science[key]
            reason = (f"zakwalifikowane={item['eligible_run_cells']}; wspierające={item['eligible_outcomes'].get('confirmed', 0)}; "
                      f"nierozstrzygnięte={item['eligible_outcomes'].get('inconclusive', 0)}; "
                      f"możliwe sprzeczne={item['contrary_count_bounds_on_eligible'][0]}–{item['contrary_count_bounds_on_eligible'][1]}")
        elif key == "P3":
            a, b = science["P3a"], science["P3b"]
            reason = (f"werdykt braku rozwiązania: {a['eligible_run_cells']} kwalifikowanych, "
                      f"{a['eligible_outcomes'].get('confirmed', 0)} wspierających; "
                      f"odrzucenie świadka: {b['eligible_run_cells']} kwalifikowanych, "
                      f"{b['eligible_outcomes'].get('confirmed', 0)} wspierających; pozostałe nierozstrzygnięte")
        elif key == "P4":
            reason = f"kwalifikowane zewnętrzne obowiązki={science['P4']['eligible_run_cells']}"
        elif key == "P5":
            item = ops["P5"]
            reason = (f"zgodne diagnostyki={item['diagnostics']['compliant']}/{item['diagnostics']['denominator']}; "
                      f"przebiegi tylko z uwagami={item['notes_only_status']['compliant']}/{item['notes_only_status']['denominator']}")
        elif key in {"P6", "P7"}:
            item = ops[key]
            low, high = item["original_minus_direct_numerator_bounds"]
            reason = f"sparowane próby={item['common_denominator']}; różnica original−direct={low}–{high}"
        else:
            item = science["P8"]
            pooled = item["strict"]["joint_attempts"]["pooled"]
            low, high = pooled["original_minus_direct_count_bounds"]
            reason = (f"sparowane próby={item['joint_attempt_pairs']}; strict direct={pooled['direct']['positive']}; "
                      f"strict original={pooled['original']['positive']}; różnica od {low} do {high}")
        prediction_rows.append([key, status(row["status"]), reason,
                                f"[{row['evidence_path']}]({row['evidence_path']})" if row["evidence_path"] else "—"])
    contradictions = phase5["prediction_contradictions"]
    strict_sok = next((r for r in phase5["sok_extrapolation"] if r["definition"] == "strict" and r["confidence"] == "all"), None)
    if strict_sok is None:
        raise ValueError("Missing strict/all SoK sensitivity scenario")
    if strict_sok["status"] != "exploratory_scenario_not_population_estimate":
        raise ValueError("SoK scenario lacks explicit exploratory qualification")
    if int(strict_sok["crosswalk_mapped"]) + int(strict_sok["crosswalk_unverified"]) != int(strict_sok["population_count"]):
        raise ValueError("SoK crosswalk does not cover its reference population")
    f_sok = next((r for r in phase5["sok_gap_by_family"] if r["definition"] == "strict"
                  and r["confidence"] == "all" and r["family"] == "F"), None)
    if f_sok is None or int(f_sok["sok_cases"]) != int(strict_sok["assumption_only_cases"]) or int(f_sok["benchmark_cases"]) != 0 or f_sok["missed_wilson_low"] or f_sok["missed_wilson_high"]:
        raise ValueError("SoK F assumption-only stratum must have no empirical rate or Wilson interval")
    sok_scenario = (
        f"W scenariuszu eksploracyjnym dla wszystkich etykiet przedział przypisań niewykrytych wynosi "
        f"{interval(strict_sok['point_lower'], strict_sok['point_upper'])}; obwiednia niepewności Wilsona "
        f"{interval(strict_sok['sensitivity_lower'], strict_sok['sensitivity_upper'])}. "
        f"Jest to analiza założeń, **nie estymator częstości w populacji**. "
        f"Z {strict_sok['population_count']} ustaleń SoK mapowanie obejmuje {strict_sok['crosswalk_mapped']}, "
        f"a {strict_sok['crosswalk_unverified']} pozostaje bez przypisania. "
        f"Wkład {strict_sok['assumption_only_cases']}/{strict_sok['population_count']} z warstwy backendowej F jest wyłącznie założeniem o zakresie skonfigurowanych narzędzi: "
        "korpus nie ma przykładu F, zatem nie ma empirycznej stopy ani przedziału Wilsona dla F. "
        "Założenia: rozłączne mapowanie kategorii SoK, przeniesienie odsetków przypadków direct wewnątrz rodzin, "
        "brak skonfigurowanego proxy dla F zgodnie z zamrożoną macierzą oraz skrajne warianty dla kategorii bez przypisania. "
        "Obwiednia Wilsona nie obejmuje błędu doboru i nie jest wspólnym przedziałem ufności. "
        f"[Obliczenia](results/phase5/sok_extrapolation.csv), "
        f"[mapowanie](results/phase5/sok_gap_by_family.csv)."
    )
    sok_circom = next((r for r in phase5["representativeness"]
                       if r["population"].lower().startswith("sok") and r["category"].lower() == "circom"), None)
    if sok_circom is None:
        raise ValueError("SoK Circom reference stratum is missing")
    sok_author_row = next((r for r in inputs["sok_population"]
                           if r["dimension"] == "circuit_framework" and r["source_category"].lower() == "circom"), None)
    sok_layer_row = next((r for r in inputs["sok_population"]
                          if r["dimension"] == "layer" and r["layer"] == "Circuit"), None)
    if not sok_author_row or not sok_layer_row or sok_author_row["count"] != sok_circom["count"] or sok_layer_row["count"] != sok_circom["denominator"]:
        raise ValueError("SoK author dataset and printed layer count disagree with analysis")
    cover = ", ".join(f"{r['tool']} (+{r['newly_covered']})" for r in phase5["set_cover"]) or "brak potwierdzonego pokrycia"
    gaps = Counter(r["status"] for r in phase5["gaps"])
    chosen_cases = [
        ("zksecurity_missing_boolean_constraints_in_the_merkle_tree_path_leads_to_an_attacker_being_able_to_craft_a_fake_merkle_proof_for_an_arbitrary_leaf", "Self: fałszywy dowód Merkle"),
        ("zellic-dkim-nine-digit-timestamp", "Zellic: znacznik czasu DKIM"),
        ("openzeppelin_non_determinism_of_some_inputs", "OpenZeppelin: odzyskiwanie konta SSO"),
        ("veridise_creditnoteproofs_can_be_stolen", "Arianee: przejęcie dowodu kredytu"),
    ]
    case_labels = {r["case_id"]: r["family"] for r in cases}
    authored_labeled = sum(r["label_source"] == "authored_case" for r in cases)
    authored_note = (
        f"{authored_labeled} etykiet oparto tylko na opisie lub kodzie własnego przypadku. "
        if authored_labeled else
        "Nie ma końcowych etykiet o `label_source=authored_case`; to nie dowodzi niezależności przypadków dodanych ręcznie. "
    )
    case_table = [[f"[{title}](docs/case_studies/{case_id}.md)", case_labels[case_id]]
                  for case_id, title in chosen_cases]
    p6 = ops["P6"]
    p7 = ops["P7"]
    p8 = science["P8"]
    oracle = science["P3_documented_oracles"]
    rater_count = sum((ROOT / f"labels/rater_{name}_labels.csv").is_file() for name in ("a", "b"))
    if rater_count != 2:
        raise ValueError("Two sealed rater files are required")
    p8strict = p8["strict"]["joint_attempts"]["pooled"]
    def q(section: dict) -> str:
        return (
            f"{section['direct']['positive']}–{section['direct']['numerator_bounds'][1]} direct oraz "
            f"{section['original']['positive']}–{section['original']['numerator_bounds'][1]} original"
        )
    p8bounds = p8strict["original_minus_direct_count_bounds"]
    initial = [
        "# Luka detekcji podatności w obwodach ZK dla systemów blockchain",
        "",
        "## Streszczenie",
        "",
        f"Zbadano {len(cases)} przypadków ({source_counts['zkbugs']} z przypiętego zbioru zkbugs i {source_counts['manual']} dodanych w korpusie) oraz {len(vulnerable)} skonfigurowane jednostki case–narzędzie–tryb wersji podatnej. "
        f"W trybie direct potwierdzono przypisanie ścisłe w {len(direct_positive_cases)} przypadkach, a na progu szerokim w {len(direct_loose_cases)}. "
        "Pozostałe przypadki obejmują awarie, wyniki niejednoznaczne, obserwacje poza własnością narzędzia i niesprawdzone obowiązki; brak potwierdzonej detekcji nie jest dowodem niewykrywalności.",
        "",
        "## Metodologia i pochodzenie",
        "",
        f"Wszystkie {len(cases)} przypadków używa DSL Circom ({dsl_counts['circom']} wskazań). Źródła i rewizje utrwala [manifest](data/cases_manifest.csv), a [metadane](data/cases_meta.csv) zachowują dowód pochodzenia i poziom pewności. "
        f"W original występuje {scopes['full_project']} domknięć zależności projektu, {scopes['local_wrapper']} lokalnych wrapperów i {scopes['unavailable']} wejście niedostępne. "
        "Tylko pierwszy zakres wchodzi do porównań direct–original; nazwa original nie oznacza poprawionej wersji. "
        f"Kandydat na commit poprawki zapisano dla {patch_candidates} przypadków, lecz liczba zweryfikowanych kontroli poprawionych wynosi {validated_patches}.",
        "",
        f"Oba kanoniczne przebiegi wskazują źródłowy commit `{next(iter(source_heads))}` oraz lokalny identyfikator obrazu `{next(iter(images))}`. "
        f"W original {len(short_cases)} cele zatrzymały się na wspólnej kompilacji, zanim wywołano dalsze narzędzia; wpisy te są awariami przygotowania, nie wynikami negatywnymi. "
        "[Rejestr](results/runs_final.csv), [środowisko](docs/05_environment.md).",
        "",
        md_table(["Tryb", "Run ID", "Cele dostępne", "Wyniki narzędzi", "Skrócone przez kompilację", "Niedostępne"],
                 [execution["direct"], execution["original"]]).rstrip(),
        "",
        f"Przypadki pochodzą z {project_count} zapisanych projektów. Podział warstw i rodzin zachowuje etykiety niezweryfikowane; nie jest rozkładem populacji.",
        "",
        md_table(["Warstwa", "Przypadki"], [[name, str(count)] for name, count in sorted(layers.items())]).rstrip(),
        "",
        md_table(["Rodzina", "Przypadki"], [[name, str(count)] for name, count in sorted(families.items())]).rstrip(),
        "",
        md_table(["Źródło", "Przypadki", "Przypadki TP-strict direct", "Przypadki TP-loose direct"], source_rows).rstrip(),
        "",
        f"{rater_count} agentów oznaczało przypadki w rzadkich worktree bez zmaterializowanych wyników narzędzi. Ostatecznie sklasyfikowano {kappa['review_counts']['final_classified']}, a {kappa['review_counts']['final_unverified']} pozostawiono jako `UNVERIFIED` z przyczyną. "
        "Zgodność jest miarą zgodności agentów, nie niezależnej walidacji ludzkiej. Wspólne abstencje podnoszą współczynnik liczony na wszystkich przypadkach. "
        "[Protokół i ograniczenia](docs/label_adjudication.md).",
        "",
        md_table(["Wymiar", "Zakres", "n", "κ", "bootstrap 95% CI"], kappa_table).rstrip(),
        "",
        f"Próba niezależnej oceny obejmowała {review_count} losowo wybrane wiersze z kolejki oceny; pierwotne i niezależne decyzje zgodziły się dla {agreed} ({pct(agreed/review_count)}). "
        "Rozbieżności oceniono odrębnie, zachowując obie wersje i [rejestr rozstrzygnięć](review/disagreement_resolution.csv). "
        "To również porównanie agentów, a nie ocena człowieka. "
        "[Próba](review/independent_sample.csv), [decyzje](review/independent_adjudication.csv).",
        "",
        "Przed analizą zamrożono [macierz własności i hipotez](hypotheses/hypotheses.yaml) tagiem `hypotheses-frozen`; bramka sprawdza jego przodka i identyczność pliku. "
        f"{len({r['tool'] for r in direct})} adapterów mierzy własności zastępcze: diagnostyki źródła, jednoznaczność wyjść względem wejść lub zgodność śladu z ograniczeniami. "
        "Takie własności nie obejmują automatycznie polityki biznesowej, powiązania dowodu z transakcją ani bezpieczeństwa backendu. "
        "[Własności i źródła](docs/03_tool_properties.md), [kryteria przypisania](docs/04_detection_criteria.md).",
        "",
        "W [rejestrze](results/runs_final.csv) `raw_outcome` zachowuje komunikat wykonania, a `adjudicated_outcome` określa przypisanie do głównej wady. "
        "TP-strict wymaga wskazania przyczyny lub naruszenia w badanym interfejsie; próg TP-loose obejmuje relewantny, lecz niepełny proxy. "
        "`tool_failure`, `not_run` i puste decyzje pozostają odrębnymi stanami. W operacyjnym recall niepotwierdzone przypisania i awarie pozostają w mianowniku; recall warunkowy wyklucza awarie, lecz nadal nie dowodzi, że nierozstrzygnięty wynik jest negatywny. Przedziały Wilsona opisują niepewność proporcji przy zadanym mianowniku; granice identyfikacyjne dla nierozstrzygniętych stanów mają inne znaczenie.",
        "",
        "## Wyniki wykonywania i przypisania",
        "",
        f"W {len(vulnerable)} komórkach wersji podatnej rejestr zapisuje: " + ", ".join(f"{key or 'unresolved'}={count}" for key,count in sorted(outcomes.items())) + ". "
        f"Pozostałe {len(runs)-len(vulnerable)} wiersze dotyczą planowanych konfiguracji poprawionych; bez zweryfikowanej kontroli nie dostarczają stopy fałszywych alarmów. "
        "Szczegóły awarii w podziale na tryb, rodzinę, narzędzie i typ znajdują się w [tabeli](results/phase5/failure_taxonomy.csv).",
        "",
        md_table(["Narzędzie", "Typ awarii", "Komórki"], failure_rows).rstrip(),
        "",
        "Podział awarii według trybu i rodziny obejmuje także `UNVERIFIED`; rodzina oznacza etykietę przypadku, nie przyczynę awarii.",
        "",
        md_table(["Tryb", "Rodzina", "Awarie"], failure_mode_rows).rstrip(),
        "",
        md_table(["Typ awarii", "Komórki"], failure_type_rows).rstrip(),
        "",
        "### Rodziny × metody — direct",
        "",
        "Każda komórka rodzina–metoda liczy przypadek raz, także gdy metoda ma kilka narzędzi. Dla unii metod wykrycie wystarcza w jednym narzędziu, natomiast awarię metody zapisuje się tylko wtedy, gdy zawiodły wszystkie jej narzędzia; zero awarii metody nie oznacza zera awarii wywołań. `n` jest mianownikiem operacyjnym; recall warunkowy wyklucza awarie metody. "
        "Wartości dla `UNVERIFIED`, źródła i pewności etykiety, original oraz wszystkie granice identyfikacyjne są w [pełnej tabeli](results/phase5/family_method.csv).",
        "",
        md_table(["Rodz.", "Metoda", "n", "Strict", "Loose", "Strict eff. [95% CI]", "Loose eff. [95% CI]", "Strict war. [95% CI]", "In-scope missed", "Poza zakresem", "Awarie", "Nierozstrz."], method_table).rstrip(),
        "",
        "### Wrażliwość na pewność etykiety",
        "",
        f"Po ograniczeniu do etykiet o wysokiej pewności w przekrojach rodzina–metoda pozostaje {sum(c['label_confidence'] == 'high' for c in cases)} przypadków w całym korpusie. "
        "Ta analiza nie zastępuje mianownika wszystkich przypadków; niezweryfikowane rodziny pozostają w rozliczeniu korpusu, lecz nie mają wiersza stopy rodzinnej. "
        "[Wszystkie przekroje pewności i źródła](results/phase5/family_method.csv).",
        "",
        md_table(["Rodz.", "Metoda", "n wysokiej pewności", "Strict", "Strict eff. [95% CI]", "Nierozstrz."], high_table).rstrip(),
        "",
        "### Rodziny × narzędzia — direct",
        "",
        "Narzędzia w tej samej metodzie i dwa tryby tego samego przypadku nie są niezależnymi replikami. Pełne przekroje, w tym wrażliwość na pewność etykiety, są w [tabeli](results/phase5/family_tool.csv).",
        "",
        md_table(["Rodz.", "Narzędzie", "n", "Strict", "Loose", "Strict eff. [95% CI]", "Loose eff. [95% CI]", "Strict war. [95% CI]", "In-scope missed", "Poza zakresem", "Awarie", "Nierozstrz."], tool_table).rstrip(),
        "",
        "![Mapa potwierdzonych przypisań strict według rodziny i narzędzia](figures/phase5/family_tool_strict.png)",
        "",
        "*Wykres przypisań strict w direct. Zero oznacza brak potwierdzonego przypisania w tej komórce i może obejmować awarie oraz nierozstrzygnięte wyniki; nie dowodzi przeoczenia.* [PDF](figures/phase5/family_tool_strict.pdf).",
        "",
        "### Direct i original",
        "",
        f"Na {p6['common_denominator']} wspólnie podjętych parach pełnego projektu P6 notuje awarie przygotowania/kompilacji: {q(p6)}; różnica original minus direct ma granice {pp_interval(*p6['original_minus_direct_proportion_bounds'])} "
        f"Dla {p7['common_denominator']} par symbolicznych z potwierdzonym wejściem do analizy P7 notuje timeout lub jawnie nierozstrzygalny werdykt: {q(p7)}; różnica {pp_interval(*p7['original_minus_direct_proportion_bounds'])} "
        "Są to zakresy dla nieznanych etapów, a nie przedziały ufności. "
        f"P8 ocenia {p8['joint_attempt_pairs']} par podjętych w obu trybach: strict {p8strict['direct']['positive']} direct i {p8strict['original']['positive']} original, "
        f"a granica różnicy original minus direct wynosi od {p8bounds[0]} do {p8bounds[1]} par; wniosek: {status(p8['status'])}. "
        "Różnica przypisania może wynikać z zakresu wejścia, dostępności narzędzia i źródeł, nie wyłącznie ze skali projektu. "
        "[Etapy wykonania](results/operability/endpoints.json), [przypisanie](results/scientific/endpoints.json), [pełne pary](results/phase5/paired.csv).",
        "",
        "### Kontrole poprawione, komplementarność i luka",
        "",
        f"Mapa wskazuje {patch_candidates} kandydatów na poprawkę, lecz sprawdzonych kontroli jest {validated_patches}; "
        f"[tabela uruchomionych kontroli](results/phase5/patched.csv) ma {len(phase5['patched'])} wierszy. "
        "Nie wyznaczono miarodajnej stopy fałszywych alarmów. Kandydatów nie utożsamiono z naprawionym obwodem. "
        "[Mapa poprawek](data/patched_map.csv).",
        "",
        f"Zachłanny zestaw narzędzi pokrywający obecnie potwierdzone w direct przypadki strict: {cover}. "
        f"W [rejestrze pozostałych przypadków](results/phase5/gaps.csv) widnieje {len(phase5['gaps'])} bez potwierdzonego strict, "
        f"w tym {gaps['unresolved']} z nierozstrzygniętym wynikiem i {gaps['no_strict_detection']} bez przypisanego strict po dostępnej ocenie. "
        "To lista luk obserwacyjnych, nie dowód, że danej wady żadna metoda nie może wykryć. "
        "[Komplementarność](results/phase5/complementarity.csv), [sygnatury detekcji](results/phase5/detection_signatures.csv).",
        "",
        "![Sygnatury narzędzi z potwierdzonym przypisaniem strict](figures/phase5/detection_signatures.png)",
        "",
        "*Sygnatury dotyczą wyłącznie potwierdzonych przypisań strict w direct. Kategoria bez potwierdzenia obejmuje także awarie i wyniki nierozstrzygnięte; nie jest liczbą wykazanych przeoczeń.* [PDF](figures/phase5/detection_signatures.pdf).",
        "",
        "## Interpretacja luki według własności",
        "",
        "Macierz zamrożona przed analizą określa, czy dana metoda ma zidentyfikowaną własność zastępczą mogącą objąć rodzinę. "
        "Wynik obserwowany mówi wyłącznie, czy w badanym wejściu przypisano konkretny raport do głównej wady. "
        "Słowo „częściowy” nie jest prognozą liczbowej skuteczności, a brak przypisanego raportu nie dowodzi niemożliwości detekcji. "
        f"Dla {outcomes['out_of_scope_by_design']} komórek oceniono brak odpowiedniej własności w danym interfejsie; "
        "są to decyzje dla konkretnych wejść, nie dowód dla całej rodziny. "
        "Rodzina F ma w zamrożonej macierzy brak zidentyfikowanego proxy we wszystkich skonfigurowanych metodach, "
        "ale korpus nie dostarcza sklasyfikowanego przypadku F. Nie da się więc zmierzyć empirycznego recall tej rodziny. "
        "[Hipotezy](hypotheses/hypotheses.yaml), [kryteria](docs/04_detection_criteria.md).",
        "",
        md_table(["Rodz.", "Metoda", "Zakres teoretyczny", "n direct", "Strict", "Loose", "Nierozstrz."], synthesis).rstrip(),
        "",
        "## Weryfikacja hipotez zarejestrowanych przed analizą",
        "",
        f"Przegląd dokumentacji potwierdził jawny oracle odrzucenia wygenerowanego świadka dla {len(oracle['documented_generated_witness_rejection'])} z {oracle['adapters']} adapterów: {', '.join(oracle['documented_generated_witness_rejection'])}. "
        "To stwierdzenie o udokumentowanej funkcji, nie dowód jej przeniesienia na inny projekt. "
        f"Nominalny limit wywołania wynosił {science['baseline']['nominal_timeout_seconds']} s i nie stanowi gwarancji budżetu całego przebiegu. "
        "[Dowód](results/scientific/endpoints.json).",
        "",
        md_table(["Hipoteza", "Stan", "Uzasadnienie", "Dowód"], prediction_rows).rstrip(),
        "",
        f"Tabela jawnych kontrprzykładów zawiera {len(contradictions)} wierszy. Brak sprzeczności na udokumentowanym podzbiorze nie potwierdza twierdzenia uniwersalnego. "
        "[Kontrprzykłady](results/phase5/prediction_contradictions.csv).",
        "",
        "## Reprezentatywność i szacowanie luki",
        "",
        f"Korpus zawiera {len(cases)} przykładów Circom. W zbiorze danych udostępnionym przez autorów SoK Circom przypisano {sok_circom['count']} z {sok_circom['denominator']} ustaleń warstwy obwodu. "
        "Próba nie jest losowana z SoK; koncentracja na Circom i nadreprezentacja przypadków zkbugs ograniczają przenoszenie wyników. Daty ujawnienia są niekompletne, więc nie wyznaczono trendu czasowego. "
        f"[Tabela ram odniesienia](results/phase5/representativeness.csv), [zbiór autorów]({sok_author_row['citation_url']}), [SoK, tabela warstw]({sok_layer_row['citation_url']}).",
        "",
        sok_scenario,
        "",
        "## Studia przypadków",
        "",
        "Dobór ustalono przed oglądaniem wyników narzędzi. Każdy opis rozdziela ustalenie audytu, badany interfejs i zarejestrowaną detekcję. "
        "[Uzasadnienie wyboru](docs/case_studies/SELECTION.md).",
        "",
        md_table(["Przypadek", "Rodzina"], case_table).rstrip(),
        "",
        "## Zagrożenia dla trafności",
        "",
        f"Próba liczy {len(cases)} przypadków jednego DSL i nie zapewnia wnioskowania populacyjnego. "
        f"{kappa['review_counts']['final_unverified']} etykiet rodzin pozostaje `UNVERIFIED`. "
        + authored_note
        + "Raterzy i adjudykatorzy są agentami, a próbka ludzka nie została oceniona. "
        "Tryby direct i original nie oznaczają równoważności interfejsów; full_project to domknięcie zależności entrypointu, a nie cały kod projektu. "
        "Historyczny przebieg original był przerwany z przyczyn niezachowanych w obecnych logach; do analizy wybrano nową kompletną parę przebiegów. "
        "Obraz ma zapisany lokalny identyfikator, lecz część narzędzi i zależności nie była przypięta do niezmiennych rewizji, a centralne ziarno losowe jest nieznane. "
        "Nie przeprowadzono powtórzeń dających estymację wariancji fuzzingu. "
        "Rzadkie worktree były izolacją materializacji, nie twardą kontrolą dostępu: wspólny magazyn Git nadal zawierał starsze artefakty osiągalne przez polecenia niskiego poziomu. Incydenty ekspozycji opisano w odstępstwach. Dane surowe są lokalną, sprawdzoną sumami migawką poza Git; zdalny klon wymaga udostępnienia jej osobno. "
        "Poziomy strict/loose oraz wnioskowanie out_of_scope wymagają osądu i mogą być wrażliwe na zmianę kontekstu lub dokumentacji. "
        "[Środowisko](docs/05_environment.md), [decyzje](docs/DECISIONS.md), [odstępstwa](docs/DEVIATIONS.md).",
        "",
        "## Dalsze prace",
        "",
        "Kolejny etap powinien dodać wiersze dla narzędzi LLM i analiz ręcznych z tym samym dwustopniowym schematem, prowadząc osobną ślepą ocenę. "
        "Warto zbudować poprawione kontrole po weryfikacji commitów oraz odtworzyć eksperymenty ze znanymi ziarnami. "
        "Przenoszenie na inne DSL wymaga nowych korpusów i narzędzi, a wykrywanie wad integracyjnych wymaga jawnego modelu związku kontrakt–dowód i transakcyjnego zamiaru. "
        "[Schemat danych](docs/01_data_schema.md), [pakiet opcjonalnej kontroli ludzkiej](validation/README.md).",
        "",
        "## Odtwarzalność",
        "",
        "Wszystkie liczby w tym raporcie pochodzą z danych i skryptów w repozytorium. "
        "`make all RAW_SOURCE=/absolute/path/to/data/raw` najpierw sprawdza zamrożenie hipotez, potem integralność migawki, rejestry, punkty końcowe i tabele. "
        "Ten raport odtwarza `python3 scripts/detection_gap/generate_report.py --write`; `--check` porównuje gotowy tekst i ponownie generuje tabele fazy 5. "
        f"SHA-256 końcowego rejestru: `{inputs['runs_hash']}`; SHA-256 punktów końcowych: `{inputs['science_hash']}`. "
        "[Instrukcja](README.md), [weryfikacja](docs/VERIFICATION.md).",
        "",
    ]
    return "\n".join(initial)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis-dir", type=Path, default=DEFAULT_ANALYSIS)
    parser.add_argument("--scientific", type=Path, default=ROOT / "results/scientific/endpoints.json")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = ROOT
    analysis_dir = args.analysis_dir.resolve()
    science_path = args.scientific.resolve()
    inputs = validate_inputs(root, analysis_dir, science_path)
    if args.check:
        verify_analysis(root, analysis_dir)
    report = render(inputs)
    if args.write:
        args.output.write_text(report, encoding="utf-8")
        print(f"Wrote {args.output}")
    elif args.output.read_text(encoding="utf-8") != report:
        raise SystemExit("REPORT.md differs from generated inputs")
    else:
        print("Verified byte-identical REPORT.md and Phase 5 CSVs")


if __name__ == "__main__":
    main()
