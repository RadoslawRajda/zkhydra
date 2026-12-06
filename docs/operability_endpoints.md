# Frozen operational predictions P5–P7

P5 held for all 275 eligible uniform diagnostics and all eight notes-only runs. On the common pairs for P6 and P7, full-project originals had a higher frequency of each registered endpoint for every assignment of the unknown outcomes. These results describe the two archived runs under their nominal 600-second budget. The analysis uses no case-family labels, adjudications or focal-defect matches.

| Prediction | Observed population | Direct numerator and rate bounds | Full-project original numerator and rate bounds | Original minus direct |
| --- | ---: | --- | --- | --- |
| P6, documented preparation, compilation or dependency failure | 234 jointly attempted pairs | 19–24 of 234, 8.1–10.3% | 30–49 of 234, 12.8–20.9% | +2.6 to +12.8 percentage points |
| P7, documented analysis timeout or explicit indeterminate solver verdict | 117 symbolic pairs with evidence of analysis entry in both modes | 27–28 of 117, 23.1–23.9% | 39–50 of 117, 33.3–42.7% | +9.4 to +19.7 percentage points |

Each range starts with documented positives and ends with positives plus unknowns. For the difference, subtract the upper direct count from the lower original count, then the lower direct count from the upper original count. Both numerators share the displayed denominator. These are identification bounds on archived observations. They express no sampling uncertainty or causal effect. “Confirmed” below means that the recorded observations meet the corresponding directional or universal prediction within its defined population.

## P5 and the static diagnostic audit

The direct and original runs contain 91 attempted Circomspect parses across all input scopes. The one unavailable original has no attempt. The saved parser status was successful on 89 attempts and error on two. The successful parses comprise 65 with no uniform diagnostic and 24 with at least one.

1. All 275 uniform findings from successful parses carry a recognized rule in `metadata.code`, a nonempty file path and positive integer line and column. The audit matched each rule and location to its own occurrence in the native diagnostic text. There were zero contrary or uncorroborated findings.
2. Eight successful runs had at least one native diagnostic and only recognized notes. All eight produced uniform status `bugs_found`. Every uniform diagnostic on each of those runs had category `Warning (Other -- probably not a bug)`.

The first denominator counts emitted uniform findings. The second counts runs. Each raw rule is checked against the adapter's `CS_MAPPING`. A malformed uniform rule or missing location counts against the first claim. A structurally valid but uncorroborated location is recorded separately as unknown. No source location was adjudicated for relevance to a focal defect.

## P6 and P7 per tool

The table gives lower and upper numerators over the displayed common denominator. A single number denotes an exact count. The predictions concern pooled contrasts. CIVER and Circomspect spelling below follows the identifiers in the ledger.

| Tool | P6 pairs | P6 direct | P6 original | P7 pairs | P7 direct | P7 original |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| circomspect | 39 | 1 | 0 | — | — | — |
| circom_civer | 39 | 16–21 | 18–30 | 9 | 3 | 4 |
| conscs | 39 | 0 | 3 | 36 | 10–11 | 16–21 |
| ecneproject | 39 | 0 | 3 | 36 | 5 | 14–16 |
| picus | 39 | 0 | 3 | 36 | 9 | 5–9 |
| zkfuzz | 39 | 2 | 3–10 | — | — | — |

**Attempt and stage.** P6 includes 39 cases with paired full-project originals, six configured tools and both modes attempted. It excludes 36 case–tool pairs whose original was a local wrapper and six whose original was unavailable. An attempt includes the shared R1CS preparation stage when it is a prerequisite for the configured tool. The ledger records a shared compilation failure or timeout and an absent analyzer call separately. The nine affected original tool rows represent three shared target compilations across ConsCS, Ecne and Picus. Source tools on those same targets have their own process records. Source frontend failures require a failed native outcome or an error parse accompanied by an explicit parser, pragma, include or type error. An insufficiently staged source-process timeout or exit stays unknown. P6 has five direct and 19 original unknowns across 20 pairs.

**Analysis entry.** For a source-mode tool, dispatch alone leaves the stage open. CIVER requires a weak-safety check, component result or verification summary. A template-instance count followed by an outer timeout or a termination leaves entry unknown. For zkFuzz, a search verdict, generation or TCCT scan is analysis evidence. A trace-gathering banner alone leaves the phase of a subsequent termination open. For an artifact consumer, an executed analyzer-only command that received the R1CS after successful shared compilation establishes entry into the outer analysis phase. This includes the analyzer's own startup and R1CS loading. A completed solver iteration is a narrower event which these commands alone cannot establish. The ledger marks rows whose sole entry evidence is the dedicated analyzer process.

Of 156 full-project symbolic pairs, P7 excludes 27 with definite non-entry on at least one side and another 12 whose remaining entry evidence is unknown. One of the 27 also has an unknown opposite side, giving 13 symbolic pairs with an unknown stage anywhere. The 117 eligible pairs retain every unknown verdict.

**Reasons within the P7 denominator.** Direct runs had 19 documented outer analysis timeouts, three CIVER component timeouts, three ConsCS `NOT SURE` verdicts and two Picus cannot-determine verdicts. Originals had 35 documented outer analysis timeouts and four CIVER component timeouts. On each side a pair contributes at most one positive, even if several reasons occur. Ecne's potential-unsoundness result alone occurred eight times on the direct side and once on the original side, and contributes zero to this composite. One direct and 11 original analyses lack a qualifying or definite final verdict. A bare process kill, cancellation, missing verdict or elapsed time supplies no diagnosis of memory or solver-budget exhaustion. Explicit indeterminacy establishes only the composite event.

## Regeneration and result contract

After hydrating the immutable raw snapshot, run the following from the repository root.

```sh
make prereg-check
python3 scripts/detection_gap/operability_endpoints.py
python3 -m pytest -q tests/detection_gap/test_operability_endpoints.py
```

The program verifies both summary run identities, nominal budgets and configured tools, and checks attempted normalized rows against the targets in the summaries. `--raw-root` accepts a read-only external snapshot's `output` directory. Evidence paths remain repository-relative under `data/raw/output` for portability. `--runs` and `--output-dir` override the normalized input and derived output locations.

- `results/operability/paired_ledger.csv` contains one row per full-project case and configured tool. Each side gives native outcome, shared compile status, analyzer invocation, process status and exit code, stage evidence, per-tool outer deadline recorded in the run log when present, timeout reasons, P6/P7 flags and archived paths. A blank artifact path means the artifact is absent. The inclusion fields determine the common P6 and P7 populations. Shared compile short circuits retain the target and compile log. Each path refers to the same mode, target and tool as the indicated observation.
- `results/operability/static_audit.csv` contains one row per attempted Circomspect run, including unsuccessful parses, with native and uniform statuses, eligibility, counts, zero-based indices for any invalid or uncorroborated uniform diagnostics, and evidence paths.
- `results/operability/endpoints.json` supplies the final P1–P8 table with the top-level `P5`, `P6` and `P7` records. Read each record's `status`. For P5, use the two separate clause denominators. For P6/P7, use `common_denominator`, the two sides' `numerator_bounds` and `proportion_bounds`, and `original_minus_direct_proportion_bounds`. `by_tool` retains operational counts, exclusions and the reasons for P7. The JSON uses `untested` for a zero denominator. Local wrappers and unavailable originals are counted separately under `scope_exclusions`.

The launcher's nominal per-command budget and a component's own timeout are different observations. The recorded environment does not establish a single end-to-end deadline. Input context, interface and component obligations can change between the paired entrypoints. These endpoints concern tool operation and diagnostic formatting. They provide no estimate of focal-defect recall. [Frozen predictions](../hypotheses/hypotheses.yaml) · [Run environment](05_environment.md)
