# Thesis progress

## 2026-12-06 — SoK assumption-column correction

The F row has no empirical benchmark observations. Its Wilson fields are now blank, while its 23 SoK cases remain an explicitly named scope assumption in the scenario. The weighted numeric results are unchanged. The full raw replay and focused tests passed in this child branch; the frozen hypotheses, raw evidence and review decisions remain untouched.

## 2026-12-06 — Phase 5 endpoint and gap integration

The analysis branch joins all eight frozen predictions to their evidence-specific endpoint JSON, rejects scientific outputs built from a different final-run SHA-256, and lists explicit contradictions. The SoK comparison uses a disjoint 141-finding partition, 120 mapped and 21 unmapped; its weighted ranges are exploratory transport scenarios, not real-world detection estimates. Focused tests pass. Final counts and the P8 narrative must be regenerated after independent run adjudication is reconciled; no frozen hypothesis, case label, or raw artifact was changed.

After the independent 83-row review and six decision changes were merged, the final-run table was replayed at SHA-256 `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`. P8 remains inconclusive on 234 attempted full-project pairs. The analysis now emits 18 tables, including explicit family status counts, failure taxonomy and strict tool signatures, plus four deterministic PNG/PDF figures in `figures/phase5`. `make all` and `reproduce.py --verify-only` passed with the full immutable snapshot. The final generated artifacts are staged for integration review.

## Phase status

- Phase 0: integration branch and audit environment bootstrapped; prior audit and normalization history imported. Case manifest has 46 records and no vulnerability labels.
- Phase 1: normalized 1,104 keys with explicit completeness and not-run reasons, independent grid/provenance validation, and real-output parser tests. The selected original accounts for 258 recorded outputs, 12 shared-compile short-circuits and six unavailable inputs; the central baseline seed is unknown, while per-execution zkFuzz seeds are recovered where recorded.
- Phase 2: the blind rating and case-label adjudication are complete for the 46 cases. The optional human-validation pack is prepared. [Case-label adjudication and inter-rater agreement](label_adjudication.md)
- Phase 3: reviewed hypotheses are frozen at the `hypotheses-frozen` tag on integration commit `6fb039c2ebc30a3bdb5421514c5604719c71067a`. The preregistration gate checks ancestry and frozen bytes.
- Phase 4: detection criteria and proposal mechanics are merged. Final case metadata is committed. Run adjudication remains pending.
- Phase 5: the pipeline accepts the committed case metadata and the 46-case source split, keeps unverified labels in the corpus accounting, and uses explicit patched-control validation. Tests exercise the committed schema with synthetic run outcomes and generate pipeline tables only with synthetic labels and outcomes. Actual analysis awaits `results/runs_final.csv`. Phases 6–7 remain pending.

## References and decisions

- Corpus base: `feat/blockchain-corpus` at `2c632bd2075f5da0add93a98044295eadf9816ee`; the requested `blockchain-corpus` name refers to this existing branch.
- Integration: `thesis/detection-gap-analysis`, initially based on that exact commit. Audit child: `analysis/repo-audit-and-environment`.
- Prior work imported with a merge from `research/detection-gap-normalization` at `0893c25ea0c41a33332db4bbe100959551b4ff11`; independent blind labels remain on `research/detection-gap-blind-labels-clean` at `00a038993da586e04e858d2c2fb26d78c8a437cf` and have not been merged.
- Raw data: primary `data/raw` is a read-only snapshot with `SHA256SUMS`; audit worktree holds a read-only APFS clone. Neither snapshot is tracked in Git. Case scope follows manifest availability and original entrypoint; patch availability is a documented candidate reference, not a validated patched control.
- Tracked results contain `results/runs.csv`; the audit worktree has no other results files or figures. This filename inventory does not establish that aggregates are absent elsewhere in external or ignored data.

## Open risks and next actions

- Preserve the `hypotheses-frozen` tag and preregistration gate; see `scripts/PREREGISTRATION.md` for reserved output paths and enforcement limits.
- Verify raw checksums and normalization provenance; preserve run failures as data. The legacy interruption cause is unknown because its logs are absent, while the newer complete run removes the need to rerun missing legacy units.
- Complete run adjudication, analysis, reporting and verification.
- No push has been attempted. Keep the primary dirty worktree, corpus and base branches unchanged.

## Preregistration gate verification

- Focused tests use temporary synthetic Git repositories only, covering clean pretag states, reserved artifacts (including ignored/index-only paths), tag ancestry, lightweight/annotated tags, and changed/missing hypotheses in working tree, index and HEAD.
- The gate reads artifact names, not artifact contents. No class aggregates were computed or opened; downstream analysis and `make all` were not run while implementing the gate.

## 2026-12-06 — Optional blind validation pack

Prepared an optional, nonblocking independent human-review pack: 15 unique IDs (eight manifest manual cases and seven zkbugs cases), fixed seed 20261206, reproducible sampling script, and English instructions preserving blind source access. No labels or outcomes were read or produced; no class aggregates were computed. The reviewer may complete this after the main study. Verification checks the committed selection against the seeded design and source split; this records pack preparation only, not completion of human validation.

## 2026-12-06 — Primary detection review and final run join

Reviewed all 331 pending keys against the frozen criteria. There are 173 resolved semantic rows and 158 unresolved rows. Of the latter, 124 belong to the 17 cases with an unverified focal obligation. The other 34 retain case-specific evidence limitations. All 773 mechanical outcomes carry through from the preliminary ledger. The primary review records 5 strict matches, 3 additional loose matches, 160 out-of-scope decisions and 5 bounded in-scope misses. The full grid also contains 215 tool failures and 558 unattempted runs. Independent rejudgment is pending.

The [replay script](../scripts/detection_gap/finalize_detection_review.py) checks the source ledger and queue against the normalized grid, validates local evidence and joins the primary decisions. From the repository root, run `python3 scripts/detection_gap/finalize_detection_review.py --check` with the full immutable snapshot at `data/raw`, or supply its location with `--snapshot`. For staged source verification also pass `--prepared-root` with the directory containing the prepared case trees. The Phase 1 minimal hydration omits the archived ConsCS symbol table used here. The full snapshot provides it. Omitting `--check` regenerates only the final CSV after validation.

The adjudication verified all 5,059 members of the immutable inventory, totaling 75,550,880,450 bytes, and verified the available source inventories and staged file hashes for the reviewed targets. A replay authenticates each cited transcript, target and corroborating file against its inventory digest, checks cited lines, reads available R1CS headers and compares the complete final CSV byte for byte. It does not rerun analyzers or infer a new semantic decision. Review limitations and the four ConsCS sentinels are recorded in [DECISIONS](DECISIONS.md).

## 2026-12-06 — Odtwarzalność wydzielona od eksperymentu

Na gałęzi `report/reproducibility-and-package` przygotowano wejście `make all RAW_SOURCE=/absolute/path/to/data/raw`. Najpierw działa bramka prerejestracji, następnie sprawdzany jest hash pełnego spisu surowych danych i 1559 przypiętych plików wejściowych. Czysty checkout otrzymuje jeden link do pełnej zewnętrznej migawki, bez kopiowania jej bajtów. Normalizacja i kolejka są odtwarzane w katalogu tymczasowym i porównywane bajtowo z commitami. Ręczne rozstrzygnięcia pozostają wejściami tylko do odczytu. Osobno odtwarzane są endpointy operacyjne P5–P7 oraz naukowe P1–P4/P8. Ostateczne tabele fazy 5 powstają na końcu. Tryb `--verify-only` nie publikuje endpointów ani tabel. Ten tryb przeszedł na pełnej zewnętrznej migawce: normalizacja 1104, kolejka 331 i endpointy P5–P7 były bajtowo zgodne, końcowy join miał SHA-256 `74346e40c6264f3b177f8e6af98a6e9db51edea76e5af2e6a8de4b3fb9d3537b`. Końcowa integracja z aktualizowaną analizą fazy 5 pozostaje do weryfikacji po scaleniu.

## 2026-12-06 — Sealed independent quarter and disagreement resolution

The independent reviewer froze a seeded 83/331 pending-row sample in `bcaadb0` and committed blind judgments in `7195224`; the review branch had no primary decision CSV. Pre-reconciliation exact agreement was 72/83, with unweighted Cohen κ 0.7477. Eleven disagreements were resolved from native evidence without changing frozen criteria or hypotheses. The original and independent outcomes remain side by side in `review/disagreement_resolution.csv`. Five primary unresolved decisions became out of scope, and one in-scope miss became unresolved. The current final ledger has 1,104 keys and SHA-256 `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`.

Next: regenerate the scientific P8 join and Phase 5 analysis from the reconciled table; check all case-study citations; complete Polish report and clean-checkout reproduction; conduct independent final verification. The phase-status summary above records the state before this later entry and should be reconciled in final packaging.
