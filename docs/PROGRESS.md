# Postęp analizy dyplomowej

## Stan faz

- **Faza 0 — ukończona:** audyt repozytorium i środowiska, manifest 46 przypadków oraz niezmienna migawka danych surowych poza Git. [Audyt](00_audit.md), [środowisko](05_environment.md).
- **Faza 1 — ukończona:** 1104 klucze w [rejestrze](../results/runs.csv) i rozliczenie pełnych kanonicznych przebiegów. Original ma 258 zapisanych wyników narzędzi, 12 skrótów na wspólnej kompilacji i 6 niedostępnych jednostek SignFp; nie są to pominięte wyniki negatywne.
- **Faza 2 — ukończona:** dwie końcowe oceny agentowe v5, rozstrzygnięte rozbieżności, kappa z przedziałami, 29 sklasyfikowanych i 17 `UNVERIFIED`; opcjonalna próba ludzka jest przygotowana, lecz nie oceniona. [Etykiety](label_adjudication.md).
- **Faza 3 — ukończona:** sprawdzone hipotezy zamrożono tagiem `hypotheses-frozen` na `6fb039c2ebc30a3bdb5421514c5604719c71067a`; bramka sprawdza przodka i bajty pliku.
- **Faza 4 — ukończona:** 331 decyzji pierwotnych, zapieczętowana niezależna próba 83 wierszy i 11 rozstrzygniętych różnic. [Końcowy rejestr](../results/runs_final.csv) ma 1104 klucze, a obie oceny i uzasadnienia są zachowane. [Kontrola](independent_detection_review.md).
- **Faza 5 — ukończona z ograniczeniami:** tabele rodzin/metod/narzędzi, przedziały Wilsona, awarie, porównania trybów, komplementarność, reprezentatywność i jawnie eksploracyjny scenariusz SoK są w [wynikach](../results/phase5). Wykresy są w [figures/phase5](../figures/phase5). Hipotezy P1–P3 i P8 pozostają nierozstrzygnięte, P4 bez testowalnego wejścia, P5–P7 potwierdzone w badanym zakresie. Nie ma zweryfikowanej kontroli poprawionej.
- **Faza 6 — ukończona:** cztery źródłowo udokumentowane [studia przypadku](case_studies/SELECTION.md) z odniesieniem do surowych wyników.
- **Faza 7 — ukończona lokalnie:** polski raport i jego generator, angielski README oraz `make all` zostały niezależnie odtworzone z pełnej migawki na czystym checkoutcie `c5884452ea3b98a7caa3516f170e9ca9cfcac9dd` bez różnic śledzonych artefaktów. Przeszło 120 testów analizy, 60 testów projektu na Pythonie 3.12 (1 pominięty), bramka prerejestracji i kontrola 48 cytowań w studiach przypadku. [Weryfikacja](VERIFICATION.md). Po scaleniu dokumentu należy utworzyć tag `analysis-final` i podjąć próbę push bez zmiany gałęzi bazowych.

## Pochodzenie i decyzje

- Baza: `feat/blockchain-corpus@2c632bd2075f5da0add93a98044295eadf9816ee`; nazwa `blockchain-corpus` w zleceniu odnosi się do tej istniejącej gałęzi. Integracja: `thesis/detection-gap-analysis`. `develop` i baza pozostały nietknięte.
- Surowa migawka `data/raw` jest lokalna, tylko do odczytu i poza Git. Jej pełny `SHA256SUMS` obejmuje 5059 plików. Powielenie APFS w worktree nie jest kopią poza komputerem. [Instrukcja odtwarzania](../README.md).
- Wyniki śledzone w Git obejmują rejestry [normalny](../results/runs.csv) i [końcowy](../results/runs_final.csv), [punkty operacyjne](../results/operability), [naukowe](../results/scientific), [tabele](../results/phase5) i [wykresy](../figures/phase5). Dawne przebiegi i odrzucone próby etykiet pozostają w historii, nie są domieszane do analizy.
- [DECISIONS](DECISIONS.md) zapisuje wybory i ich odwracalność; [DEVIATIONS](DEVIATIONS.md) zachowuje incydenty ślepego etykietowania i ograniczenia przebiegów. Wspólne Git object store jest ograniczeniem izolacji rzadkich worktree.

## Pozostałe ryzyka i następne kroki

- Po scaleniu dokumentu weryfikacji utworzyć tag `analysis-final` na końcowym commicie integracyjnym i podjąć próbę push nowej gałęzi oraz tagu bez force i bez zmian bazowych.
- Brak zweryfikowanych kontroli poprawionych, powtórzeń fuzzingu, pełnych wersji części binariów i centralnego ziarna pozostaje ograniczeniem badania; [otwarte pytania](../OPEN_QUESTIONS.md) opisują osobne eksperymenty.

## Historia prac i kontroli

Poniższe wpisy zachowują stan w chwili ich sporządzenia; aktualny status jest podany wyżej.

## 2026-12-06 — SoK assumption-column correction

The F row has no empirical benchmark observations. Its Wilson fields are now blank, while its 23 SoK cases remain an explicitly named scope assumption in the scenario. The weighted numeric results are unchanged. The full raw replay and focused tests passed in this child branch; the frozen hypotheses, raw evidence and review decisions remain untouched.

## 2026-12-06 — Phase 5 endpoint and gap integration

The analysis branch joins all eight frozen predictions to their evidence-specific endpoint JSON, rejects scientific outputs built from a different final-run SHA-256, and lists explicit contradictions. The SoK comparison uses a disjoint 141-finding partition, 120 mapped and 21 unmapped; its weighted ranges are exploratory transport scenarios, not real-world detection estimates. Focused tests pass. Final counts and the P8 narrative must be regenerated after independent run adjudication is reconciled; no frozen hypothesis, case label, or raw artifact was changed.

After the independent 83-row review and six decision changes were merged, the final-run table was replayed at SHA-256 `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`. P8 remains inconclusive on 234 attempted full-project pairs. The analysis now emits 18 tables, including explicit family status counts, failure taxonomy and strict tool signatures, plus four deterministic PNG/PDF figures in `figures/phase5`. `make all` and `reproduce.py --verify-only` passed with the full immutable snapshot. The final generated artifacts are staged for integration review.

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

## 2026-12-06 — Report integrated into replay

`make all RAW_SOURCE=...` now regenerates the Polish `REPORT.md` after the reconciled Phase 5 tables and figures. The standalone generator also supports `--check` for byte-identical verification. This changes orchestration only, not the frozen analysis.
