# Case-label adjudication and inter-rater agreement

The two v5 raters supplied labels for the same 46 Circom cases. Both classified 29 cases and abstained on the same 17. Among the 29 classifiable cases, the raters agreed on 24 working families, 28 exact SoK vulnerability categories and all 29 layers. Adjudication resolved five family differences and one category difference. Four additional cases had a confidence difference alone.

## Agreement before adjudication

| Cohort | Dimension | Exact matches | Cohen’s κ | Bootstrap 95% CI |
| --- | --- | ---: | ---: | ---: |
| All 46 | Working family | 41/46 | 0.855 | 0.725–0.970 |
| All 46 | Exact SoK category | 45/46 | 0.964 | 0.888–1.000 |
| All 46 | SoK layer | 46/46 | 1.000 | 1.000–1.000 |
| Mutually classifiable | Working family | 24/29 | 0.759 | 0.541–0.948 |
| Mutually classifiable | Exact SoK category | 28/29 | 0.903 | 0.711–1.000 |
| Mutually classifiable | SoK layer | 29/29 | 1.000 | 1.000–1.000 |

The full-cohort estimate treats `UNVERIFIED` as a nominal category. Shared abstentions account for 17/46 cases (37.0%) in every dimension. Neither rater classified a case on which the other abstained. The second cohort requires substantive labels from both raters on all three dimensions. Estimates refer to the original rater CSVs. The adjudicated decisions have no influence on κ.

Both v5 raters used the same screened source index, with 29 populated report-URL cells and 14 distinct URL strings. Rater A opened one empty GitHub PDF display shell during access testing. It displayed no benchmark content or results and contributed no evidence. Attempts v1–v4 were discarded. Only the two committed v5 files enter these calculations. Agreement measures consistency between the two rating passes under this common evidence restriction. A shared source omission can produce shared abstention or shared error. The figures do not establish independent human expert agreement or classification accuracy.

For each dimension, unweighted Cohen’s κ equals `(p_observed − p_chance) / (1 − p_chance)`. Chance agreement uses the product of the two raters’ marginal proportions for each category. The script sorts case IDs and draws 10,000 paired, within-cohort samples with replacement, reinitializing Python’s random generator with seed 20261206 for each estimate. It recomputes both marginals per draw and uses linearly interpolated 2.5th and 97.5th percentiles. A single shared category in a resample gives unit chance agreement and undefined κ. The subset had eight such category draws and 390 such layer draws. The percentile limits use the remaining draws. All other estimates used all 10,000 draws. [Full precision, raw counts and input hashes](../review/kappa_summary.json)

The 29 classified cases represent 26 Circuit, two Integration and one Frontend finding. Every defined layer resample inherits the perfect observed match. Its interval cannot estimate the probability of a disagreement on a new case or represent unobserved Backend cases. The bootstrap treats cases as sampling units. Several cases share projects and audit reports, so the intervals describe case-level resampling of this corpus and may understate uncertainty across projects.

## Evidence decisions

The SoK layer and exact vulnerability type follow the published taxonomy. Families A–F are the analysts’ working labels and can overlap. The review records a single family per case, giving priority to the specific mechanism that the primary finding establishes. Confidence describes the strength of the classification, including the fit between mechanism and family. The six cases with categorical disagreement are as follows. [Taxonomy](../taxonomy/sok_taxonomy.yaml) · [Family definitions](../taxonomy/families.yaml)

| Case and primary finding | Decision | Evidence that determined the choice |
| --- | --- | --- |
| Arianee, Veridise V-ARIA-VUL-001 | Proof Composition Error, E | Credit and ownership proofs cover the same action. The correction binds their intents together. |
| Panther, Veridise V-PAN-VUL-004 | B, Under-Constrained | A conditional equality gadget implements the wrong enable rule for a mandatory check. |
| ZK Email, Matter Labs §7 | B, Over-Constrained | An invitation-code parser also matches part of a valid address. The auditor attributes rejection of valid commands to the overlapping patterns. |
| ZK Email, Matter Labs §9 | D, Under-Constrained | The field multiplication relation lacks the bound that makes its remainder canonical. |
| Zkopru, Least Authority Issue E | A, Under-Constrained | The conservation check omits an entire class of output asset identifiers. |
| ZKELLA, second review, compliance circuit | A, Under-Constrained | The project identifies a missing adjacency relation. It also reports comparison defects, so the full impact cannot be attributed to adjacency alone. |

The reviewed spreadsheet records the two original categorical labels and confidence ratings, final decisions, finding locators and case-specific reasons. One case differed on both family and confidence. Confidence alone differed on four cases involving SSO input representations, Panther swap limits, Panther reward scaling and Privacy Pools deposit bounds. Their evidence concerns multiple mechanisms, layers or an approximate category fit. All four received medium confidence. Two abstentions on a case preserve `UNVERIFIED` unless a new primary finding supports classification. No jointly unverified mechanism was promoted. [Case-by-case review CSV](../review/label_disagreements.csv)

## Case metadata and provenance

The case manifest supplies identifiers, DSL and project. The provenance ledger supplies the working source group. Of 30 `zkbugs` records, 19 have a classified historical finding and 11 retain an unverified mechanism. Of 16 `manual` records, 10 have a classified auditor or project finding and six retain an unverified mechanism. A local case entrypoint provides evidence of local corpus preparation. Independent authorship requires separate evidence. No case received an independently authored designation. [Case metadata](../data/cases_meta.csv) · [Provenance ledger](../data/case_provenance.csv)

The metadata preserves the raters’ shared categorical decisions and uses the reviewed values for every difference. For concise case descriptions, it carries forward rater B’s impact, root cause and mechanism rationale when the primary finding supports classification. The adjudication basis supplies the final decision rationale and a finding locator. For abstentions it records the missing evidence and cites the screened source or index row. Historical findings describe the upstream issue. They do not establish defect reachability in a corpus reproduction.

`disclosure_date` records a documented day of public disclosure. The OpenZeppelin public report carries a publication date of May 15, 2025. Audit periods, report version dates, project review dates and commit timestamps do not by themselves establish public disclosure. The other 45 records retain `UNVERIFIED`. No screened evidence supplied a verified case-specific monetary exposure, so `funds_at_risk` is `UNVERIFIED` in all 46 records. Qualitative consequences remain in `impact`. [OpenZeppelin public audit](https://www.openzeppelin.com/news/sso-account-recovery-circuits-audit)

`patched_version_available=yes` means the current ledger records a candidate fix reference. The independent evidence review raised the count from 36 to 38, leaving eight cases without a qualifying reference. Validation of a patched control requires a separate source comparison and behavioral check. The normalization snapshot retains the 36/10 split used for the archived run ledger. [Current candidate references](../data/patched_map.csv) · [Normalization snapshot](../data/patched_map_at_normalization.csv) · [Independent review](label_independent_review.md)

## Reproduction

Use Python 3.11 or later with PyYAML. Run these commands from the repository root.

```sh
python3 -B scripts/detection_gap/adjudicate_labels.py --check
python3 -B -m unittest discover -s tests/detection_gap -p test_adjudicate_labels.py
```

Omit `--check` to regenerate the case metadata and agreement JSON from the frozen ratings, manifests, provenance, taxonomy and reviewed decision CSV. The script requires the case-ID sets to match exactly, rejects duplicate IDs and stale decision rows, and validates final category-layer pairs. The calculation works offline. [Rebuild script](../scripts/detection_gap/adjudicate_labels.py) · [Reproduction and integrity tests](../tests/detection_gap/test_adjudicate_labels.py)
