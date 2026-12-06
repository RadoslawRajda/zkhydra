# Independent Phase 2 label review

The agreement estimates, categorical adjudications, and case provenance passed independent review. Two historical `no` entries in the candidate fix ledger had identifiable upstream repair revisions. The current metadata now records both candidates. The normalization snapshot retains the original availability records.

## Case joins and provenance

The two rater files, source index, case manifest, final metadata, provenance ledger, and current candidate fix ledger each join on the same 46 unique case IDs. The two rater blobs match the v5 commits `072f408` and `821a276`. All four SHA-256 digests in the agreement summary match the corresponding inputs. I used the two v5 ratings, the label and provenance inputs, and the primary sources below. Analyzer results, raw inputs, the detection-adjudicator worktree, and earlier rater files were outside this review.

Both raters abstained on the same 17 cases across all three categorical dimensions. The final metadata preserves those abstentions and the categorical consensus on the other cases. The review ledger covers six categorical disagreements across six cases, comprising five family differences and one SoK category difference. One of the six also had a confidence difference. Four additional cases differed only in confidence. The recorded rater values, final classifications, and cited resolutions agree across the ledgers. Every classified category belongs to its stated SoK layer. [Case metadata](../data/cases_meta.csv) · [Disagreement ledger](../review/label_disagreements.csv) · [SoK taxonomy](../taxonomy/sok_taxonomy.yaml) · [Working families](../taxonomy/families.yaml)

The corpus contains 30 `zkbugs` and 16 `manual` cases. Nineteen `zkbugs` and ten `manual` cases have classifiable historical findings. The remaining 11 and six cases, respectively, retain `UNVERIFIED` labels. The `manual` flag describes how a case entered the corpus. Independent authorship requires separate evidence, and no case is designated as independently authored. [Provenance ledger](../data/case_provenance.csv)

## Inter-rater agreement

The independent checker derives unweighted Cohen’s κ from integer counts. For a cohort of size `n` with `m` exact matches and marginal count product sum `s`, it computes `(n × m − s) / (n² − s)`. It sorts case IDs, samples case pairs with replacement using Python `Random.choices`, and restarts the generator at seed `20261206` for each of the six estimates. Each interval uses the linearly interpolated 2.5th and 97.5th percentiles of 10,000 draws after omitting draws with zero denominator. The seed and draw count are recorded in the Phase 2 adjudication commit. The inspected preregistration files did not independently establish an earlier specification for these settings. [Recorded method](label_adjudication.md) · [Agreement summary](../review/kappa_summary.json)

| Cohort | Dimension | Matches | Cohen’s κ | Paired bootstrap 95% CI | Undefined draws |
| --- | --- | ---: | ---: | ---: | ---: |
| All 46 | Family | 41/46 | 0.855164 | [0.725206, 0.969557] | 0 |
| All 46 | SoK category | 45/46 | 0.964230 | [0.887894, 1.000000] | 0 |
| All 46 | Layer | 46/46 | 1.000000 | [1.000000, 1.000000] | 0 |
| Mutually classifiable 29 | Family | 24/29 | 0.759136 | [0.541126, 0.947935] | 0 |
| Mutually classifiable 29 | SoK category | 28/29 | 0.903333 | [0.710963, 1.000000] | 8 |
| Mutually classifiable 29 | Layer | 29/29 | 1.000000 | [1.000000, 1.000000] | 390 |

All recorded counts, point estimates, and interval limits reproduce within `1e-12`. The full cohort treats the 17 shared abstentions as exact matches. The 29-case cohort describes agreement conditional on both raters assigning substantive labels. Both raters drew from a common screened source index, and several cases share projects or reports. The intervals reflect case resampling within this corpus. The layer intervals inherit the raters’ exact agreement on every observed case.

## Primary evidence for the six categorical disputes

| Case | Final decision | Evidence assessment |
| --- | --- | --- |
| Arianee credit-note proofs | Integration, Proof Composition Error, E | The auditor relates two proof components for the same action, and the developer response describes a shared intent check. The paper’s V6 definition specifically covers obligations across multiple proofs. [Veridise §4.1.1, PDF pp. 12–14](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/veridise-arianee.pdf) · [SoK §6.1, p. 3863](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf#page=10) |
| Panther nullifier verification | Circuit, Under-Constrained, B | The auditor identifies an incorrect condition on an existing mandatory equality check and recommends checking it unconditionally. The wrong condition supports B. The freedom it leaves explains the competing A rating. [Veridise V-PAN-VUL-004, PDF pp. 24–25](https://veridise.com/wp-content/uploads/2025/11/VAR-PantherProtocol-240926-V8.pdf#page=24) |
| ZK Email invitation-code patterns | Circuit, Over-Constrained, B | The auditor attributes rejection of otherwise valid commands to overlapping parser patterns and recommends eliminating the overlap. B captures the parser defect and Over-Constrained captures the loss of accepted valid inputs. [Matter Labs §7, PDF p. 16](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/matterlabs-zkemail.pdf) |
| ZK Email field multiplication | Circuit, Under-Constrained, D | The auditor identifies a missing canonical remainder bound in field multiplication. D captures the arithmetic requirement and Under-Constrained captures the missing constraint. [Matter Labs §9, PDF pp. 17–18](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/matterlabs-zkemail.pdf) |
| Zkopru ERC-20 sum | Circuit, Under-Constrained, A | The auditor finds that the conservation check fails to cover output-only asset identifiers and recommends constraining the covered domain. A tracks the omitted validation. [Least Authority Issue E, PDF pp. 15–16](https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/leastauthority-zkorpu.pdf) |
| ZKELLA non-membership adjacency | Circuit, Under-Constrained, A | The project review identifies an omitted adjacency check. It groups that omission with two comparison defects, so its reported impact applies to the combined finding. [ZKELLA audit, second review, compliance circuit](https://github.com/ZKELLA-org/zkella/blob/1eb2df129ec13dbd9f86bd80d538b2bd4becdb8d/docs/SECURITY_AUDIT_TRANCHE1.md#second-review) |

## Candidate fix references

The historical ledger contained 36 references and ten cases without an identified reference. Public commit metadata confirms two additional revisions. The `non-membership-adjacency` audit locates the repair in the second-review compliance circuit, and the same pinned revision changes `circuits/compliance/non_membership.circom`. The `note-owner-nullifier-binding` manifest links to a commit whose title and changed circuit files identify the owner/nullifier repair. [Compliance repair](https://github.com/ZKELLA-org/zkella/commit/1eb2df129ec13dbd9f86bd80d538b2bd4becdb8d) · [Owner binding repair](https://github.com/ZKELLA-org/zkella/commit/bd731d46443620abb2c2bfba529c7262308558b7)

The current ledger has 38 candidate references and eight cases without a reference. `yes` records an identified upstream revision. Validation also requires source and behavior checks at the analyzed interface. The validated control subset remains empty, with no change to the tool false-alarm denominator. The 46-case population, provenance, labels, and agreement summary are unchanged. [Current patch ledger](../data/patched_map.csv) · [Decision record](DECISIONS.md#2026-12-06--phase-2-candidate-fix-reference-corrections)

The parser defaults to `data/patched_map_at_normalization.csv`. The file is byte-identical to `data/patched_map.csv` at `816d4c927659b277ac20fcbf25095bbebd2c8f89`, with SHA-256 `4e00ba0ca668ecd1d32da8f1628a3afd2eababc1a0bc376c2674335c614db10f`. It preserves the candidate notes in the archived normalization. The command below reproduces the normalized table to a specified output path in a checkout with the canonical raw inputs already available. That raw-input reproduction was outside the independent label review. [Historical patch ledger](../data/patched_map_at_normalization.csv)

```sh
python3 scripts/detection_gap/parse_runs.py \
  --patched-map data/patched_map_at_normalization.csv \
  --output /tmp/zkhydra-phase1-runs.csv
```

## Verification

```sh
python3 -B review/check_label_agreement.py
python3 -B scripts/detection_gap/adjudicate_labels.py --check
python3 -B -m unittest discover -s tests/detection_gap -p test_adjudicate_labels.py
```

The independent check uses Python 3.11+ and PyYAML. A field-level comparison against `816d4c9` confirmed that the two case IDs above are the only rows changed in the three current CSVs. The patch rows changed in availability, evidence, and fix reference. The manifest and final metadata rows changed only in availability. The agreement JSON and historical patch ledger each match their corresponding pre-review blobs.
