# SoK reference population

Chaliasos et al., *SoK: What Don’t We Know? Understanding Security Vulnerabilities in SNARKs*, classified 141 vulnerabilities in publicly documented SNARK implementations. The paper describes findings from 2018 to 2024. The unit is a vulnerability as classified by the authors. Table 2 attributes 101 findings to audits, 16 to disclosures, and 24 to bug trackers. Section 4 describes the search and the effects of disclosure and classification bias. The 141 cases define a finite reference population for comparison. [USENIX Security 2024 paper, pp. 3855 and 3860–3861](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf) · [arXiv v4 with appendices](https://arxiv.org/abs/2402.15293v4)

## Published counts

| SoK layer | Findings | SoK vulnerability types and counts |
| --- | ---: | --- |
| Circuit | 99 | V1 Under-Constrained 95, V2 Over-Constrained 1, V3 Computational/Hints Error 3 |
| Integration | 13 | V4 Passing Unchecked Data 9, V5 Proof Delegation Error 1, V6 Proof Composition Error 2, V7 ZKP Complementary Logic Error 1 |
| Frontend | 6 | V8 Incorrect Constraint Compilation 3, V9 Witness Generation Error 3 |
| Backend | 23 | V10 Setup Error 1, V11 Prover Error 6, V12 Unsafe Verifier 16 |
| **Total** | **141** | **141 type assignments** |

The [reference CSV](../data/sok_population.csv) records the exact counts from Table 2 (layers), Tables 4–6 (types), Tables 4–5 (numbered root causes), and Table 3 (impacts). R1–R9 describe the 99 circuit cases and R10–R11 the 13 integration cases. Section 7.3 describes frontend and backend causes without numbering them in the R1–R11 taxonomy. Table 3 reports 124 soundness, 14 completeness, and 3 zero-knowledge impacts across the study. For the circuit layer, Table 3 and the authors’ dataset agree on 94 soundness and 5 completeness cases. Section 5 prose instead gives 95 and 4. The CSV follows Table 3 for impact and Table 4 for vulnerability type, where 95 denotes Under-Constrained. [USENIX paper, Tables 2–6 and §§5–7](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf#page=7) · [Authors’ classification dataset](https://docs.google.com/spreadsheets/d/1E97ulMufitGSKo_Dy09KYGv-aBcLPXtlN5QUpwyv66A/edit)

## Circuit DSL and framework labels

The authors’ column `ZK Framework (Circuit only)` provides the closest available breakdown by DSL. Its labels also cover frameworks, libraries, and a zkVM ecosystem, so counts retain the literal source labels. Filter to `Layer = Circuit` before tabulating the field. The resulting counts are exact for the retrieved export. [Authors’ classification dataset, columns F and J](https://docs.google.com/spreadsheets/d/1E97ulMufitGSKo_Dy09KYGv-aBcLPXtlN5QUpwyv66A/edit)

| Framework label | Circuit findings |
| --- | ---: |
| Halo2 | 38 |
| Circom | 29 |
| Cairo | 8 |
| Bellperson | 7 |
| Aztec-circuits | 5 |
| Arkworks | 4 |
| Bellman | 4 |
| PIL | 2 |
| gnark | 1 |
| Blank | 1 |
| **Total** | **99** |

Circom accounts for 29/99 of all circuit-layer cases (29.3%) and 29/98 of those with a recorded label (29.6%). The export includes three `Varuna` values on rows whose layer is `Application`. These rows belong to the paper’s Integration layer and fall outside the circuit denominator. The paper provides no all-layer DSL stratification. The dataset fields and the filter above leave the all-layer DSL distribution unverified. [Authors’ classification dataset](https://docs.google.com/spreadsheets/d/1E97ulMufitGSKo_Dy09KYGv-aBcLPXtlN5QUpwyv66A/edit)

## Working-family crosswalk

The SoK assigns each classified finding a layer and vulnerability type, and separately records a root cause and impact. Our [SoK transcription](../taxonomy/sok_taxonomy.yaml) uses the numbered V and R categories. The [six working families](../taxonomy/families.yaml) group mechanisms across those axes and allow overlap. For example, Table 4 places all eight R7 arithmetic field errors inside V1. R7 has a direct link to family D and V1 to family A. Table 4 also puts 32 of the 34 R4 logic translation errors inside V1. These cases sit at the intersection of the V1→A and R4→B links. Adding type and root-cause counts would count the same findings twice. [USENIX paper, Table 4, p. 3861](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf#page=8)

`mapping_to_working_family` records direct category associations defined in the working taxonomy. A letter shows the link at the category level. Case-level family membership and additional memberships require evidence. For example, V9 links to C for the witness-generation failure mechanism, while the sheet records two V9 cases with Completeness impact and one with Soundness impact. `UNVERIFIED` marks categories that lack a direct link, including conditional candidates (V3, V4, V7, R8–R11) and unmapped types (V5, V8). Whole layers, framework labels, and security impacts also have no direct crosswalk. In particular, V6 supports family E, while the full Integration layer includes other mechanisms. [USENIX paper, §§6–7](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf#page=10) · [Authors’ classification dataset](https://docs.google.com/spreadsheets/d/1E97ulMufitGSKo_Dy09KYGv-aBcLPXtlN5QUpwyv66A/edit)

## Representativeness and extrapolation

- Define the target population and use a common unit. Match or deduplicate underlying findings before comparing the SoK and any study corpus. Distinguish the published 141, their 99 circuit cases, an eligible language or framework subset, and any broader target across deployments or periods.
- Compare composition within the same target denominator. Use common layer and type definitions and preserve missing framework labels. Check language and type jointly if detection can vary with both. A case-level audit should resolve conditional family memberships and specify how overlap enters the estimand before any family-based weighting.
- A weighted detection estimate requires disjoint strata, eligible SoK counts (N_h), and comparable detection estimates (r_h) under a consistent evaluation protocol. Then `sum(N_h * r_h) / sum(N_h)` describes the chosen reference mixture under an assumption of comparable detections within each stratum. Check support for each target stratum, account for unrun, unsupported, or failed evaluations according to the estimand, and report uncertainty from small strata and project or source clustering. If comparable estimates exist only for part of the target, report the covered share or sensitivity bounds for the missing strata.
- The SoK selection favors documented projects and accessible audits and disclosures. Differences in discovery, severity, project mix, available artifacts, and publication period can change both the observed category mix and detection rates. A broader extrapolation would need additional sampling or selection assumptions and a sensitivity analysis. [USENIX paper, §4, pp. 3860–3861](https://www.usenix.org/system/files/usenixsecurity24-chaliasos.pdf#page=7)

## Provenance and verification

`count_status=exact` means an integer count from the cited table or export. `count_basis=reported` identifies tabulated values and `derived` identifies counts from the export. Percentages in this document are rounded. The table references use printed proceedings pages and the PDF links open the corresponding viewer pages. Rows are additive only within a single partition. For example, summing the impact rows for `All` checks the total, while summing the `All` rows together with layer-specific impact rows would count every case twice.

The authors’ public [default-tab CSV export](https://docs.google.com/spreadsheets/d/1E97ulMufitGSKo_Dy09KYGv-aBcLPXtlN5QUpwyv66A/export?format=csv) retrieved 2026-12-06 had SHA-256 `b40c47547b1eb68466a16b01d4c011e835441a13a3bd426eb2f39e56b1175028`. It contains 172 distinct, nonconsecutive IDs. The 141 rows with a populated Layer agree with published layer, type, numbered root-cause, and impact counts. The other 31 lack layer, type, root cause, and impact labels. The verifier trims whitespace and zero-width spaces, treats the sheet’s `Application` label as the paper’s `Integration`, and harmonizes the few spelling and naming differences listed in the script. It compares only classification fields.

```sh
python3 scripts/detection_gap/verify_sok_population.py /path/to/official-export.csv
```

Record the export’s hash when rechecking this live source. If the underlying counts drift, reconcile the new export to the proceedings before revising the reference.
