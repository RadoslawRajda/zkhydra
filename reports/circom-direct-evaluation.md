# Circom v1 direct benchmark: evidence and limits

This review covers the 46-case v1 corpus on `feat/blockchain-corpus`: 46 direct
targets and 45 available original targets. `SignFp-nonunique-sign` has no
publicly reproducible original circuit. The **controlled comparison with
zkbugs covers direct mode only**. All source references, compiler declarations,
fields and wrapper paths are pinned in the
[manifest](../corpora/circom-security/manifest.toml). The commands and run
identifiers are in [the experiment procedure](circom-direct-experiment.md).

`processed` means the runner recorded a target. `completed_without_findings`
means a particular tool emitted no finding; it does not mean the circuit is
secure. Timeout, unsupported profile, tool error, indeterminate and partial
analysis are not detector negatives. Compilation proves that Circom produced
artifacts, not that a reported vulnerability was reproduced.

## Thirty cases shared with zkbugs

| Evidence | Older baseline | Controlled pair |
|---|---:|---:|
| Cases completed on each path | Not reliably recorded as a matched environment | 30/30, with 180/180 tool records per path |
| Byte-identical R1CS **and** SYM | 23/30 | **30/30** |
| Same normalized status and finding count | 145/180 | **179/180** |
| Same raw status and finding count | Not used as a controlled baseline | 178/180 |
| Cases matching across all six tools | 19/30 | 29/30 |
| Finding class/location differences | Not a controlled comparison | **2/180** tool cells |
| Full finding payload differences | Not a controlled comparison | 18/180 tool cells |

Both controlled paths used image
`sha256:03bb1820d7f3a351b9aa39bf669cd69d78c9dd09fa46f5752f596da0b4823ea0`,
runtime revision `13428359693504aedd59cdf03ffc27f04bfc4314`, jobs 2 and a
600-second tool timeout. The central compiler was Circom 2.2.3. The corpus
source audit found 507/509 staged Circom files byte-identical to **some**
file in the prepared zkbugs dataset; the other two differed in full-line
comments. This dataset-wide count alone does not establish exact source input
for every analyzer. Artifact equality and verified command input are separate
claims. The historical pair's 30 Circomspect commands referenced temporary
copies no longer present, so those concrete source inputs cannot now be
independently hashed. For the other 150 tool commands, the audit verified the
recorded artifact or entrypoint bytes; an entrypoint check does not prove its
full transitive include closure.

The remaining status difference is `target-007`/Civer: zkbugs hit an outer
timeout, while the corpus yielded one finding with an internal component
timeout. This is a **partial finding**. Two further sequential pairs timed out
on both paths. For `target-043`/zkFuzz, both paths found the same class, but a
randomized signal index differed and also changed between zkbugs repeats.
`target-053`/Civer alternated between completion and timeout on both paths.
All 10 planned paired observations and raw evidence are retained in the
controlled run. No unexplained deterministic disagreement remains in this
sample; it is not a promise of 180/180 identical cells in future runs.

The older `output/zkbugs-run` and `output/circom-security-direct` lack reliable
image and runtime revision metadata. Their 145/180 and 23/30 figures are a
historical **uncontrolled** baseline, not results from revision `1342835`.
The controlled run's original `comparison.json` and source audit remain in
ignored `output/`; the improved comparator reproduced **30/30 artifact pairs,
179/180 normalized status/count cells and two finding-anchor differences** in
`output/circom-security-controlled-20261203T001518Z/comparison-review-v2`.
Its verification found all 180 selected cells complete. The improved audit
reproduced 507/509 dataset byte matches and 30/30 artifact pairs in the
separate `source_audit-review-v3` directory. These recomputations did not
change the metrics; they add explicit completeness and evidence-strength
checks. The postprocessors changed, while the underlying run files did not.

## Sixteen cases without a zkbugs counterpart

The own-case run used the same image, runtime revision
`8ca5215ac24f527ec5322046314c9289c24d9b49`, jobs 1, a 600-second limit
and central Circom 2.2.3. It compiled **16/16** direct targets, saved **96/96**
tool records and yielded **69 completed tool analyses** (18 with findings and
51 without). Fifteen R1CS/SYM pairs were byte-identical to their older local
run; `target-065` had no older compiled artifacts. The older run's revision is
not recorded reliably, so equality is evidence about the artifacts, not its
whole runtime. No OOM was observed in the controlled or own-case runs.

The table names the audit or issue, the property represented by the direct
wrapper, its pinned source, the declared compiler version versus the central
2.2.3 actually used, and the strongest independent check. All cases except
`target-085` use BN254. Every local wrapper and source file is inventoried
with SHA-256 in the prepared cache. A matching component signal does not by
itself prove the full application-level impact in the report.

| Target and report | Direct property and wrapper scope | Pinned source / declared → actual compiler | Input and detector evidence |
|---|---|---|---|
| 061 [OXOR C-01](https://oxor-io.github.io/public_audits/Privacy%20Pools/Privacy%20Pools%20v1%20Audit%20Report.pdf) | Non-unique `IsNum2Bits` witness; isolated `IsNum2Bits(4)` | ProofOfInnocence Git, vendored circomlib; 2.1.6 → 2.2.3 | Wrapper instantiates the affected template; historical R1CS/SYM match. Civer, ConsCS and zkFuzz report matching component signals. Picus is indeterminate; Ecne's generic unsoundness finding is not credited to the exact property. |
| 063 [OXOR M-01](https://oxor-io.github.io/public_audits/Privacy%20Pools/Privacy%20Pools%20v1%20Audit%20Report.pdf) | Deposit-threshold issue represented by isolated `IsNum2Bits(240)` | Same pinned Git and vendored circomlib; 2.1.6 → 2.2.3 | Wrapper and historical artifacts match. ConsCS and zkFuzz report a **partial component-level signal**; it does not establish the reported deposit impact. Civer and Picus time out. |
| 065 [Zellic DKIM](https://zk.email/blog-media/zkemail-audit/zellic-audit-report.pdf) | Timestamp digit acceptance; `Digit2Int(10)` | ether-email-auth Git and integrity-pinned `@zk-email/circuits@6.1.2` from its lockfile; 2.1.6 → 2.2.3 | One canonical circomlib closure fixed the old T2008 failure. The target now compiles and all six tools complete without a matching finding. The pinned source predates the later ASCII validation. |
| 067 [Least Authority D](https://leastauthority.com/wp-content/uploads/2026/03/Least-Authority-TACEO-OPRF-Circom-Circuits-Combined-Final-Audit-Report.pdf) | Zero in `IsQuadraticResidueOrZero()` | TACEO Git and vendored circomlib; 2.2.2 → 2.2.3 | Historical artifacts match. Picus shows `a=0` with two possible outputs: a matching component hit. Civer and zkFuzz reject the newer pragma. |
| 069 [Least Authority C](https://leastauthority.com/wp-content/uploads/2026/03/Least-Authority-TACEO-OPRF-Circom-Circuits-Combined-Final-Audit-Report.pdf) | BabyJubJub subgroup checks; `BabyJubJubCheck` and `BabyJubJubCheckInCorrectSubgroup` | TACEO Git and vendored circomlib; 2.2.2 → 2.2.3 | The shared compiler builds 1,364 constraints and historical artifacts match. No matching hit. Circomspect/Civer reject typed-signal syntax; zkFuzz rejects the pragma. Those are unsupported profiles, not findings. |
| 071 [Hexens ETRP-16](https://hexens.io/audit-reports/avacloud-circuits-apr-2025) | Missing curve-point validation in `BabyScalarMul()` | EncryptedERC Git; 2.1.9 → 2.2.3 | Wrapper body matches the affected upstream body byte-for-byte; artifacts match. Circomspect's two loop notes are unrelated. Civer rejects the pragma; Picus and zkFuzz time out. No matching hit. |
| 073 [SealedSwap zero secret](https://github.com/gloamtrade/gloam/blob/main/contracts/audit/REMEDIATION.md) | Missing nonzero secret constraint; full `SealedSwap(20)` | Gloam Git, circomlib 2.0.5; 2.1.6 → 2.2.3 | Wrapper reaches the full template; historical artifacts match. Civer/zkFuzz time out; no matching hit. The remediation URL is mutable. |
| 075 [SealedSwap rate floor](https://github.com/gloamtrade/gloam/blob/main/contracts/audit/REMEDIATION.md) | Missing range constraint for `amountOutMin`; same full `SealedSwap(20)` | Same pinned source; 2.1.6 → 2.2.3 | Pinned code feeds the value to `GreaterEqThan(252)` without a matching range check. R1CS/SYM are **identical to 073**: two properties of one circuit, not two independent detector wins. No matching hit. |
| 077 [ZKELLA membership](https://github.com/ZKELLA-org/zkella/blob/1eb2df129ec13dbd9f86bd80d538b2bd4becdb8d/docs/SECURITY_AUDIT_TRANCHE1.md) | Missing adjacency proof; full `NonMembership(32)` | ZKELLA Git, circomlib 2.0.5; 2.1.6 → 2.2.3 | Correct template and matching historical artifacts. Five tools complete without a matching signal; zkFuzz times out. The semantic property is unresolved. |
| 079 [ZKELLA unshield](https://github.com/ZKELLA-org/zkella/commit/bd731d46443620abb2c2bfba529c7262308558b7) | Owner/nullifier binding; full `Unshield` | ZKELLA Git, circomlib 2.0.5; 2.1.6 → 2.2.3 | Correct template and matching historical artifacts. Five tools complete without a matching signal; zkFuzz times out. The linked commit documents a later fix. |
| 081 [AC-03](https://github.com/punkadillo/anoncitizen/blob/e83f04016133d336b4691cb08f7c55372ce84adf/SECURITY_AUDIT.md) | Out-of-range selection; `ByteSelector(1280)` | AnonCitizen Git, circomlib 2.0.5; 2.1.6 → 2.2.3 | Audit at the pinned revision names AC-03; wrapper reaches the template and historical artifacts match. Four tools time out, two complete without a hit. Unresolved. |
| 083 [AC-02](https://github.com/punkadillo/anoncitizen/blob/e83f04016133d336b4691cb08f7c55372ce84adf/SECURITY_AUDIT.md) | Photo length; `PhotoHasher(64)` | Same pinned source; 2.1.6 → 2.2.3 | Same-revision audit names AC-02; wrapper and historical artifacts match. Five tools complete without a hit; zkFuzz times out. |
| 085 [SignFp](https://github.com/0xPolygonHermez/stark-recurser/issues/11) | Non-unique sign for zero; exact `SignFp()` | stark-recurser Git; 2.2.2 → 2.2.3, **Goldilocks** | `snarkjs r1cs info` confirms modulus 18446744069414584321. Picus provides `a=0`, signs 0/1: a profile-correct hit. Civer rejects the pragma; ConsCS/Ecne error on this field. New zkFuzz uses Goldilocks but finds no counterexample; an older BN254 hit is excluded. |
| 086 [Whitelist assert](https://github.com/nikoumba/zk_whitelist/issues/53) | `assert` in place of an equality constraint; full `Whitelist()` | zk_whitelist Git; 2.1.6 → 2.2.3 | Source contains `assert(ise.out==1)` and artifacts match. zkFuzz shows unequal addresses with `ise.out=0`: a matching hit. |
| 088 [Coda LessThanPower](https://eprint.iacr.org/2023/547) | Boolean but input-unbound `out`; exact `LessThanPower(3)` | ed25519-circom Git, lockfile-pinned circomlib 2.0.3; 2.0.5 → 2.2.3 | Civer, ConsCS, Picus and zkFuzz report matching underconstraint signals. Picus gives `in=0`, outputs 0/1. Ecne's generic signal is not counted as a separate property-specific hit. |
| 090 [Privacy Pools issue 7](https://github.com/EkuboProtocol/privacy-pools/issues/7) | Unbounded inputs to `LessThan(252)`; `AssociationChecker(1)` | privacy-pools Git and vendored closure; 2.2.2 → 2.2.3 | Issue supplies an independent example, pinned source has the comparisons, and historical artifacts match. Civer rejects the pragma; zkFuzz times out. No matching hit. |

The **five property-linked component hits** are 061, 067, 085, 086 and 088.
Target 063 has a weaker component signal that does not verify the full reported
deposit-threshold property. Targets 073 and 075 are two audit properties of
the same compiled circuit. These distinctions prevent double counting.

The unmodified own-run `summary.json` records 18
`completed_with_findings`, 51 `completed_without_findings`, 16 `timeout`,
6 `unsupported_profile`, 3 `tool_error`, 1 `input_error` and 1
`indeterminate`. A later targeted run showed that BabyJubJub's Circomspect
and Civer parser failures are both `unsupported_profile` when the shared
compiler has successfully compiled the source. Applying that classification
to the captured 96 cells yields 8 unsupported profiles, 2 tool errors and
0 input errors; the other counts stay the same. The raw JSON was not rewritten.
No finding from an unsupported, timed-out or errored tool is scored as a
negative result. The revised parser classification was verified on a targeted
smoke, not by repeating the entire 16-case benchmark.

The report links and source-pinned audit files establish the intended inputs
as far as publicly available sources permit. Isolated wrappers do not prove
equivalence to each complete application. The original targets were not part
of this direct comparison; a separate original-mode smoke passed.
