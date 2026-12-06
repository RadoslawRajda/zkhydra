# Technical decisions

The entries below record the current analysis choices; historical evidence and unresolved validation are retained.

## Explicit nonempirical SoK family F contribution

- **Decision:** Leave `missed_wilson_low` and `missed_wilson_high` blank for F and any mapped family without benchmark cases. Add `assumption_only_cases` to the SoK summary, derived from the F weight, and define `rate_unidentified` as mapped cases with neither benchmark cases nor a fixed scope assumption. Keep F's fixed missed-attribution contribution in the exploratory scenario envelope.
- **Alternatives:** Display 1.0–1.0 as though it were a Wilson interval from zero observations, or remove F from the scenario entirely.
- **Rationale:** F has no labeled corpus case; the fixed contribution follows the frozen configured-tool scope assumption, not sampling. A degenerate interval in columns named Wilson incorrectly suggests empirical precision.
- **Results impact:** The weighted scenario values are unchanged; the output now distinguishes 23 assumption-only SoK cases from 21 unmapped cases and from any mapped family without a rate. A `rate_unidentified` value of zero does not mean every mapped family was measured.
- **Reversibility:** Recompute from a future benchmark with verified F examples or revise the scope scenario in a versioned analysis; preserve the current exploratory output and frozen hypotheses.

The signature plot also reserves top-axis headroom so the 44-case empty-signature count does not collide with its title. This changes rendering only; its table and attribution meaning remain the same.

## Endpoint provenance and exploratory SoK scenario

- **Decision:** Preserve separate strict, inclusive-loose, miss, out-of-scope, failure, not-run, and unresolved counts in family tables. A method union requires evidence from its constituent tools: any strict detection wins, then loose; an established in-scope miss remains a miss; only all-out-of-scope, all-failed, or all-unrun constituents receive those homogeneous statuses. Mixed weaker evidence remains unresolved. Count each direct case once in an UpSet-style strict tool-signature plot, including the empty set, and group vulnerable failures by tool, mode, family, and type with an explicit unverified-family stratum.
- **Alternatives:** Treat every completed non-detection as a miss, average tool recall to form a method score, omit the empty detection signature, or collapse failures across modes and families.
- **Rationale:** These rules preserve the distinction between absent evidence, analyzer failure, and a tested proxy. An empty signature records lack of attributed evidence, not proof of no possible detection. A case assigned overlapping families appears in each family failure stratum; this must be stated when totals are summed.
- **Results impact:** Method-level out-of-scope and miss counts may differ from earlier provisional tables, while per-tool run adjudications and frozen hypotheses remain unchanged. The plot is descriptive and its bars are not independent replications.
- **Reversibility:** Recompute all derived tables and figures from unchanged final-run inputs; retain the earlier output if a future analysis policy is adopted.

- **Decision:** Publish PNG/PDF figures under `figures/phase5` and suppress Matplotlib's wall-clock PDF metadata. Verify their bytes across repeated generation.
- **Alternatives:** Keep figures beside tables only, or treat timestamp-varying PDFs as equivalent without a byte check.
- **Rationale:** The thesis deliverable asks for a figures directory and independently reproducible artifacts. Wall-clock CreationDate was observed to change the PDF bytes on consecutive runs.
- **Results impact:** Plot content and numerical inputs are unchanged; generated PDF bytes now repeat in the same rendering environment. Different Matplotlib/font versions may still alter graphical bytes.
- **Reversibility:** Regenerate figures from the committed tables with a documented environment; the data tables remain authoritative.

- **Decision:** Generate the P1–P8 prediction table from the scientific and operational endpoint artifacts, not from family recall. The scientific generator records the exact SHA-256 of `runs_final.csv`; the analysis refuses stale or baseline-only endpoint JSON. Keep the four possible statuses and a separate contradiction ledger.
- **Alternatives:** Continue marking all predictions not testable, infer confirmations from recall, or trust the endpoint JSON's `joined_runs_final` flag without checking the input bytes.
- **Rationale:** Predictions have distinct premises and denominators. A final adjudication can change after the independent review, so matching the exact final-run bytes prevents a silent join to superseded decisions.
- **Results impact:** P5–P7 may be assessed from operational evidence while P1–P4/P8 retain their own eligibility and uncertainty. Reconciliation requires regenerating scientific endpoints before analysis. This does not revise any frozen prediction or detection criterion.
- **Reversibility:** Regenerate endpoint and analysis artifacts from an amended final-run table. Preserve previous evidence and record any adjudication revision separately.

- **Decision:** Report an exploratory SoK missed-attribution *scenario* using its disjoint Circuit root-cause and non-Circuit vulnerability-type partitions. Map 120 of 141 classified findings to working families, leave 21 unmapped, and show both extremes for them. For family F's 23 backend findings use the frozen configured-tool no-proxy assumption because the benchmark has no F case. Apply direct case-level any-tool attribution rates within A–E; show strict, inclusive-loose, and high-confidence sensitivity. Wilson endpoints form a sensitivity envelope, not a population confidence interval.
- **Alternatives:** Add SoK type and root-cause counts together (double-counting), assign all unmapped cases to a family, call zero detections proof of universal method failure, or give no numerical scenario.
- **Rationale:** This supplies a transparent rough extrapolation requested for the thesis while exposing the unsupported transportability and F assumptions. Its crosswalk is checked as an exact non-overlapping 141-case partition; the convenience benchmark is not a probability sample.
- **Results impact:** The range describes potential missed attribution by the six archived adapters under strong assumptions. It is not the measured prevalence of vulnerabilities detectable by no method, and its Wilson envelope does not cover selection bias or joint uncertainty.
- **Reversibility:** Recompute from a revised, sourced SoK crosswalk, new independently evaluated families, or the reconciled run ledger; retain this scenario as an exploratory comparison.

## Corpus source classification

- **Decision:** Use `zkbugs` for the 30 cases whose direct entrypoints identify pinned zkbugs dataset paths, and `manual` as a working classification for the 16 other cases. `data/case_provenance.csv` preserves the evidence for each case.
- **Alternatives:** Treat the entrypoint prefix as proof of authorship, or leave all cases unclassified pending external research.
- **Rationale:** Every zkbugs path has a config in the manifest-pinned dataset commit. Its `Id` is recorded verbatim: several IDs do not equal the local case name. All case names first appear in the manifest at zkhydra commit `a6c7998b0b334876b3ceb4ff84ea911a306c689d`. The 16 local cases have no exact-name config path in that pinned Circom dataset; this does not exclude an equivalent case under a different name or establish who authored it.
- **Results impact:** The 30/16 split is a provisional source grouping, not a claim of independent bugs, authorship, or distinct vulnerability classes. It must not be used as evidence of independence.
- **Reversibility:** Update individual rows if stronger identity or provenance evidence is found; retain the evidence and explain any reclassification.

## Patch availability

- **Decision:** `data/patched_map.csv` uses `yes` when the pinned zkbugs per-case config explicitly declares a nonempty `Fix Commit`; `fix_ref` links to the declared project commit. The declaration is not independent validation that the commit is accessible, applies to the specific entrypoint, or fixes the issue. Use `no` for the other cases, meaning **no explicit fix reference found within the stated local search**, not proof that no patch exists.
- **Alternatives:** Mark all cases unverified, infer a fix from a report, or treat an original-mode entrypoint as a patch.
- **Rationale:** The corpus manifest has no patch field and original mode is not defined as fixed. For zkbugs cases the search covered the manifest and pinned per-case config; for local cases it covered the manifest, local case files, and introducing commit. Report URLs and upstream project histories were not retrieved or independently searched. A report URL that happens to refer to a commit is not sufficient by itself to establish remediation. References use the manifest project repository and the config's commit spelling; short hashes and historical repositories may require verification.
- **Results impact:** `yes` is a reported fix reference, not a tested patched control; `no` is a search result with limited coverage. Neither value establishes patch quality or eligibility for a paired evaluation. Do not interpret the count as the real prevalence of fixes.
- **Reversibility:** Replace rows as specific external evidence is checked, documenting the evidence and scope. Verify and build a candidate before treating it as a patched control.

## External patch-reference cross-check

- **Decision:** Preserve the initial local-only findings in each row, then append the external cross-check. `yes` also covers a specific commit, merged PR, auditor-identified verification revision, or issue-linked PR that the cited primary source identifies as remediation. It does not imply this cross-check independently verified the source semantics. `no` means no usable immutable fix reference was established in the specified search, including cases with a reported fix but no identified revision; it does not mean unfixed. Accessibility and uncertainty are recorded per row.
- **Scope:** Checked the 18 initially unresolved rows against their manifest reports where accessible, targeted finding/project searches, and linked upstream pages. Several linked pages were inaccessible; searched results are not exhaustive histories. The TACEO verification revision and Hexens linked PR are auditor-reported candidates, not locally built controls. The Gloam report distinguishes a source change to the floor from an unresolved rate-product wrap; it gives no immutable circuit revision in the examined text. Preserve the earlier 28 config declarations as such, without promoting them to independently verified fixes.
- **Results impact:** These references support locating candidate controls, not labeling a circuit fixed or proving that a benchmark is paired with an appropriate revision. Independently retrieve, compare, and test the relevant source before using any candidate as a patched control.
- **Reversibility:** Retain both historical and new evidence when revising a row; record inaccessible sources and distinguish a report's status from a verified patch.

## Patched-control staging feasibility

- **Local inventory:** On 2026-12-06, checked all 28 originally declared zkbugs fix refs against Git commit objects in the matching project repositories under the main workspace's `corpora/circom-security/cache/manifest-sources/external` and `../zkbugs/dataset/codebases/circom/<owner>/<repo>/<revision>`. Two rows (ArrayXor and SHA256 ExpandMessageXMD) share the cached Telepathy commit `b0c839cef30c3c25ef41d1ad3000081784766934`; the other 26 declared refs were not resolvable in the accessible matching local Git repositories. Some cache paths are broken symlinks, including the apparent `b8f92b...` checkout, and are not usable checkouts. This is a local availability check, not a statement that remote revisions are absent. The manifest-pinned buggy source checkouts and dataset wrappers are separate from a fix declaration.
- **Feasibility:** `stage_variant` copies resolved source into a prepared cache, but the manifest schema offers only `direct` and `original` variants, both pinned to the existing case/source revisions. It does not automatically substitute a fix commit. A patched experiment can use an isolated temporary manifest/cache and a separate copy or checkout, preserving the committed corpus, but needs a reviewed wrapper pointing at the patched source, unchanged dependency/compiler settings where possible, and a recorded comparison of the affected templates and semantics. Some fixes change signatures or dependencies and need adaptation; obtain missing immutable commits before staging them. No build or tool run was performed here.
- **Recommendation:** A small pre-Phase-2 control is plausible using one of the cached Telepathy candidates, but only after source-diff review establishes that its dataset wrapper exercises the changed template and that the paired buggy/patched versions are comparable, followed by compile and expected-behavior checks. The config declaration alone is insufficient to claim a control is ready. This is exploratory setup, not evidence of benchmark performance.


## Canonical runs and precompile short-circuits

- **Decision:** Select the full direct and original runs dated `20261206T013713Z` as the canonical pair. The 12 original tool outputs absent after a recorded shared compilation error or timeout are precompile short-circuits; do not rerun them to complete coverage.
- **Alternatives:** Combine older partial, controlled, own, repeat or smoke runs; rerun the 12 missing outputs.
- **Rationale:** The selected runs share recorded source, manifest, image and settings. Original has 258 tool outputs plus 12 recorded short-circuits, accounting for all 270 tool units; the analyzer was not invoked for those 12.
- **Results impact:** Coverage is accounted for, not uniformly successful. Short-circuits are failures, not negative findings; older runs do not silently enter the comparison.
- **Reversibility:** Select or run another documented dataset if justified, preserving this selection and reporting changes in provenance and coverage.

## Raw evidence snapshot

- **Decision:** Preserve a copy-on-write APFS snapshot of output and configurations under `data/raw`, read-only, with `SHA256SUMS` for 5059 files.
- **Alternatives:** Analyze mutable output in place, or make a separate full copy without a checksum inventory.
- **Rationale:** The approximately 71 GB output snapshot and configuration evidence can be checked without modifying the source. It is local, not an external backup.
- **Results impact:** Normalized records can point back to stable, checkable evidence; the snapshot alone does not establish external archival or source equivalence.
- **Reversibility:** Create and document a new verified snapshot if evidence changes; retain the old inventory and provenance.
- **Durable local copy:** The primary checkout also contains `data/raw/` as a read-only copy with the same `SHA256SUMS` bytes. Its path is excluded only through local `.git/info/exclude`; no tracked file on the corpus branch was changed. This protects the evidence from temporary worktree cleanup, but is still not an off-machine backup.

## Original input scope and pairing

- **Decision:** Record original `input_scope` as 39 `full_project`, 6 `local_wrapper`, and 1 `unavailable`. `full_project` means the upstream-derived entrypoint dependency closure, not the entire repository. Exclude local wrappers and unavailable originals from true original comparisons; retain their direct runs where available.
- **Alternatives:** Treat all original variants as whole projects, or compare all available modes without a scope distinction.
- **Rationale:** Original entrypoints differ in provenance and scope, and SignFp has no original input. The scope field describes the original variant on both modes, not the scope of direct or a validated patched input.
- **Results impact:** Paired comparisons are limited to eligible inputs and must still establish comparability; `original` does not mean `patched`.
- **Reversibility:** Reclassify individual inputs if source evidence changes, retaining the reason and recalculating eligible comparisons.

## Phase 1 outcomes and adjudication

- **Decision:** Use the two-stage schema in `docs/01_data_schema.md`: raw outcomes `reported`, `no_report`, `tool_failure`, or `not_run`, with `adjudicated_outcome` blank in Phase 1 and reserved for later adjudication.
- **Alternatives:** Omit `no_report`, or equate a raw report or absence of one with a confirmed case-level outcome.
- **Rationale:** Native tool reports, failures and absence of reports are distinct observations; relevance to a case requires separate review. The schema resolves the previous temporary-versus-final enum mismatch.
- **Results impact:** Raw reports are not confirmed detections; no-report is not proof of absence. Review queue adjudication and blind human labels remain human checkpoints.
- **Reversibility:** Version the schema and regenerate from retained raw evidence if the outcome vocabulary changes; do not overwrite adjudication history.

## Unknown environment values

- **Decision:** Preserve missing tool versions and random seeds as unknown, rather than infer them. Record the known environment and the Z3 PATH distinction in `docs/05_environment.md`.
- **Alternatives:** Assume versions from the present shell or invent a seed from unrelated runs.
- **Rationale:** The recorded summary has a null seed, and some actual per-tool versions cannot be recovered from the available evidence.
- **Results impact:** Reproducibility and attribution are limited; known image and settings do not establish every tool's runtime version or seed.
- **Reversibility:** Populate values only on finding attributable historical evidence, recording its provenance.

## Candidate patches and unrun controls

- **Decision:** Treat fix references as candidates until source, wrapper, build and expected behavior have been validated as a comparable control. Patched rows in the selected Phase 1 grid are `not_run`; original is not a patched version.
- **Alternatives:** Treat declared fix commits or original-mode inputs as validated patched controls, or infer a negative result for unrun controls.
- **Rationale:** A fix reference does not prove accessibility, applicability, semantic correctness or paired comparability. No patched run was selected.
- **Results impact:** Candidate availability is not control validity, and `not_run` is not a tool finding. Patch validity remains unresolved.
- **Reversibility:** Add separately documented validated controls and their runs after review and testing, preserving the original records.

## Telepathy patched-control feasibility

- **Decision:** Keep the two locally cached Telepathy cases as `not_run` for patched controls. The source comparison and exact paths are in `reports/detection-gap/telepathy-patched-control-feasibility.md`.
- **Alternatives:** Run the existing direct wrappers against the reported fix, or compare the full original revisions without adapting their interfaces.
- **Rationale:** The reported fix renames or rejects the direct template instances; the project entrypoint changes its input interface and other circuit code. Neither option is an equivalent paired input without a reviewed harness design.
- **Results impact:** No patched-tool output or false-alarm judgment is inferred for these cases. A candidate fix reference remains distinct from a validated control.
- **Reversibility:** Build a separately versioned matched harness, validate its behavior and compilation, then add a new raw run without replacing the existing `not_run` observations.

## Blind-labeling restart

- **Decision:** Discard the first blind-rater attempt before any labels were written and use a fresh rater on a separate branch without zkbugs configuration files or analyzer results.
- **Alternatives:** Continue with the first rater after it unexpectedly displayed configuration fields describing execution status, or use its notes to seed a second rater.
- **Rationale:** Those fields could influence judgments even though the rater reported no inspection of tool findings or aggregates. A new context and source-only input rule protect the independence of the agent labels. The abandoned worktree has no label changes and remains available as an audit trace.
- **Results impact:** The discarded attempt contributes no labels. The clean rater may have less metadata and must mark unsupported claims `UNVERIFIED`; neither rater is a substitute for the user's independent labels.
- **Reversibility:** Retain the discarded attempt's disclosure and the clean rater's commit history; any later protocol change requires an explicit deviation record, not silent reuse of the first attempt.

## Clean blind-rater source disclosure

- **Decision:** Retain the clean rater's labels from `research/detection-gap-blind-labels-clean` while recording its incidental exposure to a project contract-test count in a manifest-linked remediation document.
- **Alternatives:** Discard and restart again, or omit the incidental source detail from the audit trail.
- **Rationale:** A project contract-test count is not a zkHydra analyzer result, evaluator label, or class aggregate. The clean rater reports that it did not inspect any of those prohibited materials. The source document was relevant primary case evidence.
- **Results impact:** This caveat remains visible for interpreting the independence claim; the user's own labels must still be produced independently before comparison.
- **Reversibility:** Re-run a fresh blinded rater if later evidence shows that the source document contained benchmark outcomes or that the labeler consulted prohibited results.
- **Seal before human labels:** The clean rater's 46-row `labels/agent_labels.csv` is committed only on `research/detection-gap-blind-labels-clean@00a038993da586e04e858d2c2fb26d78c8a437cf`; its SHA-256 is `77705eef8a6fe95463d86e36d142d4f2abb6dbb368c843d0b00b73af81e230ef`. The separate review-candidate file has SHA-256 `00e8c148d7913bc922bbf9b80ee2dff50c7877155a95dd47f6fa2d8814aaefc1`. Do not merge or open these labels for the human rater until `labels/human_labels.csv` is saved.

## Human-labeling handoff

- **Decision:** Provide a blank 46-case `labels/human_labels.template.csv` and Polish protocol, with local copies in the primary checkout. The human rater writes `labels/human_labels.csv` there; the agent labels remain isolated on their own branch.
- **Alternatives:** Expose the agent-label file in the main analysis worktree, or rely on an ephemeral `/private/tmp` template only.
- **Rationale:** A stable blank template supports independent labeling without revealing proposals or links to zkbugs metadata that may contain execution status fields.
- **Results impact:** No human label or inter-rater statistic is inferred until the user's completed file is saved. The local copies are excluded from Git status; a future `human_labels.csv` remains visible and must be imported unchanged.
- **Reversibility:** Regenerate the blank template from manifest IDs if needed; retain the sealed agent-label hash and do not alter human entries during import.


## D1–D3: selected runs and repeat budget

- **D1:** The cause of the legacy interruption is unknown: its historical logs are absent from the present raw snapshot. The newer original run completed all 45 available targets and accounts for 276 case-tool units: 258 tool outputs, 12 recorded shared-compile short-circuits, and six unavailable SignFp units. No rerun is needed to account for those units; short-circuits remain failures, not successful analyses. Revisit only if new evidence or a separately justified experiment becomes available.
- **D2:** Select the homogeneous newer direct run of all 46 cases rather than merge the older 30- and 16-case batches. Both selected mode summaries record the same manifest, source commit and local image ID; the image ID is not a verified registry digest. Older batches remain historical alternatives.
- **D3:** Use the recorded single-run baseline. The centrally recorded baseline seed is unknown; per-execution zkFuzz seeds are recovered from tool stdout when present. No independent repeat seeds can be inferred. Three seeded repeats would require a separately budgeted feasibility and runtime assessment; no repeat results are claimed. This limits stochastic reproducibility, and a future repeat experiment can add independently identified runs without changing the baseline.

## Direct-source blind-rating restart

- **Decision:** Discard both subsequent rater attempts and the separate tool-documentation agent's work for this analysis; restart blind rating in fresh contexts with direct URLs from `labels/primary_source_index.csv` and no general web searches or snippets. The tool-documentation branch `analysis/tool-documentation-research@682c7fb` is quarantined and is not merged or used for hypotheses.
- **Alternatives:** Continue with either exposed rater, reuse its drafts, or use the quarantined documentation; retain general search with a warning.
- **Rationale:** Search previews can disclose case classifications or evaluation information without opening a page. An overly broad local read can similarly expose an external result summary. Fresh contexts and a manifest-derived direct-source index reduce these exposure paths. Blank entries remain unverified, and links are candidates rather than independently verified evidence.
- **Results impact:** Neither discarded rater contributes labels; the quarantined documentation does not inform hypotheses. The restriction can leave some case fields unverified and does not establish independent human agreement.
- **Reversibility:** Preserve the incident records and quarantined branch as audit history. A future protocol revision may add independently checked direct sources with a documented rationale; it must not silently reuse the discarded work.

## Mechanical preregistration gate

- **Decision:** Reserve `results/`, `figures/`, and `reports/` for analysis artifacts and run `scripts/check_prereg.sh` as the first recipe command of `make all`, before the recursive format/lint invocation. A missing freeze tag permits only the explicitly documented pre-existing paths; an existing tag must be a commit ancestor of HEAD. Once tagged, working, staged and committed `hypotheses/hypotheses.yaml` must match the tagged bytes.
- **Alternatives:** Use an advisory reminder, infer aggregate meaning by reading result contents, or put the gate alongside parallel Make prerequisites.
- **Rationale:** A filename inventory preserves the pre-analysis restriction and includes ignored artifacts. Recipe ordering prevents `make -j all` from starting downstream prerequisites before the gate succeeds. Git-fixture tests exercise the gate without exposing actual outcomes.
- **Results impact:** The gate creates no outcomes and does not freeze hypotheses itself. `results/runs.csv` and three exact pre-existing non-family report paths remain exempt; those report paths must not be repurposed for aggregates. All family-by-method/tool outputs must use reserved paths. The gate cannot prevent arbitrary scripts, terminal inspection, external paths, tag rewriting, or aggregates hidden in exempt files; this is a build-entry safeguard rather than an isolation boundary.
- **Reversibility:** Change output path policy only through a reviewed, documented protocol revision. Keep `hypotheses-frozen` immutable; a hypothesis change after freezing requires an explicit deviation record and a separate reviewed study plan, rather than silently updating the tag or file.

## SignFp source quarantine and blind-rater restart

- **Decision:** Discard Rater A v2 and quarantine the manifest-linked SignFp issue; retain the permitted source-code URL and restart the rater in a fresh context.
- **Alternatives:** Continue the exposed attempt or retain the issue as an allowed source.
- **Rationale:** The rater disclosed an analyzer verification result in the otherwise permitted issue. A direct primary URL alone does not guarantee a result-free document.
- **Results impact:** The attempt produced no labels CSV or commit and contributes no labels. The issue exclusion may leave claims unverified.
- **Reversibility:** Preserve the incident record; a future reviewed protocol may reconsider the source while documenting its reasoning and maintaining an uncontaminated rating context.

## Ekubo exposure and direct-source screening

- **Decision:** Discard Rater A v3 and Rater B v2, quarantine the Ekubo issue, retain the indexed code URL, and withhold direct primary URLs that screening cannot establish as suitable. Record the non-blind screening in `labels/source_screening_log.csv`; do not provide that log to raters. Do not download PDFs into a sparse rater worktree.
- **Alternatives:** Continue either exposed context, reuse the transient files, or permit sources based only on their primary status.
- **Rationale:** Both raters encountered an analyzer attribution and witness on the issue page. Automated direct-page extraction can flag screening terms but may be incomplete, so an absence of terms does not establish safety.
- **Results impact:** Neither attempt produced a labels CSV or commit; neither contributes labels. Withheld sources may leave fields unverified. Rater B's transient PDF and text files remain in the discarded worktree as incident evidence and must not be reused.
- **Reversibility:** Preserve the discarded worktrees and screening log for audit. A future complete non-blind review may restore specific direct URLs with documented evidence and a fresh rater context.

Audit reports can contain their own proof or witness without exposing study outputs. A screening-term match alone establishes neither an analyzer result nor a study result; documents with incomplete screening remain `UNVERIFIED`. The named-analyzer exposures reported for Ekubo and SignFp remain quarantined.

A bounded follow-up retrieved five pinned auditor PDFs directly via the GitHub connector. Two passed automated screening of extracted text on every page and OCR of embedded images, and their direct URLs were restored. The other three remain withheld because analyzer terms occurred or text coverage was incomplete. Extraction and OCR have limits; see the non-blind screening log.

## Clean-checkout Phase 1 raw input hydration

- **Decision:** Commit `scripts/detection_gap/raw_inputs.json`, a per-file size/SHA-256 inventory of the parser's exact selected inputs and evidence references, and a standard-library `hydrate_raw.py` that accepts an external immutable snapshot or original output root. Verify every selected byte before creating checkout-local symlinks; never overlay an existing destination or modify source bytes or permissions.
- **Alternatives:** Commit the approximately 70 GB snapshot, copy all of it into every worktree, link whole run directories without checking bytes, or silently regenerate missing evidence by running analyzers.
- **Rationale:** The parser opens 1,021 JSON files totaling 1,844,206,631 bytes; 538 additional evidence references total 899,300,310 bytes. The exact 1,559-file subset is 2,743,506,941 bytes and excludes large compilation artifacts. The committed inventory preserves the original `SHA256SUMS` hash (`f44b87ab72774f3233b0dd9f27375196208c6a141fee87ec85760afb23877f16`) as provenance. When source `SHA256SUMS` is available, all selected entries must match it in addition to the pinned hashes. Unselected files are outside this subset verification.
- **Results impact:** No raw byte, outcome, label, hypothesis, or family/tool aggregate is changed or created by hydration. Direct parser regeneration uses the same canonical `data/raw/output/` paths. A clean checkout still requires the selected external run bytes; the inventory cannot reconstruct them. Links require that the source persist at its absolute path, and retain the source filesystem's permissions. Source read-only protection is the custodian's responsibility; the script never chmods it.
- **Reversibility:** The helper creates only ignored local links after verification and refuses to replace existing evidence. A future parser input change must explicitly update and review this inventory and its documented byte totals; do not broaden the selection silently.

## 2026-12-06 — Optional blind human-validation sample

Decision: add a separate, nonblocking 15-ID validation pack with deterministic seed 20261206, selecting eight of the 16 manifest `manual` cases and seven of the 30 `zkbugs` cases. Inputs are limited to the case manifest, the 46-ID empty template, and the blind rater protocol; no rater labels, outcomes, case metadata, or hypotheses inform selection. Source metadata does not independently prove authorship.

Alternatives: a simple random 15-case sample would not ensure manual-case coverage; reviewing all 46 would increase reviewer effort; omitting validation remains acceptable because this check is optional. Stratified sampling provides predictable manual coverage within the requested small review budget. Canonical sorting, fixed draw order, and a local seeded generator make selection reproducible.

Results impact: none on the main study. The pack contains no labels, findings, or class aggregates and does not change hypotheses, primary labels, or conclusions. Oversampling means the sample must not be interpreted as a population-representative estimate. Any subsequent comparison needs its own analysis plan and timing record.

Reversibility: the validation directory and this decision/progress entry can be removed without changing main-study artifacts. Regeneration is explicit; unexpected source populations fail rather than silently changing the design.

## 2026-12-06 — Bounded patched-control pilot

Decision: retain `not_run` for the two assessed Privacy Pools patched candidates and select zero validated controls. The English [feasibility report](../reports/detection-gap/patched-control-pilot-feasibility.md) records local immutable revisions, source comparison, dependency checks and case-specific blockers; the earlier Telepathy `not_run` decisions remain. The direct wrappers name a removed template, and although the original entrypoint retains its interface, the fix changes the comparator's range and zero behavior. Equivalent interpretation and expected behavior have not been demonstrated.

Alternatives: rename the direct template, run the full original without a domain and witness check, or treat a reported remediation as a control. Each would leave comparability or the intended behavior unverified. No analyzer, compiler or witness tool ran; no false-alarm judgment, patched run row, or aggregate follows. This bounded result does not rule out a future control. A later study can validate paired witnesses, boundary behavior and runtime with recorded provenance before running relevant tools, without changing baseline evidence.

## Primary report recovery for the blind source index

A non-blind curator retrieved all 28 distinct manifest URLs for the 35 cases that lacked a direct report. The curator followed corpus pointers only to identify original publications. The rater-facing index now includes 18 additional case citations with a finding, section or physical PDF page. The 11 previous report citations remain in place. Seventeen cases still lack an eligible report. Screening records, including withheld URLs, stay in the non-blind log.

For PDFs the curator screened the full extracted text, embedded images and link annotations, or established byte identity to an already screened PDF. For static articles and pinned project audit documents the curator screened the complete returned text. Full GitHub issue timelines can add later study links to otherwise suitable original reports. The log records these exposures and retains the SignFp and Ekubo quarantines. Content hashes describe the observed versions of mutable publications. Automated extraction and OCR can miss text.

The curator also retrieved the existing pinned source links for these cases. Twenty-three case rows point to files that instantiate an included template and contain no template definition. The index identifies those wrappers. A wrapper alone cannot establish what the included implementation enforces. No rater label was created or revised during this review.

## 2026-12-06 — SoK reference population

- **Decision** — Use the USENIX proceedings tables for the 141-case layer, class, root-cause, and impact counts. Derive circuit framework counts from the authors’ export by selecting its classified Circuit rows. Retain the literal framework labels and one blank. Record direct working-taxonomy links at the category level.
- **Alternatives** — Use only the proceedings prose, include all 172 export rows, or force every SoK category into one of the six working families.
- **Rationale** — The 141 classified export rows reconcile with the proceedings tables. The current public sheet also contains 31 unclassified rows. Table 3 and the export agree on circuit impacts, resolving which figures to use given the conflicting prose in §5.
- **Results impact** — The reference supports matched descriptive comparisons once observation units, eligibility and categories have been harmonized. Working-family overlap and absent mappings prevent using these rows as six exhaustive family weights.
- **Reversibility** — The CSV, provenance note, and verifier can be revised independently of study outputs. Record any new source snapshot and reconcile discrepancies with the cited tables before replacing counts.

## 2026-12-06 — Phase 5 final metadata contract

- **Decision** — Join the committed case metadata to the 46 benchmark IDs and check source assignments against the manifest at `hypotheses-frozen`. Use `label_confidence` for confidence strata. Preserve `UNVERIFIED` families in corpus counts. For patched controls, require explicit `patched_control_validated=yes` from independent review. D8 blank outcomes still require a review status and reason.
- **Alternatives** — Infer family from case names, treat reported fix references as validated controls, or drop unresolved labels without accounting for them.
- **Rationale** — Source or cohort drift changes denominators. The candidate fix flag establishes a reference for review. Control eligibility requires verification of the repair and behavior at the analyzed interface.
- **Results impact** — The current metadata qualifies zero patched controls. Synthetic tests exercise the schema and validation. Empirical analysis awaits final adjudicated runs.
- **Reversibility** — Revert the Phase 5 adapter independently of the case labels, frozen hypotheses and run evidence. Later control validation can be supplied through the optional field in a reviewed metadata input, with its supporting evidence recorded alongside the control decision.

## Dobór źródłowych studiów przypadku przed odczytem wyników detekcji

- **Decyzja.** Do opisów wybrano po jednym przypadku z rodzin A, B, D i E — Self (#02), ZK Email (§3.9), ZKsync SSO („Non-Determinism of Some Inputs”) oraz Arianee (V-ARIA-VUL-001).
- **Alternatywy i uzasadnienie.** Rozważono przykłady A, B i D z Panther Protocol, a w rodzinie E również Privacy Pools (M-01). Wybrany zestaw obejmuje cztery projekty i różne zadania bezpieczeństwa. Arianee dostarcza udokumentowanego przykładu krytycznego ryzyka związanego z brakiem wspólnej intencji dwóch dowodów. Privacy Pools dokumentuje rozbieżną klasyfikację transakcji na granicy kontraktu i obwodu. Pełne identyfikatory, kryteria oraz odnośniki do ustaleń zawiera [opis doboru](case_studies/SELECTION.md).
- **Wpływ na wyniki.** Decyzja określa przypadki omawiane jakościowo. Dobór wykonano na podstawie metadanych i raportów pierwotnych przed odczytem wyników narzędzi i agregatów. Nie stanowi podstawy do wnioskowania o częstości rodzin ani skuteczności narzędzi.
- **Odwracalność.** Zestaw opisów można zaktualizować w osobnej, datowanej decyzji z uzasadnieniem. Zmiana po poznaniu wyników wymaga oznaczenia doboru jako dokonanego po analizie wyników.

## 2026-12-06 — Phase 2 candidate fix reference corrections

- **Decision** — Record two upstream ZKELLA candidate fix references in the current patch ledger, update the corresponding manifest flags, and regenerate the final case metadata. The independent review confirmed the exact commits via their public metadata and the project audit. [Non-membership adjacency](https://github.com/ZKELLA-org/zkella/commit/1eb2df129ec13dbd9f86bd80d538b2bd4becdb8d) · [Note-owner nullifier binding](https://github.com/ZKELLA-org/zkella/commit/bd731d46443620abb2c2bfba529c7262308558b7)
- **Alternatives** — Preserve the original unresolved flags in current metadata, or rebuild the historical run ledger using the newly located references.
- **Rationale** — The compliance repair revision identifies the second-review fix and modifies the relevant circuit. The note-owner revision explicitly identifies the owner/nullifier repair and modifies the shared owner and commitment circuits. Current metadata records that evidence. Historical normalization uses an immutable copy of the original patch ledger at `816d4c927659b277ac20fcbf25095bbebd2c8f89`. Its SHA-256 is `4e00ba0ca668ecd1d32da8f1628a3afd2eababc1a0bc376c2674335c614db10f`. Reproduce the archived normalization with `python3 scripts/detection_gap/parse_runs.py --patched-map data/patched_map_at_normalization.csv`. This file is also the parser default. [Normalization input](../data/patched_map_at_normalization.csv)
- **Results impact** — The current candidate count increases from 36 to 38. The validated patched-control subset remains empty, and the tool false-alarm denominator is unchanged. The source split, classifications, and κ estimates are unchanged. [Independent Phase 2 review](label_independent_review.md)
- **Reversibility** — Revert the two ledger and manifest rows and regenerate `data/cases_meta.csv` to reverse the current metadata correction. Keep the historical normalization input available under its recorded hash so future revisions to current candidate metadata can be made independently.

## 2026-12-06 — Primary detection adjudication

**Decision:** Preserve 173 resolved semantic judgments and 158 explicitly unresolved judgments from the 331-row review queue; retain all mechanical failures and unattempted runs. **Alternatives:** Treat all nominal negatives as misses, treat every warning as a detection, or drop unresolved rows. **Rationale:** Native evidence and the frozen proxy-property criteria support only the documented case-specific attributions. **Results impact:** Strict and loose totals use supported matches only; unresolved rows remain in the denominator and are reported separately. **Reversibility:** The decision log and raw archive permit a versioned independent rejudgment without modifying the original evidence.

One primary reviewer applied the [frozen criteria](04_detection_criteria.md) to all 331 vulnerable-input reports and nominal completed negatives. The [adjudication log](../review/adjudication_log.csv) is the decision record. Each row cites an authenticated native transcript and line, a run target, and a case metadata row that identifies the independently documented obligation or its evidentiary gap. The source inventory, staged files, entrypoint, field and main parameterization were checked. Compiled output counts refer to the R1CS main interface. CIVER checks components, and Circomspect checks source. The R1CS output count alone establishes neither tool's coverage.

The [final ledger](../results/runs_final.csv) preserves execution outcomes, findings counts, failure types, input scope, provenance, and notes. A resolved semantic negative carries threshold flags 0/0. Strict detections carry 1/1 and loose-only detections 0/1. Blank flags indicate an unresolved or mechanically classified run. All 552 patched slots remain unattempted. The number of attempted, independently validated patched controls is zero.

The four nominal ConsCS negatives below have an empty result on line 2, the time sentinel 99999999 on line 3, and no counterexample on line 4. Each decision remains blank with review status `unresolved`. The native text does not establish a solver verdict or a measured runtime of that duration. The normalized input retains its original values.

- [Base64 decoded length, direct](../data/raw/output/circom-security-direct-20261206T013713Z/koukyosyumei_unconstrained_base64_decoded_len/direct/conscs/raw.txt)
- [Base64 decoded length, original](../data/raw/output/circom-security-original-20261206T013713Z/koukyosyumei_unconstrained_base64_decoded_len/original/conscs/raw.txt)
- [Overlapping invitation-code regex, direct](../data/raw/output/circom-security-direct-20261206T013713Z/matterlabs_emailauth_fails_with_overlapping_invitation_code_regex/direct/conscs/raw.txt)
- [From-header anchoring, direct](../data/raw/output/circom-security-direct-20261206T013713Z/matterlabs_fromaddrregex_allows_email_address_spoofing/direct/conscs/raw.txt)

A localized Ecne proof failure received at most a loose match, supported by independent evidence of ambiguity at the same relation. An isolated output pair did not establish attribution of an enclosing project's uniqueness proof failure. Native reports for the 17 cases with unverified historical mechanisms retain their run evidence and unresolved semantic decisions. An empty linter report on a wrapper left the decision unresolved when a relevant rule existed but there was insufficient evidence that the linter assessed the imported focal construct. The five bounded-search misses record the result of the configured search. Independent rejudgment is a separate step.

## 2026-12-06 — Odtwarzanie analizy z zewnętrznej migawki

- **Decyzja:** `make all` zaczyna od bramki prerejestracji, wymaga pełnej zewnętrznej migawki `RAW_SOURCE`, sprawdza jej przypięty spis SHA-256 i 1559 przypiętych plików wejściowych, a w czystym checkoutcie tworzy jeden link do pełnej migawki. Odtwarza normalizację i kolejkę w katalogu tymczasowym oraz porównuje je bajtowo z commitami. Sprawdza też decyzje etykietujące i ostateczny join bez ich nadpisania. Endpointy P5–P7 muszą być bajtowo zgodne z zapisem; endpointy P1–P4/P8 są generowane ponownie przed analizą fazy 5. Tryb `--verify-only` wykonuje kontrole bez publikowania wyników pochodnych lub agregacji.
- **Alternatywy:** Polegać wyłącznie na już zapisanych CSV, ponownie uruchamiać narzędzia, kopiować 75,6 GB do każdego checkoutu albo używać wyłącznie 1559 linkowanych plików także do oceny natywnego przebiegu.
- **Uzasadnienie:** Sprawdzanie bajtowej zgodności oddziela odtwarzalne przekształcenia od ręcznych osądów. Selektywne linkowanie wystarcza do parsera, lecz P5–P8 i ocena detekcji wymagają innych plików pełnego archiwum. Ponowne uruchomienie narzędzi zmieniłoby doświadczenie i wymagałoby obrazu, którego Dockerfile nie pinuje w pełni.
- **Wpływ na wyniki:** Reprodukcja nie tworzy nowych obserwacji ani nie zmienia ocen. Brak pełnej migawki albo rozbieżność surowych lub zapisanych danych zatrzymuje `make all`; sama historia Git nie wystarcza do tego przebiegu. Endpoint naukowy jest liczony przed tabelami fazy 5, żeby statusy prognoz wynikały z ostatecznego joinu.
- **Odwracalność:** Skrypt i `Makefile` można zmienić w osobnym commicie po przejściu identycznych kontroli. Pochodne pliki można wygenerować ponownie; surowa migawka i ręczne decyzje pozostają niezmienione.

## 2026-12-06 — Reconcile the sealed independent detection review

- **Decision:** Preserve the first 331-row review as the historical primary assessment, the independently frozen 83-key sample and its 83 blind judgments, and apply the 11 evidence-specific reconciliations in `review/disagreement_resolution.csv`. Five primary unresolved decisions become `out_of_scope_by_design`; one primary `in_scope_missed` becomes unresolved. The other five primary decisions remain unchanged. The current final ledger is regenerated from the reconciled review log. Do not equate post-reconciliation consensus with independent agreement.
- **Alternatives:** Prefer the primary reviewer wholesale; prefer the independent reviewer wholesale; treat every disagreement as unresolved; or adjust the frozen scope criteria after seeing the disagreements.
- **Rationale:** Scope is determined by the documented proxy at the actual selected interface. A literal disabled verifier enable has no static rule requiring a live signature check; fixed-input uniqueness does not check the SSO nonce input-domain or representation collisions; a hash-fed Boolean gate has no Circomspect protocol-domain rule; and the direct Merkle selector is consumed but has no Boolean-domain source rule. Conversely the original strict ConsCS IsNum2Bits pair fixes the input and changes designated decomposition-bit outputs, directly demonstrating the audited witness malleability. The KYT zkFuzz 500-generation summary lacks evidence that a valid signed swap reached the gate, so it cannot establish a bounded in-scope miss. The remaining four out-of-scope primary decisions have independent specification or selected-input limitations. Each row cites its exact native evidence and source basis in the resolution ledger. The frozen hypotheses and pre-existing criteria were not changed.
- **Results impact:** Before reconciliation the two agents agreed on 72/83 sampled rows (86.75%; unweighted Cohen κ 0.7477). This is agent-agent agreement on clustered run cells, not human validation. The reconciled full 1,104-row ledger contains 5 strict detections, 3 additional loose detections, 165 out-of-scope, 4 in-scope misses, 215 tool failures, 558 not-run entries and 154 unresolved semantic rows. The final CSV SHA-256 is `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`. Raw outputs, eligibility, execution outcomes, labels and frozen hypotheses are unchanged. Case-study interpretations for the two affected selected cases reflect the revised row decisions.
- **Reversibility:** The pre-reconciliation log and final CSV remain in commit `f89ec42` ancestry; the independent record is unchanged. Revert this child commit and replay the primary log to restore its original table. Any future disagreement correction needs another versioned evidence row rather than silently editing the sealed independent judgments.

## 2026-12-06 — Ignore linked raw snapshot and name the reviewer accurately

- **Decision:** Ignore both a directory and a directory symlink at `data/raw` using `/data/raw` in `.gitignore`; describe the detection decisions in README as agent-adjudicated.
- **Alternatives:** Keep `/data/raw/` and tolerate an untracked symlink, or call the reviews human judgments.
- **Rationale:** Clean-checkout replay creates a symlink, which the trailing-slash rule does not ignore. The primary and independent reviewers were agents; the optional human-validation pack remains unanswered.
- **Results impact:** None. Raw bytes, labels, criteria, adjudications, and aggregate outputs are unchanged. The change prevents accidental staging of the external snapshot link and avoids overstating independence.
- **Reversibility:** Revert this documentation/ignore change if the replay layout changes, while preserving the explicit distinction between agent and human review.

## Reproducible Polish synthesis and sealed-review agreement

- **Decision:** Render `REPORT.md` with `scripts/detection_gap/generate_report.py` from the committed case, run, adjudication, Phase 5, operability and scientific endpoint artifacts. The generator rejects a scientific P8 join whose `runs_final_sha256` differs from the final run CSV. Its `--check` mode recomputes every Phase 5 CSV before comparing the report byte for byte. It presents both empirical attribution and the frozen family–method proxy matrix, keeping unresolved observations separate.
- **Alternatives considered:** Hand-edit counts in a prose report, cite tables without a synthesis, or allow the report to use an endpoint file produced before the final adjudication.
- **Rationale:** These alternatives can silently leave stale numbers or conflate theoretical proxy capability with a detected focal defect. Recomputed tables and the final-run hash make the published numeric text auditable without changing scores.
- **Impact on results:** No label, tool run, denominator, hypothesis or detection decision changes. Decimal commas and Polish prose change presentation only. The exploratory SoK interval remains an assumption scenario, and the backend F contribution is explicitly marked as assumption-only with no empirical Wilson interval.
- **Reversibility:** Regenerate the report after any independently justified change to the input artifacts; preserve older commits and the frozen hypotheses. A future thesis layout can reuse the same verified tables.

- **Decision:** Compute independent-review agreement against the primary decisions *before* reconciliation. For the disagreements, recover the original primary decision from `review/disagreement_resolution.csv`; for all other sampled rows use the retained primary log. Verify that every resolution row's final decision matches the current log.
- **Alternatives considered:** Compare the independent rating with the corrected current log, or report only the post-reconciliation consensus.
- **Rationale:** The corrected log already incorporates the independent review. Comparing it with that review would overstate independent agreement and erase the observed eleven disagreements.
- **Impact on results:** The reported 72/83 exact agreement describes the sealed pre-reconciliation ratings. It is an agent–agent diagnostic, not human reliability. Final detection scores continue to use the reconciled run ledger.
- **Reversibility:** The sealed sample, independent judgments, original and final decisions remain committed separately; the comparison can be recomputed or restated without changing any source evidence.

## 2026-12-06 — Include the Polish report in one-command replay

- **Decision:** After verified raw replay, endpoint generation and Phase 5 analysis, `make all` calls `generate_report.py --write` against the generated analysis directory.
- **Alternatives:** Leave report generation as a separate manual command, or embed report prose directly in `analyze.py`.
- **Rationale:** The published report must be derived from the exact final ledger and analysis artifacts in the same execution. The dedicated generator retains its own byte-identity `--check` path.
- **Results impact:** No scoring or scientific result changes. A replay now updates `REPORT.md` only after all upstream checks and analysis complete.
- **Reversibility:** Remove this final orchestration call in a later version while preserving the report generator and committed report.
