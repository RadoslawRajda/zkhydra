# Independent detection adjudication

The sampling frame comprised the 331 pending vulnerable-input rows in the preliminary review queue. The unit was a unique tuple of case ID, tool, mode and version. This was a simple random sample of rows. Cases and tools could occur more than once. The sample covers 83 rows from 38 cases.

## Sample and blinding

The reviewer verified the checkout branch and the absence of the primary decision CSVs before opening the queue. The sampling program sorted keys lexicographically by all four fields, used Python's `random.Random(20261206).sample` to draw 83 without replacement, then sorted the drawn keys for storage. The sample size is the ceiling of 331 divided by four. The program consulted only the keys and pending status. The draw used CPython 3.11.0.

Commit `bcaadb0` froze the keys before adjudication. The SHA-256 digest of `review/independent_sample.csv` is `e545876d56b536b7ec3c26c8d9f91f26f95f3ee8fa85ecc05fae036592c36066`. The review used the independent worktree, the immutable native-output snapshot and the cited pinned sources. Primary run judgments, the historical decision directory in the snapshot and other worktrees were outside the review inputs.

## Evidence and decisions

Each row identifies its native log, a one-based line and a literal marker. The reader can inspect the complete run, including paired assignments and additional diagnostics, around this marker. Each target pointer identifies the case, mode, compiler field and selected entrypoint. The case-metadata and source-index pointers resolve by case ID. The indexed URL can be an audit, an original source or a screened wrapper. In 11 rows the index had no qualifying URL. The case-metadata record explains the evidence gap.

The reviewer used the independently sourced focal obligation and the selected component or relation to interpret the configured tool property. The criteria in `docs/04_detection_criteria.md`, the adapter descriptions in `docs/03_tool_properties.md` and the frozen family–tool cells supplied the decision rules. Native source warnings required a site-specific causal link. Solver judgments distinguished component and whole-relation checks. Ecne proof failures required corroboration at the focal relation for loose credit. An absent native verdict and a sole `NOT SURE` both preclude a completed negative. The two empty ConsCS result fields in this sample had no explicit solver verdict and no documented cause. Their rows retain the uncertainty.

For direct and original inputs, the reviewer compared the recorded target with the manifest, available source and the cited audit finding. The evidence records distinguish a wrapper that omits an operation from an applicable property that cannot express the operation. Examples include the isolated invitation-code recognizer, which omits the combined masking logic, and the original non-membership circuit, whose two Merkle checks accept or reject input paths without exporting a result that measures their adjacency. For the IsNum2Bits judgments, the paired assignments and the unresolved Ecne signal names refer to the same four-bit wrapper. The ConsCS pair varies the decomposition and leaves the width predicate unchanged.

The independent CSV uses the D8 vocabulary. An empty outcome, an `unresolved` status and a row-specific reason record gaps in source attribution, interface reachability, native interpretation or checked scope. All unverified case-family assignments remain unresolved. The confidence field describes confidence in focal attribution and scope. Low confidence accompanies unresolved attribution. The strict and inclusive loose flags use `yes` or `no` for adjudicated rows and are empty for unresolved rows.

## Agreement and reconciliation

The sealed independent decisions agree with the original primary review on **72 of 83** sampled rows (86.75%). Treating an empty decision as `unresolved`, the unweighted Cohen κ is **0.7477**. The pre-reconciliation cross-tabulation is 39 unresolved/unresolved, 32 out-of-scope/out-of-scope, 1 loose/loose, 5 primary unresolved versus independent out-of-scope, 4 primary out-of-scope versus independent unresolved, 1 primary strict versus independent loose, and 1 primary in-scope miss versus independent unresolved. These are two agent judgments on sampled run cells, not independent human validation; several cells belong to the same case.

All 11 disagreements were reconciled against the native logs, selected inputs, frozen proxy definitions and available case sources. The immutable [resolution ledger](../review/disagreement_resolution.csv) preserves both original decisions and records the final decision, reason and evidence for each key. Six primary decisions changed: five unresolved records became `out_of_scope_by_design`, and the KYT zkFuzz direct `in_scope_missed` became unresolved because the 500-generation log does not establish that a valid signed swap reached the affected gate. The Oxor IsNum2Bits ConsCS direct result remains `detected_strict`: its archived counterexample fixes the sole input and changes four designated output bits at the audited assignment. The other four primary decisions remain out of scope. The 83 reconciled sample rows now contain 41 out-of-scope, 40 unresolved, one strict detection and one loose detection. This final distribution is an adjudicated product and must not be reported as independent agreement.

The reconciled 1,104-row final table has SHA-256 `534a8277eee9fb49f3e29e5ad12473c8c69f976a4d9f95a5027f8a2669538d4a`. The original primary table remains recoverable from the parent commit; the independent CSV and frozen sample are unchanged. Replaying `finalize_detection_review.py` validates all 331 semantic decisions and 1,104 run keys against the archived evidence. The two affected case-study tables were updated to reflect the reconciled direct decisions.

## Verification

Run the following commands at the repository root with the immutable native snapshot mounted under `data/raw`.

```sh
python3 scripts/detection_gap/independent_review.py validate
python3 -m unittest discover -s tests/detection_gap -p test_independent_review.py
```

Validation recomputes the draw, checks the frozen digest, joins all 83 decisions to the queue and case records, and verifies native paths, line markers, target identity, local sources and inclusive threshold flags. External URLs are provenance references. Validation uses local evidence and requires no network access. The `freeze` command creates a missing sample with exclusive file creation.
