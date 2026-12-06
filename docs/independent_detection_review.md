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

## Verification

Run the following commands at the repository root with the immutable native snapshot mounted under `data/raw`.

```sh
python3 scripts/detection_gap/independent_review.py validate
python3 -m unittest discover -s tests/detection_gap -p test_independent_review.py
```

Validation recomputes the draw, checks the frozen digest, joins all 83 decisions to the queue and case records, and verifies native paths, line markers, target identity, local sources and inclusive threshold flags. External URLs are provenance references. Validation uses local evidence and requires no network access. The `freeze` command creates a missing sample with exclusive file creation.
