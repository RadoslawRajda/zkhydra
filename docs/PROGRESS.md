# Thesis progress

## Phase status

- Phase 0: integration branch and audit environment bootstrapped; prior audit and normalization history imported. Case manifest has 46 records and no vulnerability labels.
- Phase 1: prior normalization exists; three parser tests passed against a read-only APFS clone of the raw snapshot.
- Phase 2: blind setup prepared on `labels/blind-protocol-and-inputs`; rater dispatch, adjudication and validation pack pending. The case-ID-only template follows manifest order; both raters use `labels/rater_protocol.md` and identical evidence restrictions. Authored cases use permitted code and descriptions at public fork commit `2c632bd` and are flagged `authored_case`. Sparse checkout limits materialized files but does not isolate shared Git history, host paths or web access; stronger sandboxing is required for enforcement.
- Phases 3–7: pending. No class-level aggregates may be computed or inspected before the hypotheses are frozen and tagged.

## References and decisions

- Corpus base: `feat/blockchain-corpus` at `2c632bd2075f5da0add93a98044295eadf9816ee`; the requested `blockchain-corpus` name refers to this existing branch.
- Integration: `thesis/detection-gap-analysis`, initially based on that exact commit. Audit child: `analysis/repo-audit-and-environment`.
- Prior work imported with a merge from `research/detection-gap-normalization` at `0893c25ea0c41a33332db4bbe100959551b4ff11`; independent blind labels remain on `research/detection-gap-blind-labels-clean` at `00a038993da586e04e858d2c2fb26d78c8a437cf` and have not been merged.
- Raw data: primary `data/raw` is a read-only snapshot with `SHA256SUMS`; audit worktree holds a read-only APFS clone. Neither snapshot is tracked in Git. Case scope follows manifest availability and original entrypoint; patch availability is a documented candidate reference, not a validated patched control.
- Tracked results contain `results/runs.csv`; the audit worktree has no other results files or figures. This filename inventory does not establish that aggregates are absent elsewhere in external or ignored data.

## Open risks and next actions

- Enforce preregistration mechanically, isolate blind raters and the hypothesis work, and freeze reviewed hypotheses before class-level analysis.
- Verify raw checksums, normalization provenance, interrupted run diagnosis and feasible reruns; preserve run failures as data.
- Complete independent labels, adjudication, tool-property evidence, analysis, report and verification. Existing labels and their independence must not be overstated.
- No push has been attempted. Keep the primary dirty worktree, corpus and base branches unchanged.
