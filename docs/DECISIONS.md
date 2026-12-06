# Case provenance and patch metadata decisions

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
