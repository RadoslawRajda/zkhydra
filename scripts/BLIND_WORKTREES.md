# Blind worktree materialization

`scripts/blind_worktree.py` creates a new branch at a specified base commit using a non-cone sparse checkout of exact file paths. It refuses missing or symlinked inputs, pre-existing output paths, forbidden path names and unexpected materialized files. Rater templates must contain exactly a `case_id` header and 46 unique IDs, with no other columns. Run the verifier immediately before dispatch and after work; it rejects unlisted files, including untracked or ignored files. Both rater roles also materialize `labels/primary_source_index.csv`; verification requires exactly the template’s 46 case IDs, the expected index columns, HTTPS URLs without prohibited zkbugs, evaluation, result, tool-output, config or README patterns. The sole zkbugs exception is a PDF directly under the manifest-pinned `reports/documents/` directory, and `UNVERIFIED` notes for blank URLs. These checks do not prove source relevance or accessibility. Rater outputs are restricted to the designated rater's CSV.

After the protocol, template and taxonomy are committed to the integration branch, from a checkout containing this script run:

```sh
python3 scripts/blind_worktree.py create --role a --base thesis/detection-gap-analysis --branch labels/rater-a-sok-taxonomy --worktree /private/tmp/zkhydra-rater-a --protocol labels/rater_protocol.md
python3 scripts/blind_worktree.py create --role b --base thesis/detection-gap-analysis --branch labels/rater-b-sok-taxonomy --worktree /private/tmp/zkhydra-rater-b --protocol labels/rater_protocol.md
python3 scripts/blind_worktree.py verify --role a --worktree /private/tmp/zkhydra-rater-a --protocol labels/rater_protocol.md
python3 scripts/blind_worktree.py verify --role b --worktree /private/tmp/zkhydra-rater-b --protocol labels/rater_protocol.md
```

For hypotheses, create a reviewed plain text manifest with one exact relative tool-source or documentation path per line. The manifest must itself be stored outside the worktree. Declare each new output file explicitly, repeating `--output` as needed, and supply identical arguments for verification:

```sh
python3 scripts/blind_worktree.py create --role hypothesis --base thesis/detection-gap-analysis --branch analysis/tool-properties-and-hypotheses --worktree /private/tmp/zkhydra-hypotheses --manifest /private/tmp/hypothesis-inputs.txt --output hypotheses/hypotheses.yaml --output docs/03_tool_properties.md
python3 scripts/blind_worktree.py verify --role hypothesis --worktree /private/tmp/zkhydra-hypotheses --manifest /private/tmp/hypothesis-inputs.txt --output hypotheses/hypotheses.yaml --output docs/03_tool_properties.md
```

Review the manifest and allowed input contents for result leakage before dispatch: filename checks cannot detect a result embedded in an otherwise allowed document. If creation fails after Git creates a worktree, inspect and remove that incomplete worktree explicitly; no cleanup is automatic.

**Boundary:** this checks materialized files, not OS-level access. Git's shared object database, refs, repository history and other host paths remain accessible through the worktree and filesystem. It does not prevent an agent from reading them or changing its checkout. Strong access control requires a separate sandbox restricting filesystem and Git access to sanitized inputs; do not describe sparse checkout alone as such a sandbox. Authored case code and descriptions are accessed through the public fork at the pinned commit as specified in the protocol, not materialized in the worktree. The same evidence restrictions apply to both raters. Network access must itself be constrained or monitored if stronger enforcement is needed; sparse checkout cannot enforce web browsing rules.

Git's sparse-checkout initialization enables `extensions.worktreeConfig`, and the script verifies that setting and explicitly sets `core.sparseCheckout` in the new worktree's configuration. Review tool README files as part of the hypothesis manifest; repository-root and case/corpus/zkbugs README paths are rejected. The manifest review remains necessary to exclude case-specific metadata and embedded results regardless of filenames.
