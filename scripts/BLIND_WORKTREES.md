# Blind worktree materialization

`scripts/blind_worktree.py` creates a new branch at a specified base commit using a non-cone sparse checkout of exact file paths. It refuses missing or symlinked inputs, pre-existing output paths, forbidden path names and unexpected materialized files. Rater templates must contain exactly a `case_id` header and 46 unique IDs, with no other columns. Run the verifier immediately before dispatch and after work; it rejects unlisted files, including untracked or ignored files. Rater outputs are restricted to the designated rater's CSV.

After the protocol, template and taxonomy are committed to the integration branch, from a checkout containing this script run (substitute the actual protocol path):

```sh
python3 scripts/blind_worktree.py create --role a --base thesis/detection-gap-analysis --branch labels/rater-a-sok-taxonomy --worktree /private/tmp/zkhydra-rater-a --protocol labels/02_labeling_protocol.md
python3 scripts/blind_worktree.py create --role b --base thesis/detection-gap-analysis --branch labels/rater-b-sok-taxonomy --worktree /private/tmp/zkhydra-rater-b --protocol labels/02_labeling_protocol.md
python3 scripts/blind_worktree.py verify --role a --worktree /private/tmp/zkhydra-rater-a --protocol labels/02_labeling_protocol.md
python3 scripts/blind_worktree.py verify --role b --worktree /private/tmp/zkhydra-rater-b --protocol labels/02_labeling_protocol.md
```

For hypotheses, create a reviewed plain text manifest with one exact relative tool-source or documentation path per line. The manifest must itself be stored outside the worktree. Declare each new output file explicitly, repeating `--output` as needed, and supply identical arguments for verification:

```sh
python3 scripts/blind_worktree.py create --role hypothesis --base thesis/detection-gap-analysis --branch analysis/tool-properties-and-hypotheses --worktree /private/tmp/zkhydra-hypotheses --manifest /private/tmp/hypothesis-inputs.txt --output hypotheses/hypotheses.yaml --output docs/03_tool_properties.md
python3 scripts/blind_worktree.py verify --role hypothesis --worktree /private/tmp/zkhydra-hypotheses --manifest /private/tmp/hypothesis-inputs.txt --output hypotheses/hypotheses.yaml --output docs/03_tool_properties.md
```

Review the manifest and allowed input contents for result leakage before dispatch: filename checks cannot detect a result embedded in an otherwise allowed document. If creation fails after Git creates a worktree, inspect and remove that incomplete worktree explicitly; no cleanup is automatic.

**Boundary:** this checks materialized files, not OS-level access. Git's shared object database, refs, repository history and other host paths remain accessible through the worktree and filesystem. It does not prevent an agent from reading them or changing its checkout. Strong access control requires a separate sandbox restricting filesystem and Git access to sanitized inputs; do not describe sparse checkout alone as such a sandbox. Authored cases needing code and descriptions require separately sanitized inputs and an explicit protocol amendment; the rater worktrees above intentionally include only the prescribed five inputs.
