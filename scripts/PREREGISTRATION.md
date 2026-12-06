# Preregistration gate

Run `sh scripts/check_prereg.sh` or `make prereg-check` from the repository
(`sh` also works from subdirectories when given the script's full path).
The script needs Git and Python 3 and does not generate analysis outputs.
`make all` executes this gate first, then invokes its existing format/lint work.
The gate is a recipe command rather than a parallel prerequisite, so `make -j all`
cannot launch that downstream work ahead of it. Explicit independent Make targets
remain independent; do not combine them with `all` to bypass the ordering rule.

## Before freezing

A clean pretag checkout succeeds, including one without a hypotheses file.
All family-by-method/tool aggregate results, figures and reports **must** be written
under `results/`, `figures/` or `reports/`. Before the tag exists, every artifact
under those directories fails the gate, including untracked and ignored files,
nested files, symbolic links and index entries whose working copies were deleted.
Empty ordinary directories are allowed. The only exact-path exceptions are:

- `results/runs.csv`: the normalized case/tool/mode/version long table, not a family aggregate.
- `reports/circom-direct-evaluation.md`: pre-existing report outside this family analysis.
- `reports/circom-direct-experiment.md`: pre-existing report outside this family analysis.
- `reports/detection-gap/telepathy-patched-control-feasibility.md`: pre-existing feasibility report.

Do not repurpose exempt reports for new family aggregates. The gate inventories
artifact paths and does not open their contents. It does not infer artifact meaning
from a filename. New reports need a freeze even if their names omit `family`.

## Freeze and later checks

After independent hypothesis preparation and review, commit
`hypotheses/hypotheses.yaml` and create the immutable `hypotheses-frozen` tag on
that reviewed commit. This gate does not create the file or tag and does not certify
that review took place. Lightweight and annotated tags are both supported.

If the tag exists, it must resolve to a commit that is an ancestor of current HEAD;
a tag on a future or unrelated commit fails, even when no artifacts exist.
The hypotheses file must exist in the tag, HEAD and index, and its working copy
must be a regular file. All four copies must be byte-equivalent, including line
endings. This catches staged or committed changes hidden by a restored working
copy. Post-freeze artifacts are permitted only after those checks succeed.

Each failure exits nonzero and explains the failed condition. Missing Git state,
invalid tag targets and unavailable required hypotheses fail closed. No tag is
created or moved, and no files are changed by the check.

## Scope and verification

This gate enforces the declared build entry point and output-path contract. It
cannot detect aggregates saved to arbitrary other paths, embedded in exempt files,
viewed in a terminal, or created by bypassing the Make target. It does not prove
historical absence of aggregates or protect shared Git tags from rewriting.
Keep the freeze tag immutable and retain independent access controls and review.

Run only the synthetic fixtures to verify the gate without touching raw results:

```sh
python3 -m unittest discover -s tests/detection_gap -p test_prereg_gate.py -v
```

The Make ordering test checks the recipe without executing `make all` or any
downstream analysis. No corpus, labels, raw tool results or aggregates are inputs
to this test suite.
