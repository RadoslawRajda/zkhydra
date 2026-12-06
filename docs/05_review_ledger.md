# Preliminary Phase 4 review ledger

Generate the mechanical ledger and semantic review queue with:

```sh
python3 scripts/detection_gap/build_review_ledger.py
python3 -m pytest -q tests/detection_gap/test_build_review_ledger.py
```

The builder reads only `results/runs.csv` and `data/cases_manifest.csv`.
It uses the normalized-run validator to require the complete 46 × 6 × 2 × 2
grid, unique case/tool/mode/version keys, blank input adjudications, and valid
recorded execution provenance. It does not read `data/cases_meta.csv`, rater
labels, case families, or raw findings. The criteria in
[04_detection_criteria.md](04_detection_criteria.md) and the hypotheses frozen
at `hypotheses-frozen` govern subsequent human review; no frozen prediction
is evaluated by this builder.

## File contract

`review/run_ledger.csv` is a **preliminary**, regenerable preparation ledger,
not a completed adjudication. It contains all 1,104 normalized rows.
`review/review_queue.csv` contains exactly its 331 pending rows, including
both `reported` and `no_report` runs. Every queue row carries the full run
key, original raw evidence path, provenance, execution details, review reason
and semantic review prompts. Queue rows have blank `adjudicated_outcome`.
A raw report does not imply a detection, and a completed negative does not
imply a miss or an out-of-scope result.

Both files preserve every source column and value, including any additional
input columns, except that `adjudicated_outcome` is mechanically assigned
`tool_failure` or `not_run` when that is already the `raw_outcome`. They add:

| Column | Meaning |
| --- | --- |
| `ledger_status` | Always `preliminary`, including mechanically assigned rows. |
| `review_status` | `mechanical` for preserved failures and unattempted combinations; `pending` for all `reported` and `no_report` rows. |
| `review_reason` | Recorded execution reason for a mechanical assignment, or the semantic review still needed. |
| `review_prompts` | Common and adapter-specific review instructions on pending rows; blank on mechanical rows. These are instructions, not case-specific evidence or conclusions. |

The 552 patched combinations remain `not_run`, as do the six unavailable
original vulnerable inputs. Every recorded failure remains a failure,
including the 12 shared compilation short circuits with `compile_error` or
`timeout`: these were attempted combinations whose analyzers were not invoked.
Failure subtype, completeness, notes and evidence pointers remain unchanged.
The repeated `input_scope` describes the original variant under the Phase 1
contract; it is copied verbatim and is not a semantic scope assessment.
The builder assigns no strict/loose matches, scope judgments, misses, false
alarms or family/tool aggregates.

Rows sort lexicographically by `(case_id, tool, mode, version)`. Columns retain
input order with the four review columns appended. CSV output uses UTF-8,
standard CSV quoting and LF record endings. There are no timestamps or other
variable fields; identical inputs produce byte-identical files, even if input
row order changes. The test suite regenerates both files in a temporary
directory and compares them with the committed preliminary artifacts.

Use `--runs` and `--manifest` to select alternate normalized inputs and case
manifests, and `--ledger-output` and `--queue-output` for temporary destinations:

```sh
python3 scripts/detection_gap/build_review_ledger.py \
  --ledger-output /tmp/run_ledger.csv \
  --queue-output /tmp/review_queue.csv
```

Outputs must differ from each other and the two inputs. The builder rejects
an output named `runs_final.csv`, already-adjudicated inputs, and inputs
already carrying its review columns. It never writes `results/runs_final.csv`
or modifies corpus or raw evidence. Regeneration overwrites its output files;
retain human review evidence separately rather than editing these generated
artifacts in place. Final semantic decisions require independently established
case obligations, checked interfaces, native evidence, attribution and a
reviewer justification under the detection criteria.
