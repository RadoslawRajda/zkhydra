# Phase 1: normalized run records

`results/runs.csv` is a long table: one row per manifest case, tool, mode and version. Regenerate with `python3 scripts/detection_gap/parse_runs.py`; run `python3 -m unittest discover -s tests/detection_gap`. Python 3.11+ is required. The commands read the immutable local `data/raw/output/` snapshot, and never modify it. No vulnerability labels or class aggregates are inputs.

| Column | Meaning |
|---|---|
| `case_id`, `tool`, `method` | Manifest case, executable, and intended grouping: Circomspect static; Civer, ConsCS, Picus and Ecne symbolic; zkFuzz fuzzing. This grouping is not a verified capability or property claim. |
| `mode`, `version` | `direct` or `original`; `vulnerable` or `patched`. Only vulnerable runs are selected; patched rows are `not_run`, without assuming a patch exists. |
| `raw_outcome` | `reported`, `no_report`, `tool_failure`, or `not_run`. A report is an analyzer finding, not a match to the case or a confirmed vulnerability. |
| `adjudicated_outcome` | Always blank in Phase 1; reserved for Phase 4. |
| `failure_type` | `compile_error`, `timeout`, `unsupported_feature`, `crash`, `other`, or `none`. `other` includes indeterminate or unclassified errors; blank finding counts are unknown, not zero. |
| `n_findings` | Count from the tool's saved `results.json` on completed analyses; blank on failure or not run. |
| `raw_findings_path` | Repository-relative raw evidence (`raw.txt`, or shared compiler log for compilation short-circuits); blank if unavailable. |
| `runtime_s`, `tool_version` | Recorded tool output execution time and run metadata version, when present. Blank means not recorded, not zero. |
| `input_scope` | `full_project`, `local_wrapper`, `unavailable`. `full_project` means an upstream-project-derived entrypoint closure, not necessarily a whole staged repository. `local_wrapper` original inputs must be excluded from true original comparisons. For direct inputs the same entrypoint-origin convention is used, not a claim that direct equals original. |
| `run_id`, `notes`, `provenance` | Selected run directory, native outcome and limitations, and repository-relative `target.json` (or run summary for unavailable input). |

Normalization uses the six existing analyzer-specific parsers' saved `results.json`, together with recorded `target.json` outcomes and `tool_output.json` timing. It does not derive findings from generic text or reuse labels. The native parser semantics differ: Circomspect reports diagnostics; Civer weak-safety violations and partial timeouts; ConsCS constraint findings; Picus underconstrained signals; Ecne its final soundness verdict; zkFuzz counterexamples. A timeout or indeterminate analysis is a failure, even if a process exited successfully; a partial analysis with recorded findings is `reported` and its native status is retained in notes. Failure classification uses recorded outcome, not a zero exit code (Picus can succeed with code 8). Unknown failures are `other`, never silently clean. Findings still require separate relevance adjudication.

The 12 original artifact-consumer records whose shared compilation failed or timed out have no tool output: `target.json` records those precompile short-circuits. They are `tool_failure` with `compile_error` or `timeout`, and notes explicitly state the analyzer was not invoked. Original SignFp is unavailable and has six `not_run` rows. The validator requires the full 46 × 6 × 2 × 2 grid, unique keys, valid enums, explicit not-run reasons and blank adjudications; it rejects a mismatched manifest, image, git head or run tools.

## Snapshot inventory and provenance

The selected read-only source directories are `data/raw/output/circom-security-direct-20261206T013713Z` (46 targets, 276 tool outputs) and `data/raw/output/circom-security-original-20261206T013713Z` (45 targets, 258 tool outputs, plus the 12 documented short-circuits). Both `summary.json` files record git `2c632bd2075f5da0add93a98044295eadf9816ee`, image `sha256:2a439a6a810a6ee01726ae10410cf96b97bfc79e8250b00d055a9d4fd9b3cd79`, manifest SHA-256 `21092785b36fa7c320a46b459379891e2e633b8300c0203860488a5c99441e6d`, timeout 600 seconds and two jobs. The snapshot is a local copy-on-write clone of the primary checkout's `output/`; it is excluded from Git due to size. Preserve it as immutable evidence and restore it from that source before regeneration on another machine. The selected summaries provide the run identity; this does not assert a cryptographic hash of every snapshot file. Runtime tool version strings are incomplete in the run metadata. The `circom_civer` metadata version is its Circom compiler version, recorded in notes rather than presented as a Civer version.
