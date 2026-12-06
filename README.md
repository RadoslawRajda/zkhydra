# zkHydra

A unified framework for running zero-knowledge circuit security analysis tools. zkHydra orchestrates multiple analysis tools (Circomspect, Civer, Picus, Ecne, zkFuzz, ConsCS) to detect vulnerabilities in Circom circuits.

## Quick Start

### Using Docker (Recommended)

```bash
# Pull the image
docker pull ghcr.io/zksecurity/zkhydra:latest

docker compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input examples/test_bug_2/circuits/circuit.circom \
  --tools circomspect,circom_civer,picus,zkfuzz

# or
docker compose run --rm zkhydra /bin/bash
```

### Analyze Your First Circuit

```bash
# Inside the container, analyze the example circuit
uv run python -m zkhydra.main analyze \
  --input examples/test_bug/circuits/circuit.circom \
  --tools circomspect
```

### Mount Your Own Circuits

Edit `docker-compose.yml` to mount your circuit directory:

```yaml
volumes:
  - ./output:/zkhydra/output
  - ./examples:/zkhydra/examples
  - ./my-circuits:/zkhydra/my-circuits  # Add this line
```

Then analyze:

```bash
docker compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input my-circuits/circuit.circom \
  --tools circomspect,circom_civer,picus
```

## Circom Security Corpus

The v1 manifest at `corpora/circom-security/manifest.toml` pins 46 cases to
upstream Git revisions. It defines 46 `direct` targets and 45 available
`original` targets. `SignFp-nonunique-sign` has no reproducible public original
circuit. The controlled zkbugs comparison covers **direct only**.

Prepare the pinned sources and verify the cache from the repository root:

```bash
./scripts/prepare_circom_corpus.sh
```

Corpus benchmarks use the **local** image explicitly. The default Compose file
used in Quick Start continues to use the published image. Build the local image
once, then choose a fresh output directory for each run:

```bash
docker compose -f docker-compose.yml -f docker-compose.local.yml build zkhydra

# Direct (default): 46 targets
docker compose -f docker-compose.yml -f docker-compose.local.yml run --rm \
  -v "$(pwd)/zkhydra:/zkhydra/zkhydra" \
  -v "$(pwd)/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.main corpus \
    --tools all --jobs 2 --timeout 600 --log-file \
    --output output/circom-security-direct-MY_RUN

# Original: 45 available targets
docker compose -f docker-compose.yml -f docker-compose.local.yml run --rm \
  -v "$(pwd)/zkhydra:/zkhydra/zkhydra" \
  -v "$(pwd)/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode original --tools all --jobs 2 --timeout 600 --log-file \
    --output output/circom-security-original-MY_RUN
```

`./scripts/run_circom_security_benchmark.sh` runs those two modes sequentially
with separate timestamped outputs. Each run writes `summary.json`, per-target
`target.json`, per-tool `tool_output.json` and raw logs. `processed` means the
runner saved a record. A timeout or unsupported profile is not a negative
detector result. Source inventories and SHA-256 hashes live in the ignored
`corpora/circom-security/cache/` and are referenced by each new target record.

To add a case, assign unused `target-NNN` IDs and add one complete `[[cases]]`
entry. This existing case illustrates the manifest contract:

```toml
[[cases]]
name = "koukyosyumei_clamp_comparator_overflow"
repo = "https://github.com/inference-labs-inc/subnet-2-circom.git"
commit = "d310309c141d36504b3486cebd96ed70ef3a4fdf"
report = "https://github.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/dataset/circom/inference-labs-inc/subnet-2-circom/koukyosyumei_clamp_comparator_overflow/zkbugs_config.json"
flags = ["--O0", "--r1cs", "--wasm", "--sym"]
license = "No LICENSE or NOTICE found at the pinned commit"

[cases.direct]
target_id = "target-009"
entrypoint = "zkbugs:dataset/circom/inference-labs-inc/subnet-2-circom/koukyosyumei_clamp_comparator_overflow/circuit.circom"
include = ["zkbugs:dataset/codebases/circom/inference-labs-inc/subnet-2-circom/d310309c141d36504b3486cebd96ed70ef3a4fdf", "zkbugs:dataset/circom/dependencies/circomlib"]

[cases.original]
target_id = "target-010"
entrypoint = "local:cases/koukyosyumei_clamp_comparator_overflow/original.circom"
include = ["project:src"]
```

The tracked original wrapper at the path above contains:

```circom
pragma circom 2.0.0;
include "clampTensor.circom";
component main = Clamp(8);
```

A case that uses another upstream source can use `project:` references instead
of `zkbugs:`. Add a local wrapper when the source has no suitable entrypoint,
then run `./scripts/prepare_circom_corpus.sh --case NAME` to validate it.
Source compatibility transforms are declared in `source_compat` only for
pinned upstream setup behavior.

The [v1 results and limitations](reports/circom-direct-evaluation.md) are
readable without generated artifacts. The [controlled experiment procedure](reports/circom-direct-experiment.md)
contains the comparison, audit, repeat and 16-case commands.

## Running on zkbugs Dataset

The [zkbugs dataset](https://github.com/zksecurity/zkbugs) contains real-world Circom vulnerabilities. zkhydra does NOT vendor it as a submodule — clone it yourself outside the zkhydra tree and point `--dataset` at it. Each bug's entrypoint, input JSON, ptau, codebase path, and `-l` link flags are resolved from the runner contract (`scripts/print_bug_vars.sh` inside the zkbugs repo).

### End-to-end workflow

The full flow is: **clone → download sources → run tools → review Undecided → print results**. Commands below assume zkhydra is your cwd and zkbugs is cloned alongside at `../zkbugs`.

#### Step 1 — Clone zkbugs and populate codebases

```bash
git clone https://github.com/zksecurity/zkbugs.git ../zkbugs

# Required for --zkbugs-mode original and for any direct-mode bug whose
# wrapper pulls files from the project codebase via -l. Run once; rerun
# with --force to refresh.
(cd ../zkbugs && ./scripts/download_sources.sh)
```

#### Step 2 — Run zkhydra on the dataset

Pick one of the three patterns below. All of them write per-bug outputs
under `<output>/<bug_name>/` plus a dataset-level `summary.json`.

```bash
# Docker (recommended): mount both your zkhydra source and the zkbugs clone.
docker compose run --rm \
  -v $(pwd)/zkhydra:/zkhydra/zkhydra \
  -v $(pwd)/../zkbugs:/zkhydra/zkbugs \
  zkhydra uv run python -m zkhydra.main zkbugs \
    --dataset zkbugs/dataset/circom \
    --zkbugs-mode direct \
    --tools all \
    --jobs 4 \
    --timeout 600 \
    --log-file \
    --output output/zkbugs-run

# Local (no Docker, tools installed on the host):
uv run python -m zkhydra.main zkbugs \
  --dataset ../zkbugs/dataset/circom \
  --zkbugs-mode direct \
  --tools all \
  --jobs 4 \
  --timeout 600 \
  --output output/zkbugs-run

# Quick smoke — 6 random bugs, reproducible via --random-seed:
uv run python -m zkhydra.main zkbugs \
  --dataset ../zkbugs/dataset/circom \
  --tools circomspect,circom_civer \
  --jobs 4 --random-bugs 6 --random-seed 42 \
  --timeout 120 --output output/zkbugs-smoke

# Run both direct AND original for every bug (original is skipped when
# it would be identical to direct). Writes output/zkbugs-run/{direct,original}/.
uv run python -m zkhydra.main zkbugs \
  --dataset ../zkbugs/dataset/circom \
  --zkbugs-mode both \
  --tools all \
  --jobs 4 \
  --timeout 600 \
  --output output/zkbugs-run
```

What this does:
- Walks `--dataset` for `zkbugs_config.json` files (excluding `dataset/codebases/` and `dataset/*/dependencies/`).
- Builds each bug's `Input` via `scripts/print_bug_vars.sh` (located by walking up from `--dataset`).
- Skips bugs whose `Compiled Direct=false` (or `Compiled Original=false` in original mode), and bugs whose codebase is missing. Skipped rows land in `summary.json` with a reason.
- Runs the requested tools with per-bug precompilation; per-worker detail logs land at `<output>/<bug>/run.log`.

#### Step 3 — Review the `Undecided` verdicts

`evaluate_zkbugs_ground_truth` is conservative — anything that isn't a trivial match is reported `Undecided`, with `"need_manual_analysis": true` and `"manual_analysis": "Pending"` in its `evaluation.json`. Review each such case against the tool output (`raw.txt`, `results.json`) and `ground_truth.json`, then edit its `evaluation.json`: set `status` to `TruePositive` or `FalseNegative` (or keep `Undecided` when the evidence is genuinely thin), `manual_analysis` to `"Done"`, and record your reasoning in `manual_analysis_reasoning`.

```bash
# List the cases that still need a decision:
python3 scripts/print_zkbugs_summary.py output/zkbugs-run --filter Undecided
```

#### Step 4 — Print the final results

```bash
# Tabular summary: header, TP/FN/Undecided rollup, per-tool counts, and
# a per-(bug, tool) table sorted by verdict.
python3 scripts/print_zkbugs_summary.py output/zkbugs-run

# Drill down by verdict or tool:
python3 scripts/print_zkbugs_summary.py output/zkbugs-run --filter FalseNegative
python3 scripts/print_zkbugs_summary.py output/zkbugs-run --tool picus
python3 scripts/print_zkbugs_summary.py output/zkbugs-run --no-rows
```

Raw JSON is always available too:

```bash
jq '.bugs[] | select(.status=="skipped") | {bug_name, reason}' \
  output/zkbugs-run/summary.json
jq '.' output/zkbugs-run/<some_bug>/circomspect/evaluation.json
```

#### Step 5 — Inspect individual cases

Each bug dir has the per-tool detail:

```
output/zkbugs-run/<bug_name>/
├── ground_truth.json           # expected vulnerability, location, refs
├── run.log                     # per-bug worker log (parallel runs only)
├── scratch/                    # precompile artifacts (.r1cs / .sym)
└── <tool>/
    ├── raw.txt                 # tool stdout/stderr
    ├── parsed.json             # tool-specific structured output
    ├── results.json            # unified findings
    └── evaluation.json         # verdict vs. ground truth (manually decided if Undecided)
```

### zkbugs modes

- `--zkbugs-mode direct` (default) — run against each bug's isolated wrapper `circuit.circom`. Every bug supports this mode and it's the fastest path. circom link flags are still needed because the wrapper typically `include`s files from the codebase (e.g. `include "circuits/..."`).
- `--zkbugs-mode original` — run against the project's real entrypoint (`Original Entrypoint` in `zkbugs_config.json`). Requires `dataset/codebases/` to be populated.
- `--zkbugs-mode both` — run direct for every bug, then original **only** for bugs whose `Original Entrypoint` is non-empty (i.e. distinct from direct). Writes `<output>/direct/` + `<output>/original/` with their own per-mode `summary.json`, plus a combined `<output>/summary.json` that aggregates both. `print_zkbugs_summary.py` operates on each sub-dir independently.

### Selecting a subset of bugs

- `--bugs <sel1>,<sel2>,...` — comma-separated substrings matched against each bug's directory name or its `--dataset`-relative path.
- `--bugs-file <path>` — one selector per line (lines starting with `#` are ignored).

Both flags combine as a union. Missing-match exits with an error.

```bash
# Single bug
uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom --tools circomspect \
  --bugs veridise_decoder_accepting_bogus_output_signal

# Path fragment (matches all bugs under darkforest-v0.3/)
uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom --tools all \
  --bugs darkforest-eth/darkforest-v0.3

# From a file
uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom --tools all \
  --bugs-file my-selectors.txt
```

### Parallelism and random sampling

- `--jobs N` (default `1`) — dispatch one bug per worker process. Tools within a bug still run sequentially. Each worker writes its detailed log to `<output>/<bug_name>/run.log`; the top-level log stays a concise index.
- `--random-bugs N` — after selector filtering, randomly pick N bugs. Handy for quick parallel smoke tests. Ignored if N exceeds the runnable set.
- `--random-seed <int>` — make `--random-bugs` reproducible.

```bash
# 6 random bugs across 4 workers, reproducible
uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom --tools all \
  --jobs 4 --random-bugs 6 --random-seed 42 \
  --timeout 600 --output output/parallel-smoke
```

`--jobs 1` is byte-identical to a serial run. `summary.json` adds an `errors` field and a `jobs` field; rows are sorted by `(status, bug_name)` so diffs between serial and parallel runs stay clean.

## Supported Tools

- **Circomspect** - Static analyzer and linter
- **Civer** - SMT-based verification with CVC5
- **Picus** - Symbolic execution via Rosette
- **Ecne** - Julia-based circuit analysis
- **zkFuzz** - Fuzzing-based bug detection
- **ConsCS** - Verification via graph reasoning and SMT

## Usage Modes

### 1. Analyze Mode

Run tools on a single circuit without ground truth.

```bash
uv run python -m zkhydra.main analyze \
  --input circuit.circom \
  --tools circomspect,circom_civer \
  --timeout 600 \
  --output results/
```

**Output**: Raw findings from each tool in `results/`

### 2. Evaluate Mode

Compare tool results against known vulnerabilities (requires zkbugs format config).

```bash
uv run python -m zkhydra.main evaluate \
  --input bug/zkbugs_config.json \
  --tools all
```

**Output**: Ground truth comparison, True Positives, False Negatives

### 3. zkbugs Mode

Run tools against the refactored zkbugs dataset.

```bash
uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom \
  --zkbugs-mode direct \
  --tools all \
  --timeout 600
```

**Output**: Per-bug analysis results, per-bug `ground_truth.json` (with the full refactored config: `codebase`, `direct_entrypoint`, `original_entrypoint`, `input`, `executed`, `compiled_direct`, `compiled_original`), and a dataset-level `summary.json` that records processed and skipped bugs with reasons.

## CLI Options

```bash
# analyze / evaluate
--input, -i        Circuit file (.circom) for analyze mode

# zkbugs
--dataset, -d      Path to <zkbugs>/dataset/circom
--zkbugs-mode      direct (default) | original
--bugs             Comma-separated bug selectors (substring match)
--bugs-file        File with one bug selector per line (# comments allowed)
--jobs, -j         Parallel workers (one bug per worker; default 1)
--random-bugs, -n  Randomly pick N bugs after selector filtering
--random-seed      Seed for --random-bugs

# shared
--tools, -t        Tools to run (comma-separated or 'all')
--output, -o       Output directory (default: output/)
--timeout          Timeout per tool in seconds (default: 1800)
--log-file         Enable file logging
--log-level        Logging verbosity (default: INFO)
--vanilla          Re-process existing raw output instead of running tools
```

### Companion scripts

| Script | Purpose |
|--------|---------|
| `scripts/print_zkbugs_summary.py <run>` | Pretty-print a run's header, per-tool TP/FN/Undecided rollup, skipped/errored bugs, and the full per-(bug, tool) verdict table. Filters via `--tool` / `--filter`. |
| `scripts/install_fp_projects.py` | FP experiment: install the project corpus from `fp_experiment/projects.json` (clone at pinned commits, deps, units, compile check). |
| `scripts/fp_docker.sh <cmd>` | Run a command inside the zkhydra image with this checkout mounted. |
| `scripts/review_fp_triage.py <run>` | FP experiment: manual triage of every soundness alert (interactive, resumable). |
| `scripts/process_fp_results.py <run>` | FP experiment: per-tool FP table, per-project breakdown, LaTeX. |

## Examples

### Single Tool Analysis

```bash
docker compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input examples/test_bug/circuits/circuit.circom \
  --tools circomspect
```

### New-format smoke test (no zkbugs checkout required)

`examples/zkbugs_new_format/` ships a self-contained toy bug that mirrors the refactored layout:

```bash
uv run python -m zkhydra.main zkbugs \
  --dataset examples/zkbugs_new_format/dataset/circom \
  --zkbugs-mode direct \
  --tools circomspect \
  --timeout 30 \
  --output output/zkbugs-new-format-smoke
```

### Multiple Tools with Timeout

```bash
docker compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input examples/test_bug/circuits/circuit.circom \
  --tools circomspect,circom_civer,zkfuzz \
  --timeout 300
```

### Full zkbugs Evaluation

```bash
# From host machine with zkbugs cloned locally
docker compose run --rm zkhydra uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom \
  --zkbugs-mode direct \
  --tools all \
  --timeout 600 \
  --log-file \
  --output output/zkbugs-run
```

### Single bug (fast feedback loop)

```bash
docker compose run --rm zkhydra uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom \
  --tools circomspect,circom_civer \
  --bugs veridise_decoder_accepting_bogus_output_signal \
  --timeout 120
```

## Output Structure

```
output/
└── analyze_YYYYMMDD_HHMMSS/
    ├── circomspect/
    │   ├── raw.txt          # Raw tool output
    │   ├── tool_output.json # Execution metadata
    │   ├── parsed.json      # Structured findings
    │   └── results.json     # Standardized format
    ├── circom_civer/
    │   └── ...
    └── summary.json         # Aggregated results
```

For zkbugs mode:
```
output/zkbugs-run/
├── <bug_name>/
│   ├── ground_truth.json        # includes new keys (codebase, entrypoints, compile flags, mode)
│   ├── scratch/                 # precompile artifacts (.r1cs / .sym / compile.log)
│   ├── circomspect/
│   │   ├── raw.txt
│   │   ├── results.json
│   │   └── evaluation.json      # TP/FN/Undecided
│   └── ...
└── summary.json                 # processed + skipped rows with reasons, per-mode totals
```

## Results of our runs

The results of our runs, on the zkbugs dataset and on the audited projects of the FP experiment, are in the [zkp-security-tools](https://github.com/t-sorger/zkp-security-tools) repository, under [`experiments/results/`](https://github.com/t-sorger/zkp-security-tools/tree/main/experiments/results).
They contain the raw output of every tool run and the authors' verdicts; [`experiments/README.md`](https://github.com/t-sorger/zkp-security-tools/blob/main/experiments/README.md) describes the files.

## Running the FP (false-positive) experiment

RQ2 (`zkbugs` mode) measures whether tools detect *known bugs*. The **`fp`
mode** runs the same tools over **battle-tested, audited Circom projects**
at their audited version, where every soundness alert is a candidate false
positive. Every alert is then triaged manually. The result is per-tool FPs.

Methodology, project selection, installation and the full run/triage/report
workflow are documented in **[`fp_experiment/README.md`](fp_experiment/README.md)**.
Quick start:

```bash
scripts/fp_docker.sh python3 scripts/install_fp_projects.py
scripts/fp_docker.sh uv run python -m zkhydra.main fp --dataset output/fp-corpus/dataset/circom \
    --tools circomspect,circom_civer,picus,zkfuzz,conscs --timeout 1800 --jobs 1 --output output/fp-run
```

A self-contained toy unit (`examples/fp_clean_format/`, a correct circuit)
smoke-tests `fp` mode without the real corpus. See its README.

## Installation (Local Development)

### Prerequisites
- Ubuntu 24.04
- Python 3.12+
- Rust toolchain
- Julia, Node.js, Racket

### Build from Source

```bash
# Clone repository with submodules
git clone --recurse-submodules https://github.com/zksecurity/zkhydra.git
cd zkhydra

# Run setup script (installs all dependencies and builds tools)
./setup.sh

# Run zkHydra
uv run python -m zkhydra.main --help
```

### Docker Build

```bash
# Build image locally (takes 30-60 minutes)
docker build -t zkhydra:latest .

# Or use the explicit local Compose override
docker compose -f docker-compose.yml -f docker-compose.local.yml build zkhydra
```

## Reproducing the detection-gap study

The analysis branch `thesis/detection-gap-analysis` retains the 46-case manifest,
frozen hypotheses, two agent label files, review decisions, and derived tables.
The selected direct and original run bytes are **not in Git**. Obtain the full
immutable `data/raw` snapshot from its custodian and keep it available at a
read-only absolute path. Its `SHA256SUMS` must hash to
`f44b87ab72774f3233b0dd9f27375196208c6a141fee87ec85760afb23877f16`.
The study's run image ID, compiler/tool versions, and known unknowns are in
[the environment record](docs/05_environment.md). Rebuilding the Dockerfile is
not a byte-identical substitute for that image or the saved run outputs.

With Python 3.11+ and the Python dependencies in `pyproject.toml` available to
that interpreter, run from a clean checkout containing the `hypotheses-frozen`
tag:

```bash
make all RAW_SOURCE=/absolute/path/to/data/raw
```

`make all` runs the preregistration gate first. The replay verifies the pinned
raw inventory, links the full external snapshot into ignored `data/raw` after
verifying the pinned parser inputs, and
regenerates normalization and preliminary review tables in a temporary
directory. It requires byte identity with the committed copies. It checks the
agent-label derivation and final agent-adjudicated run decisions without rewriting
them, then independently regenerates the P5–P7 operational endpoints and checks
their committed bytes. It regenerates the P1–P4/P8 scientific endpoints from the
full snapshot and final decisions, and finally writes the Phase 5 analysis
tables under `results/phase5/`, figures under `figures/phase5/`, and `REPORT.md`. No analyzer, compiler, Docker build,
network request, or new experiment is part of this command. A changed review
decision requires an explicit reviewed commit; replay will reject a stale final
table. To check upstream evidence and endpoint generation without publishing
scientific/aggregate outputs, run:

```bash
python3 scripts/detection_gap/reproduce.py \
  --raw-source /absolute/path/to/data/raw --verify-only
```

The external snapshot must contain **all** archived run files. The selective
hydration below is enough for normalization alone, while the final detection review
and P5–P8 endpoint checks inspect other native logs and source evidence from
the full snapshot. `data/raw` stays outside Git. Source files are read only;
existing checkout links are verified before reuse. A clean checkout receives one
directory symlink to the full snapshot, so the native-evidence tests also see
their archived files without a 75 GB copy. An existing selectively hydrated
checkout remains supported for replay, but native-evidence tests should use a
clean checkout with the full link. The selected run identity is
`circom-security-{direct,original}-20261206T013713Z` on
`2c632bd2075f5da0add93a98044295eadf9816ee` with manifest SHA-256
`21092785b36fa7c320a46b459379891e2e633b8300c0203860488a5c99441e6d`.

The row key is `(case_id, tool, mode, version)`. `raw_outcome` describes the
recorded execution (`reported`, `no_report`, `tool_failure`, `not_run`);
`adjudicated_outcome` records the separately reviewed defect attribution.
`failure_type` and `not_run_reason` preserve operational failures and omissions.
`input_scope` distinguishes `full_project`, `local_wrapper`, and `unavailable`
original inputs. `data/cases_meta.csv` supplies case labels and their confidence;
`data/patched_map.csv` contains candidate fix references, not validated patched
controls. See [the complete schema](docs/01_data_schema.md),
[detection criteria](docs/04_detection_criteria.md), and
[analysis definitions](docs/analysis_pipeline.md).

To add a tool in a new, separately versioned study, register its adapter and
method, capture its native output and parser, add its rows for every case/mode/
version including explicit failures or `not_run`, and extend the run validator
and evidence reviewer. Freeze new hypotheses **before** viewing family-level
aggregates; keep this study's frozen tag, original run table, and raw snapshot
unchanged. The six-tool grid in this study is fixed.

The full project test suite requires Python 3.12 because its source uses PEP 695
type aliases. The thesis-only normalization/replay scripts run on Python 3.11
with the declared dependencies. The verified full-suite command on this host
was `python3.12 -m unittest discover -s tests` (60 pass, 1 skip). An available
`uv` environment may provide Python 3.12 and the locked dependencies; the
host used for this analysis had no `uv` executable.

## Reproducing Phase 1 from an external raw snapshot

Python 3.11+ is sufficient for normalization; no Docker, analyzer execution, or
network access is needed. Git does not contain the raw run bytes. Obtain the
selected run snapshot from its custodian and keep it at a persistent external
path, preferably read-only. A clean checkout alone cannot regenerate Phase 1.

```bash
# Accepts either a snapshot containing output/ or the output/ directory itself.
export RAW_SOURCE=/absolute/path/to/snapshot
python3 scripts/detection_gap/hydrate_raw.py --source "$RAW_SOURCE"
python3 scripts/detection_gap/parse_runs.py
python3 scripts/detection_gap/validate_runs.py
python3 -m pytest -q tests/detection_gap/test_parse_runs.py tests/detection_gap/test_hydrate_raw.py
```

Hydration verifies every selected file's size and SHA-256 against the committed
[`raw_inputs.json`](scripts/detection_gap/raw_inputs.json), then creates only
symlinks under ignored `data/raw/output/`, the layout expected by the parser and
the analysis build. The source must remain available at the same path. The script
never writes, copies, changes permissions on, or replaces source files. It refuses
an existing `data/raw` destination and fails on missing or changed inputs. For an
already populated checkout, check its source without creating links:

```bash
python3 scripts/detection_gap/hydrate_raw.py --source /absolute/path/to/snapshot --check-only
```

If source `SHA256SUMS` is present, all selected entries must also agree with it.
Unselected entries are not read or hashed; this is a subset verification, not a
full snapshot audit. Without that file, the committed per-file hashes still apply.
The original inventory has SHA-256
`f44b87ab72774f3233b0dd9f27375196208c6a141fee87ec85760afb23877f16`.
A linked original `data/raw/SHA256SUMS` describes the full external snapshot;
running its full check in the subset checkout would report unselected files as
missing.

The exact selection is 1,559 files totaling 2,743,506,941 bytes (about 2.56 GiB):

| Role / file | Files | Bytes |
|---|---:|---:|
| Parser input: `summary.json` | 2 | 365,453 |
| Parser input: `target.json` | 91 | 329,205 |
| Parser input: `tool_output.json` | 534 | 1,843,268,426 |
| Parser input: `results.json` | 338 | 225,932 |
| Parser input: ConsCS `parsed.json` | 56 | 17,615 |
| Evidence reference: `raw.txt` | 534 | 899,297,926 |
| Evidence reference: shared `compile.log` | 4 | 2,384 |

The parser reads 1,021 JSON files (1,844,206,631 bytes). It checks the existence of
538 evidence files (899,300,310 bytes) and records their paths; hydration includes
and verifies these bytes so those references remain usable. No scratch circuit,
R1CS, witness, generated source, configuration snapshot, prior audit, or report
PDF is needed to normalize these selected runs. Each selected file's exact size,
checksum, and role is recorded in the committed inventory. The external bytes
remain required even though hydration itself allocates only small symlinks.

## Development

### Code Quality

```bash
# Reproduce the thesis analysis (requires the external raw snapshot)
make all RAW_SOURCE=/absolute/path/to/data/raw

# Or manually
uv run black zkhydra/
uv run isort zkhydra/ --profile black
uv run ruff check zkhydra/ --fix
```

### Project Structure

```
zkhydra/
├── zkhydra/              # Python package
│   ├── tools/           # Tool wrappers (circomspect.py, etc.)
│   ├── cli.py           # CLI argument parsing
│   ├── core.py          # Execution orchestration
│   └── main.py          # Entry point
├── tools/               # Tool source repos (git submodules)
├── examples/            # Example circuits for testing
├── docker-compose.yml   # Docker configuration
└── Dockerfile          # Multi-stage build with all tools
```

## Troubleshooting

### Tools Timeout

Increase timeout for slow tools:
```bash
--timeout 1800  # 30 minutes
```

### Out of Memory

For large circuits, run tools individually:
```bash
--tools circomspect  # Run one at a time
```

### Docker Issues

```bash
# Pull latest image
docker pull ghcr.io/zksecurity/zkhydra:latest

# Rebuild the local benchmark image if needed
docker compose -f docker-compose.yml -f docker-compose.local.yml build --no-cache
```

## Funding

This project was partially funded by an [Ethereum Foundation](https://esp.ethereum.foundation/) grant.

## License

See [LICENSE](LICENSE) file.

## Resources

- **zkbugs Dataset**: https://github.com/zksecurity/zkbugs
- **Issues**: https://github.com/zksecurity/zkhydra/issues
