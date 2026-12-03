# zkHydra

A unified framework for running zero-knowledge circuit security analysis tools. zkHydra orchestrates multiple analysis tools (Circomspect, Civer, Picus, Ecne, zkFuzz, ConsCS) to detect vulnerabilities in Circom circuits.

## Quick Start

### Using Docker (Recommended)

```bash
# Pull the image
docker pull ghcr.io/zksecurity/zkhydra:latest

docker-compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input examples/test_bug_2/circuits/circuit.circom \
  --tools circomspect,circom_civer,picus,zkfuzz

# or
docker-compose run --rm zkhydra /bin/bash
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
docker-compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input my-circuits/circuit.circom \
  --tools circomspect,circom_civer,picus
```

## Circom Security Corpus

The repository maintains one corpus manifest at
`corpora/circom-security/manifest.toml`. Each case has a descriptive name,
a pinned upstream repository and commit, and separate `direct` and `original`
entrypoints. The 46 cases provide 46 direct and 45 original targets. The
`SignFp-nonunique-sign` original entrypoint is explicitly unavailable because
its historical generated circuit cannot be reproduced from public inputs.

Prepare pinned sources once from the repository root. The script reuses the
ignored `corpora/circom-security/cache/` on later runs and verifies Git
revisions and npm archive integrity. It does not need a sibling checkout of
zkbugs or zk-security-lab.

```bash
./scripts/prepare_circom_corpus.sh
```

After preparation, run both Docker benchmarks sequentially with one command:

```bash
./scripts/run_circom_security_benchmark.sh
```

The script chooses one UTC run ID and writes separate
`output/circom-security-direct-<RUN_ID>/` and
`output/circom-security-original-<RUN_ID>/` directories. Set `RUN_ID` to name
the run; an existing output directory is never overwritten. Preparation
validates the cache without deleting staged files. The script defaults to two
workers to limit EcneProject's peak memory use; set `JOBS=4` to use four.

Run the corpus using the local zkHydra package and the prepared source cache.
`direct` is the default. Each target has its own output directory and the run
writes `summary.json` with tool statuses, outcomes, findings counts, the
manifest hash, actual runtime versions, image ID, selected tools, timeout and
jobs. `compiled` means only that Circom produced R1CS/SYM. An outcome of
`input_error`, `unsupported_profile`, `tool_error`, or `timeout` is not a
negative detector result. A successful tool status does not itself establish
that the known vulnerability was detected.

```bash
# Direct: 46 targets
docker compose run --rm \
  -v "$(pwd)/zkhydra:/zkhydra/zkhydra" \
  -v "$(pwd)/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.main corpus \
    --tools all --jobs 4 --timeout 600 --log-file \
    --output output/circom-security-direct-my-run

# Original: 45 targets; the missing SignFp variant is recorded as unavailable
docker compose run --rm \
  -v "$(pwd)/zkhydra:/zkhydra/zkhydra" \
  -v "$(pwd)/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode original --tools all --jobs 4 --timeout 600 --log-file \
    --output output/circom-security-original-my-run

# Or run both sets in one output directory
uv run python -m zkhydra.main corpus --corpus-mode both \
  --tools circomspect --cases koukyosyumei_clamp_comparator_overflow \
  --output output/circom-security-smoke
```

To add a case, assign unused `target-NNN` IDs and add one complete `[[cases]]`
entry. The direct entrypoint can reference a pinned zkbugs wrapper or a tracked
local wrapper. The original entrypoint should reach the project's full circuit
when public sources permit it. This example uses a zkbugs direct wrapper and a
local original wrapper; both are prepared without a sibling zkbugs checkout.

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

The original wrapper contains:

```circom
pragma circom 2.0.0;
include "clampTensor.circom";
component main = Clamp(8);
```

For a new case, edit only the manifest and add a local wrapper when the direct
entrypoint needs one. Run `./scripts/prepare_circom_corpus.sh --case NAME` to
validate and stage it. The optional `source_compat` field is used only when a
pinned upstream setup script rewrites source files before compilation; the
Zkopru and Telepathy entries record those source profiles. Their staged
copies retain per-file hashes and transform provenance. Some analyzers have
embedded parsers older than a case's source profile; those failures remain
visible and are not counted as detections.

For the 30 cases shared with zkbugs, first prepare the sibling zkbugs checkout
as described below. Then this script runs both direct entry paths in the same
Docker image and writes a comparison under a fresh output directory:

```bash
./scripts/run_circom_direct_comparison.sh
```

The comparison uses two workers by default to avoid the observed memory peak
from four simultaneous tool runs. Set `JOBS` to use another count; both paths
always receive the same value. Its `run.txt` records the Docker image and
settings; `source_files_sha256.json` records the mounted source snapshot.

After the run completes, audit the staged source files, logged commands, and
R1CS/SYM hashes:

```bash
python3 scripts/audit_circom_shared_sources.py \
  --run output/circom-security-controlled-<RUN_ID>
```

For a divergent case/tool pair, repeat the two paths sequentially with the
same image and 600-second limit. The helper requires a completed controlled
run and writes a new output directory:

```bash
./scripts/rerun_circom_direct_pair.sh \
  output/circom-security-controlled-<RUN_ID> CASE TOOL
```

When several pairs need repeats, record them in the run's
`repeats_plan.json` first, then execute that plan serially with
`./scripts/run_circom_direct_repeats.sh output/circom-security-controlled-<RUN_ID>`.
Completed trials are preserved in separate output directories.
Summarize every planned pair, including its initial observation and any
unfinished trial, with:

```bash
python3 scripts/summarize_circom_direct_repeats.py \
  --run output/circom-security-controlled-<RUN_ID>
```

Run the other 16 direct cases separately after the controlled comparison
finishes, so both jobs do not compete for memory. This script defaults to two
workers because parallel EcneProject/Julia processes approached the Docker
memory limit with four; set `JOBS` explicitly to choose another value:

For a compile-only smoke of the four priority own cases (including an R1CS
field check for Goldilocks), use a fresh output directory:

```bash
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
docker compose run --rm \
  -v "$(pwd)/zkhydra:/zkhydra/zkhydra" \
  -v "$(pwd)/corpora:/zkhydra/corpora" \
  -v "$(pwd)/scripts:/zkhydra/scripts" \
  zkhydra uv run python scripts/check_circom_own_compilation.py \
    --output "output/circom-own-compile-smoke-$RUN_ID"
```

Then run all 16 cases and six tools:

```bash
./scripts/run_circom_own_direct.sh
```

This run also writes `run.txt` and `source_files_sha256.json` beside its
`summary.json`, so the image, settings, and mounted source bytes can be checked
afterward.

After that run, account for all 96 tool cells with
`python3 scripts/summarize_circom_own.py --run output/circom-security-own-direct-<RUN_ID> --historical output/circom-security-direct`.
The script requires all 16 cases and six tool records per case. Its JSON
also requires the manifest hash recorded during the run to match the supplied
manifest. It retains findings, the image and run settings, the observed Circom
runtime, and per-target artifact hashes.
Historical artifact equality is reported only when both compilation profiles
are recorded and match; missing or changed profiles stay unresolved. The
CSV is a compact index into the raw logs.
The December 2026 controlled-run results and 16-case source review are in
[the direct evaluation](reports/circom-direct-evaluation.md).

To verify just the compiled circuit inputs against an existing zkbugs run,
run `scripts/verify_circom_compile_parity.py` inside the Docker image with
`zkhydra`, `corpora`, and `scripts` mounted. It writes per-target compile logs
and SHA-256 comparisons in `output/circom-security-comparison-new/compile_parity/`.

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
docker-compose run --rm \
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
docker-compose run --rm zkhydra uv run python -m zkhydra.main analyze \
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
docker-compose run --rm zkhydra uv run python -m zkhydra.main analyze \
  --input examples/test_bug/circuits/circuit.circom \
  --tools circomspect,circom_civer,zkfuzz \
  --timeout 300
```

### Full zkbugs Evaluation

```bash
# From host machine with zkbugs cloned locally
docker-compose run --rm zkhydra uv run python -m zkhydra.main zkbugs \
  --dataset zkbugs/dataset/circom \
  --zkbugs-mode direct \
  --tools all \
  --timeout 600 \
  --log-file \
  --output output/zkbugs-run
```

### Single bug (fast feedback loop)

```bash
docker-compose run --rm zkhydra uv run python -m zkhydra.main zkbugs \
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

# Or use docker-compose
docker-compose build
```

## Development

### Code Quality

```bash
# Format and lint (requires uv)
make all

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

# Rebuild locally if needed
docker-compose build --no-cache
```

## Funding

This project was partially funded by an [Ethereum Foundation](https://esp.ethereum.foundation/) grant.

## License

See [LICENSE](LICENSE) file.

## Resources

- **zkbugs Dataset**: https://github.com/zksecurity/zkbugs
- **Issues**: https://github.com/zksecurity/zkhydra/issues
