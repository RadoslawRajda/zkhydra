# Reproducing the Circom v1 direct experiment

This procedure compares the 30 corpus cases shared with zkbugs. It does not
compare original mode. The corpus also has 16 cases without a zkbugs counterpart;
run them separately to avoid competing for memory. All commands start at the
repository root. Choose a new `RUN_ID` for every run. Generated data stays in
ignored `output/` and `corpora/circom-security/cache/` directories.

## Prepare and run

Prepare the pinned corpus from a fresh checkout:

```bash
./scripts/prepare_circom_corpus.sh
docker compose -f docker-compose.yml -f docker-compose.local.yml build zkhydra
```

For a full controlled pair, prepare the sibling zkbugs dataset as described in
the README's zkbugs section, then run:

```bash
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
JOBS=2 RUN_ID="$RUN_ID" ./scripts/run_circom_direct_comparison.sh
python3 scripts/audit_circom_shared_sources.py \
  --run "output/circom-security-controlled-$RUN_ID"
```

The script selects the 30 shared cases from the manifest, saves `cases.txt`,
uses one local image for both public CLIs, and verifies all 30 × 6 cells. The
comparator also supports an explicit small selection:

```bash
python3 scripts/compare_circom_direct.py \
  --reference output/PAIR/zkbugs --direct output/PAIR/corpus \
  --cases koukyosyumei_clamp_comparator_overflow \
  --tools circomspect,conscs --allow-extra-cases --verify \
  --out output/PAIR/comparison
```

`--verify` exits with code 2 when a selected case, target, tool record or
required JSON is missing or invalid. A correctly recorded timeout needs no
`results.json`; it remains in the denominator as an observed timeout.
`comparison.json` includes every selected cell, its complete flag, specific
missing evidence, statuses, counts, normalized finding identities and artifact
hashes. The audit reads source inventory and command records; historical runs
without staging metadata may use their old logs as a fallback.

For slow or randomized disagreements, pre-record `repeats_plan.json` and run
all planned pairs sequentially:

```bash
./scripts/run_circom_direct_repeats.sh output/circom-security-controlled-RUN_ID
python3 scripts/summarize_circom_direct_repeats.py \
  --run output/circom-security-controlled-RUN_ID
```

For the other 16 direct cases:

```bash
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
JOBS=1 RUN_ID="$RUN_ID" ./scripts/run_circom_own_direct.sh
python3 scripts/summarize_circom_own.py \
  --run "output/circom-security-own-direct-$RUN_ID" \
  --historical output/circom-security-direct
```

The priority compiler/field check is available via
`scripts/check_circom_own_compilation.py --help`. Its Docker invocation must
use the local Compose override shown above.

## What the evidence establishes

The controlled pair at `output/circom-security-controlled-20261203T001518Z`
used image
`sha256:03bb1820d7f3a351b9aa39bf669cd69d78c9dd09fa46f5752f596da0b4823ea0`,
runtime revision `13428359693504aedd59cdf03ffc27f04bfc4314`, jobs 2 and a
600-second tool timeout. The corpus manifest hash was
`21092785b36fa7c320a46b459379891e2e633b8300c0203860488a5c99441e6d`.
The container's central Circom was 2.2.3. The pair completed 30/30 on both
sides and saved 180/180 tool cells each. R1CS/SYM were byte-identical in
30/30 cases. Normalized status and finding count agreed in 179/180 cells;
finding class or location differed in 2/180 cells. Full finding payloads
differed in 18/180 cells, often because of paths, times or witness values.

The source audit found 507/509 staged Circom files with byte matches
somewhere in the prepared zkbugs dataset; the other two differed in full-line
comments. This dataset-wide count is not proof of the particular bytes a
source parser consumed. The improved audit separately records the actual
command arguments and whether the tool's specific entrypoint or R1CS/SYM
arguments could be verified. For the historical pair, 150/180 tool command
inputs had confirmed entrypoint or artifact bytes; the other 30 were
Circomspect commands pointing to removed temporary copies. Even an entrypoint
match alone does not establish transitive include closure.

The remaining status difference was `target-007`/Civer: the reference timed
out externally, while the corpus yielded one finding with an internal
component timeout. It is a **partial** finding, not a complete verdict. Two
additional sequential pairs timed out on both sides. `target-043`/zkFuzz
reported a different signal index, which also varied between reference runs.
`target-053`/Civer varied between timeout and completion on both paths. All
ten planned paired observations and their seeds are retained in the original
run's `repeats_analysis/trials.json`. No deterministic disagreement remains
unexplained, but future runs need not produce identical statuses or random
witnesses.

The older baseline at `output/zkbugs-run` versus
`output/circom-security-direct` had 145/180 matching status/count cells and
23/30 identical artifact pairs. Those outputs do **not** record a reliable
runtime revision or image identity. Do not assign them to the controlled run's
revision or infer strict 1:1 conditions from them.

The separate own-case run at
`output/circom-security-own-direct-20261203T091839Z` used the same image,
runtime revision `8ca5215ac24f527ec5322046314c9289c24d9b49`, jobs 1,
the 600-second limit and the same central Circom 2.2.3. Its outcomes and
case-level interpretation are in [the review report](circom-direct-evaluation.md).
The later BabyJubJub parser classification change is documented there; the
raw run JSON was preserved.
