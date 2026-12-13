#!/usr/bin/env bash
# Repeat one shared case/tool through zkbugs and corpus, sequentially.
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 CONTROLLED_RUN CASE TOOL" >&2
  exit 2
fi

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.local.yml)
BASE="$1"
CASE="$2"
TOOL="$3"
if [[ ! "$BASE" = output/* || ! -f "$BASE/run.txt" ]]; then
  echo "Expected an existing controlled run under output/: $BASE" >&2
  exit 2
fi
case "$TOOL" in
  circomspect|circom_civer|conscs|picus|ecneproject|zkfuzz) ;;
  *) echo "Unknown tool: $TOOL" >&2; exit 2 ;;
esac

python3 - "$BASE" "$CASE" <<'PY'
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

base, case_name = Path(sys.argv[1]), sys.argv[2]
manifest = tomllib.loads(Path('corpora/circom-security/manifest.toml').read_text())
shared = {c['name'] for c in manifest['cases']
          if c['direct']['entrypoint'].startswith('zkbugs:')}
if case_name not in shared or not (base / 'zkbugs' / case_name).is_dir() or not (base / 'corpus' / case_name).is_dir():
    raise SystemExit(f'Not a shared case in both paths of {base}: {case_name}')
if not (base / 'corpus' / 'summary.json').is_file():
    raise SystemExit(f'Controlled run has not finished: {base}')
recorded = json.loads((base / 'source_files_sha256.json').read_text())
for name, expected in recorded.items():
    if name == 'scripts/compare_circom_direct.py':
        continue  # Host-only postprocessor may have been improved after the run.
    path = Path(name)
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit(f'Runtime/source differs from controlled run: {name}')

# The original zkbugs path reads its local prepared dataset. Check the files
# represented in the corpus staging against that dataset before repeating.
target_path = base / 'corpus' / case_name / 'direct' / 'target.json'
target = json.loads(target_path.read_text())
staging = target.get('staging')
if staging:
    tree = staging['tree']
    stage = Path.cwd() / tree.removeprefix('/zkhydra/') if tree.startswith('/zkhydra/') else Path(tree)
else:
    # Compatibility with controlled runs created before structured staging.
    prepared = Path('corpora/circom-security/cache/manifest-sources/prepared') / case_name / 'direct'
    run_log = (base / 'corpus' / case_name / 'direct' / 'run.log').read_text()
    match = re.search(re.escape(str(prepared)) + r'/([0-9a-f]{20})/', run_log)
    if not match:
        raise SystemExit(f'Cannot identify the prepared tree used by {case_name}')
    stage = prepared / match.group(1)
inventory_path = stage / 'sources.json'
if not inventory_path.is_file():
    raise SystemExit(f'Missing source inventory: {inventory_path}')
if staging and hashlib.sha256(inventory_path.read_bytes()).hexdigest() != staging['inventory_sha256']:
    raise SystemExit(f'Source inventory differs from recorded run: {inventory_path}')
inventory = json.loads(inventory_path.read_text())


def noncomment_lines(path):
    return tuple(
        line.strip()
        for line in path.read_text(errors='replace').splitlines()
        if line.strip() and not line.lstrip().startswith('//')
    )


for relative, entry in inventory.items():
    staged = stage / relative
    if not staged.is_file() or hashlib.sha256(staged.read_bytes()).hexdigest() != entry['sha256']:
        raise SystemExit(f'Staged source differs from inventory: {staged}')
    source = entry['source']
    if '/dataset/' not in source:
        continue
    path = Path('../zkbugs/dataset') / source.split('/dataset/', 1)[1]
    if not path.is_file():
        raise SystemExit(f'Missing prepared zkbugs file: {path}')
    if (
        hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']
        and noncomment_lines(path) != noncomment_lines(staged)
    ):
        raise SystemExit(f'Prepared zkbugs file differs: {path}')
PY

EXPECTED_IMAGE="$(sed -n 's/^image_id=//p' "$BASE/run.txt" | head -n 1)"
CURRENT_IMAGE="$(docker image inspect zkhydra:local --format '{{.Id}}')"
if [[ -z "$EXPECTED_IMAGE" || "$EXPECTED_IMAGE" != "$CURRENT_IMAGE" ]]; then
  echo "Docker image differs from controlled run: expected $EXPECTED_IMAGE, got $CURRENT_IMAGE" >&2
  exit 2
fi
if [[ ! -d "$REPO/../zkbugs/dataset/circom" ]]; then
  echo "Missing prepared zkbugs dataset at ../zkbugs/dataset/circom" >&2
  exit 2
fi

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT="output/circom-security-repeat-$RUN_ID-$TOOL"
if [[ -e "$OUT" ]]; then
  echo "Output already exists: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT"
printf '%s\n' "$CASE" > "$OUT/cases.txt"
printf 'controlled_run=%s\ncase=%s\ntool=%s\nimage_id=%s\ngit_head=%s\njobs=2\ntimeout_seconds=600\n' \
  "$BASE" "$CASE" "$TOOL" "$EXPECTED_IMAGE" "$(git rev-parse HEAD)" > "$OUT/run.txt"
cp "$BASE/source_files_sha256.json" "$OUT/source_files_sha256.json"

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/../zkbugs:/zkhydra/zkbugs" \
  -e "ZKHYDRA_IMAGE_ID=$EXPECTED_IMAGE" \
  -e "ZKHYDRA_GIT_HEAD=$(git rev-parse HEAD)" \
  zkhydra uv run python -m zkhydra.main zkbugs \
    --dataset zkbugs/dataset/circom --zkbugs-mode direct \
    --bugs-file "$OUT/cases.txt" \
    --tools "$TOOL" --jobs 2 --timeout 600 --log-file \
    --output "$OUT/zkbugs"

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  -e "ZKHYDRA_IMAGE_ID=$EXPECTED_IMAGE" \
  -e "ZKHYDRA_GIT_HEAD=$(git rev-parse HEAD)" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode direct --cases "$CASE" \
    --tools "$TOOL" --jobs 2 --timeout 600 --log-file \
    --output "$OUT/corpus"

echo "Sequential pair completed: $OUT"
