#!/usr/bin/env bash
# Run the 30 shared direct cases through both entry paths in the same image.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.local.yml)
RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
JOBS="${JOBS:-2}"
RUN_ROOT="output/circom-security-controlled-$RUN_ID"
if [[ -e "$RUN_ROOT" ]]; then
  echo "Output already exists: $RUN_ROOT" >&2
  exit 1
fi
if [[ ! -d "$REPO/../zkbugs/dataset/circom" ]]; then
  echo "Prepared zkbugs dataset is missing at ../zkbugs/dataset/circom" >&2
  exit 1
fi
if ! docker image inspect zkhydra:local >/dev/null 2>&1; then
  "${COMPOSE[@]}" build zkhydra
fi
IMAGE_ID="$(docker image inspect zkhydra:local --format '{{.Id}}')"
GIT_HEAD="$(git rev-parse HEAD)"
mkdir -p "$RUN_ROOT"

CASES="$(python3 - "$RUN_ROOT/cases.txt" <<'PY'
import sys
import tomllib
from pathlib import Path
data = tomllib.loads(Path('corpora/circom-security/manifest.toml').read_text())
cases = [case['name'] for case in data['cases'] if case['direct']['entrypoint'].startswith('zkbugs:')]
if len(cases) != 30:
    raise SystemExit(f'Expected 30 shared cases, found {len(cases)}')
Path(sys.argv[1]).write_text('\n'.join(cases) + '\n')
print(','.join(cases))
PY
)"
printf 'image_id=%s\ngit_head=%s\njobs=%s\ntimeout_seconds=600\n' \
  "$IMAGE_ID" "$GIT_HEAD" "$JOBS" > "$RUN_ROOT/run.txt"
python3 - "$RUN_ROOT" <<'PY'
import hashlib
import json
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1])
manifest = Path('corpora/circom-security/manifest.toml')
data = tomllib.loads(manifest.read_text())
shared = [case for case in data['cases'] if case['direct']['entrypoint'].startswith('zkbugs:')]
canonical = json.dumps(shared, sort_keys=True, separators=(',', ':')).encode()
with (root / 'run.txt').open('a') as record:
    record.write(f"manifest_zkbugs_commit={data['sources']['zkbugs']['commit']}\n")
    record.write(f'shared_manifest_entries_sha256={hashlib.sha256(canonical).hexdigest()}\n')
files = sorted(Path('zkhydra').rglob('*.py'))
files += sorted(Path('corpora/circom-security/cases').rglob('*.circom'))
files += [manifest, Path('scripts/run_circom_direct_comparison.sh'),
          Path('scripts/compare_circom_direct.py')]
hashes = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
(root / 'source_files_sha256.json').write_text(
    json.dumps(hashes, indent=2, sort_keys=True) + '\n'
)
PY

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.corpus.prepare_cli --validate-only

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/../zkbugs:/zkhydra/zkbugs" \
  -e "ZKHYDRA_IMAGE_ID=$IMAGE_ID" \
  -e "ZKHYDRA_GIT_HEAD=$GIT_HEAD" \
  zkhydra uv run python -m zkhydra.main zkbugs \
    --dataset zkbugs/dataset/circom --zkbugs-mode direct \
    --bugs-file "$RUN_ROOT/cases.txt" \
    --tools all --jobs "$JOBS" --timeout 600 --log-file \
    --output "$RUN_ROOT/zkbugs"

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  -e "ZKHYDRA_IMAGE_ID=$IMAGE_ID" \
  -e "ZKHYDRA_GIT_HEAD=$GIT_HEAD" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode direct --cases "$CASES" \
    --tools all --jobs "$JOBS" --timeout 600 --log-file \
    --output "$RUN_ROOT/corpus"

python3 scripts/compare_circom_direct.py \
  --reference "$RUN_ROOT/zkbugs" \
  --direct "$RUN_ROOT/corpus" \
  --out "$RUN_ROOT/comparison" --verify
echo "Controlled comparison: $RUN_ROOT"
