#!/usr/bin/env bash
# Run the 16 corpus cases without a zkbugs counterpart.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.local.yml)
RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
JOBS="${JOBS:-2}"
OUTPUT="output/circom-security-own-direct-$RUN_ID"
if [[ -e "$OUTPUT" ]]; then
  echo "Output already exists: $OUTPUT" >&2
  exit 1
fi
if ! docker image inspect zkhydra:local >/dev/null 2>&1; then
  "${COMPOSE[@]}" build zkhydra
fi
IMAGE_ID="$(docker image inspect zkhydra:local --format '{{.Id}}')"
GIT_HEAD="$(git rev-parse HEAD)"
CASES="$(python3 - <<'PY'
import tomllib
from pathlib import Path
data = tomllib.loads(Path('corpora/circom-security/manifest.toml').read_text())
cases = [case['name'] for case in data['cases'] if not case['direct']['entrypoint'].startswith('zkbugs:')]
if len(cases) != 16:
    raise SystemExit(f'Expected 16 own cases, found {len(cases)}')
print(','.join(cases))
PY
)"
mkdir -p "$OUTPUT"
printf 'image_id=%s\ngit_head=%s\njobs=%s\ntimeout_seconds=600\n' \
  "$IMAGE_ID" "$GIT_HEAD" "$JOBS" > "$OUTPUT/run.txt"
python3 - "$OUTPUT" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
files = sorted(Path('zkhydra').rglob('*.py'))
files += sorted(Path('corpora/circom-security/cases').rglob('*.circom'))
files += [
    Path('corpora/circom-security/manifest.toml'),
    Path('scripts/run_circom_own_direct.sh'),
    Path('scripts/summarize_circom_own.py'),
]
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
  -v "$REPO/corpora:/zkhydra/corpora" \
  -e "ZKHYDRA_IMAGE_ID=$IMAGE_ID" \
  -e "ZKHYDRA_GIT_HEAD=$GIT_HEAD" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode direct --cases "$CASES" \
    --tools all --jobs "$JOBS" --timeout 600 --log-file \
    --output "$OUTPUT"
echo "Own direct cases: $OUTPUT"
