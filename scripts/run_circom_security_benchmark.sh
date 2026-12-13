#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.local.yml)

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
JOBS="${JOBS:-2}"
DIRECT_OUTPUT="output/circom-security-direct-$RUN_ID"
ORIGINAL_OUTPUT="output/circom-security-original-$RUN_ID"
if [[ -e "$DIRECT_OUTPUT" || -e "$ORIGINAL_OUTPUT" ]]; then
  echo "Output for RUN_ID=$RUN_ID already exists; choose a fresh RUN_ID." >&2
  exit 1
fi

if ! docker image inspect zkhydra:local >/dev/null 2>&1; then
  echo "Local image zkhydra:local is missing; building it from the repository Dockerfile..."
  "${COMPOSE[@]}" build zkhydra
fi

IMAGE_ID="$(docker image inspect zkhydra:local --format '{{.Id}}')"
GIT_HEAD="$(git rev-parse HEAD)"
echo "Image: $IMAGE_ID; source: $GIT_HEAD; run: $RUN_ID"

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  zkhydra python3 -m zkhydra.corpus.prepare_cli \
    --validate-only

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  -e "ZKHYDRA_IMAGE_ID=$IMAGE_ID" \
  -e "ZKHYDRA_GIT_HEAD=$GIT_HEAD" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode direct --tools all --jobs "$JOBS" --timeout 600 --log-file \
    --output "$DIRECT_OUTPUT"

"${COMPOSE[@]}" run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  -e "ZKHYDRA_IMAGE_ID=$IMAGE_ID" \
  -e "ZKHYDRA_GIT_HEAD=$GIT_HEAD" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode original --tools all --jobs "$JOBS" --timeout 600 --log-file \
    --output "$ORIGINAL_OUTPUT"

echo "Direct: $DIRECT_OUTPUT"
echo "Original: $ORIGINAL_OUTPUT"
