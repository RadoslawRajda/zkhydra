#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

if ! docker image inspect zkhydra:local >/dev/null 2>&1; then
  echo "Local image zkhydra:local is missing; building it from the repository Dockerfile..."
  docker compose build zkhydra
fi

docker compose run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode direct --tools all --jobs 4 --timeout 600 --log-file \
    --output output/circom-security-direct

docker compose run --rm \
  -v "$REPO/zkhydra:/zkhydra/zkhydra" \
  -v "$REPO/corpora:/zkhydra/corpora" \
  zkhydra uv run python -m zkhydra.main corpus \
    --corpus-mode original --tools all --jobs 4 --timeout 600 --log-file \
    --output output/circom-security-original
