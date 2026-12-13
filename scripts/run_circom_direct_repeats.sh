#!/usr/bin/env bash
# Execute every pre-recorded divergent case/tool repeat, one Docker run at a time.
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 CONTROLLED_RUN" >&2
  exit 2
fi
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
BASE="$1"
PLAN="$BASE/repeats_plan.json"
if [[ ! "$BASE" = output/* || ! -f "$PLAN" || ! -f "$BASE/corpus/summary.json" ]]; then
  echo "Expected a completed controlled run with repeats_plan.json under output/: $BASE" >&2
  exit 2
fi

python3 - "$PLAN" "$BASE" <<'PY'
import json
import sys
from pathlib import Path

plan = json.loads(Path(sys.argv[1]).read_text())
if plan.get('controlled_run') != sys.argv[2] or not plan.get('sequential'):
    raise SystemExit('Repeat plan does not match the controlled run')
if not plan.get('pairs'):
    raise SystemExit('Repeat plan is empty')
for pair in plan['pairs']:
    if not isinstance(pair.get('planned_additional_pairs'), int) or pair['planned_additional_pairs'] < 1:
        raise SystemExit(f'Invalid repetition count: {pair}')
PY

RUN_NAME="$(basename "$BASE")"
while IFS=$'\t' read -r index case_name tool count; do
  for ((trial = 1; trial <= count; trial++)); do
    run_id="${RUN_NAME}-p${index}-r${trial}"
    output="output/circom-security-repeat-${run_id}-${tool}"
    if [[ -e "$output" ]]; then
      if [[ ! -f "$output/zkbugs/summary.json" || ! -f "$output/corpus/summary.json" ]]; then
        echo "Incomplete repeat needs inspection: $output" >&2
        exit 1
      fi
      echo "Already completed: $output"
      continue
    fi
    # Docker Compose can read stdin. Keep it away from the plan driving this
    # loop, or it consumes the remaining rows after the first repeat.
    RUN_ID="$run_id" ./scripts/rerun_circom_direct_pair.sh "$BASE" "$case_name" "$tool" </dev/null
  done
done < <(python3 - "$PLAN" <<'PY'
import json
import sys
from pathlib import Path

for index, pair in enumerate(json.loads(Path(sys.argv[1]).read_text())['pairs']):
    print(index, pair['case'], pair['tool'], pair['planned_additional_pairs'], sep='\t')
PY
)

python3 - "$PLAN" "$BASE" <<'PY'
import json
import sys
from pathlib import Path

plan = json.loads(Path(sys.argv[1]).read_text())
base = Path(sys.argv[2])
missing = []
for index, pair in enumerate(plan['pairs']):
    for trial in range(1, pair['planned_additional_pairs'] + 1):
        root = Path(
            'output/circom-security-repeat-'
            f'{base.name}-p{index}-r{trial}-{pair["tool"]}'
        )
        if not (root / 'zkbugs' / 'summary.json').is_file() or not (root / 'corpus' / 'summary.json').is_file():
            missing.append(str(root))
if missing:
    raise SystemExit('Missing planned repeats:\n' + '\n'.join(missing))
print(f'All planned sequential repeats completed for {base}')
PY
