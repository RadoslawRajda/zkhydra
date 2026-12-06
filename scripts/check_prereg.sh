#!/bin/sh
# Run from any directory inside the worktree. Only hypotheses bytes are inspected.
set -eu
exec python3 - "$@" <<'PY'
import os
from pathlib import Path
import subprocess
import sys

TAG = 'refs/tags/hypotheses-frozen'
HYPOTHESES = 'hypotheses/hypotheses.yaml'
# Pre-existing non-family analysis reports; these paths must not be repurposed.
EXEMPT = {
    'results/runs.csv',
    'reports/circom-direct-evaluation.md',
    'reports/circom-direct-experiment.md',
    'reports/detection-gap/telepathy-patched-control-feasibility.md',
}
RESERVED = ('results', 'figures', 'reports')


def git(*args):
    return subprocess.run(['git', *args], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=False)


def fail(message):
    print('preregistration gate: ' + message, file=sys.stderr)
    sys.exit(1)


root = git('rev-parse', '--show-toplevel')
if root.returncode:
    fail('run inside a Git worktree')
os.chdir(os.fsdecode(root.stdout).strip())
if git('rev-parse', '--verify', 'HEAD^{commit}').returncode:
    fail('HEAD must name a commit')

has_tag = git('show-ref', '--verify', '--quiet', TAG)
if has_tag.returncode not in (0, 1):
    fail('cannot determine freeze tag state')
if has_tag.returncode == 0:
    if git('rev-parse', '--verify', TAG + '^{commit}').returncode:
        fail('hypotheses-frozen must point to a commit')
    if git('merge-base', '--is-ancestor', TAG + '^{commit}', 'HEAD').returncode:
        fail('hypotheses-frozen exists but is not an ancestor of HEAD')
    frozen = git('show', TAG + ':' + HYPOTHESES)
    if frozen.returncode:
        fail('freeze tag must contain ' + HYPOTHESES)
    path = Path(HYPOTHESES)
    if path.is_symlink() or not path.is_file():
        fail('working hypotheses must be a regular file')
    if path.read_bytes() != frozen.stdout:
        fail('working hypotheses differ from hypotheses-frozen')
    # Also reject committed/staged edits hidden by a restored working copy.
    for revision, label in [('HEAD:', 'committed'), (':', 'staged')]:
        candidate = git('show', revision + HYPOTHESES)
        if candidate.returncode or candidate.stdout != frozen.stdout:
            fail(label + ' hypotheses differ from hypotheses-frozen')
    print('preregistration gate: frozen hypotheses verified')
    sys.exit(0)

# Include index entries as well as untracked/ignored files. No artifact is opened.
tracked = git('ls-files', '-z', '--', *RESERVED)
if tracked.returncode:
    fail('cannot inventory reserved artifact paths')
paths = set(os.fsdecode(p) for p in tracked.stdout.split(b'\0') if p)


def inventory_error(error):
    fail('cannot inventory reserved artifacts: ' + str(error))

for name in RESERVED:
    base = Path(name)
    if base.is_symlink() or (base.exists() and not base.is_dir()):
        paths.add(name)
        continue
    if not base.exists():
        continue
    for directory, dirs, files in os.walk(base, followlinks=False, onerror=inventory_error):
        for entry in list(dirs):
            child = Path(directory) / entry
            if child.is_symlink():
                paths.add(child.as_posix())
                dirs.remove(entry)
        paths.update((Path(directory) / entry).as_posix() for entry in files)
blocked = sorted(paths - EXEMPT)
if blocked:
    fail('missing hypotheses-frozen tag; reserved artifacts exist: ' +
         ', '.join(blocked))
print('preregistration gate: clean pre-freeze state (no hypotheses-frozen tag)')
PY
