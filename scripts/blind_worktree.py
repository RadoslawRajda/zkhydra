#!/usr/bin/env python3
"""Create and verify an allowlisted sparse worktree for thesis blind work.

This limits materialized files, not access to Git history or other host paths.
Run in a separate filesystem sandbox for actual access isolation.
"""
import argparse
import csv
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

DENY = re.compile(r'(^|/)(results?|output|outputs|audit|experiments|data/raw)(/|$)|(^|/)(runs[^/]*\.csv|tool_output\.json|[^/]*summary[^/]*|zkbugs_config\.json)$', re.I)
RATER_INPUTS = ['labels/human_labels.template.csv', 'labels/primary_source_index.csv',
                'taxonomy/sok_taxonomy.yaml',
                'taxonomy/families.yaml', 'taxonomy/extensions.yaml']


def die(message):
    raise SystemExit('blind-worktree: ' + message)


def git(*args, cwd=None, input=None):
    return subprocess.run(['git', *args], cwd=cwd, input=input, text=True,
                          check=True, stdout=subprocess.PIPE).stdout


def validate_path(path, role):
    p = PurePosixPath(path)
    if (not path or path != str(p) or p.is_absolute() or '..' in p.parts or
            any(c.isspace() or c in '*?[]\\' for c in path) or path.startswith('#') or DENY.search(path)):
        die('invalid or forbidden path: ' + repr(path))
    if re.match(r'readme', p.name, re.I):
        if role != 'hypothesis' or len(p.parts) < 2 or any(
                part.lower() in ('corpus', 'corpora', 'cases', 'case', 'zkbugs')
                for part in p.parts[:-1]):
            die('README not allowed for this role or location: ' + path)
    return path


def manifest(args):
    if args.role in ('a', 'b'):
        paths = RATER_INPUTS + [args.protocol]
        if not args.protocol:
            die('rater requires --protocol')
        output = 'labels/rater_' + args.role + '_labels.csv'
    else:
        if not args.manifest:
            die('hypothesis requires --manifest with exact source/doc paths')
        paths = Path(args.manifest).read_text().splitlines()
        output = None
        if not paths:
            die('empty hypothesis manifest')
    paths = [validate_path(p, args.role) for p in paths]
    if len(set(paths)) != len(paths):
        die('duplicate paths in manifest')
    if args.role == 'hypothesis' and any(p.startswith(('labels/', 'results/', 'data/')) for p in paths):
        die('hypothesis manifest may not contain labels, data, or results')
    extra = [validate_path(x, args.role) for x in args.output]
    if args.role != 'hypothesis' and extra:
        die('--output is for hypothesis worktrees only')
    if any(x.startswith(('labels/', 'data/')) for x in extra):
        die('output path is forbidden')
    outputs = ([output] if output else []) + extra
    if len(set(paths + outputs)) != len(paths + outputs):
        die('duplicate input/output path')
    return paths, outputs


def validate_source_index(path, template_ids):
    with path.open(newline='', encoding='utf-8-sig') as f:
        reader = csv.DictReader(f)
        if reader.fieldnames != ['case_id', 'direct_primary_url', 'source_code_url', 'evidence_note']:
            die('invalid primary source index header')
        rows = list(reader)
    ids = [row['case_id'] for row in rows]
    if len(rows) != 46 or len(set(ids)) != 46 or set(ids) != set(template_ids):
        die('primary source index must contain exactly the 46 template IDs')
    for row in rows:
        if None in row or any(value is None for value in row.values()):
            die('invalid primary source index row')
        for field in ('direct_primary_url', 'source_code_url'):
            url = row[field]
            if not url:
                if 'UNVERIFIED' not in row['evidence_note']:
                    die('missing source URL requires UNVERIFIED evidence note')
                continue
            decoded = unquote(url).lower()
            parsed = urlsplit(decoded)
            hosted_audit = re.fullmatch(r'https://github\.com/zksecurity/zkbugs/blob/a0eed744ba1a816acaa2fae597f4e79b4fd01aea/reports/documents/[a-z0-9._-]+\.pdf', decoded)
            if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
                    or any(c.isspace() for c in url)
                    or ('zkbugs' in decoded and not hosted_audit)
                    or re.search(r'evaluation|results?|tool[_-]?outputs?|zkbugs_config|readme', decoded)):
                die('forbidden or invalid source URL')


def verify(root, paths, outputs, role):
    if git('config', '--bool', 'extensions.worktreeConfig', cwd=root).strip() != 'true' or git('config', '--worktree', '--bool', 'core.sparseCheckout', cwd=root).strip() != 'true':
        die('per-worktree sparse configuration is not enabled')
    allowed = set(paths + outputs)
    actual = set()
    for directory, dirs, files in os.walk(root, followlinks=False):
        d = Path(directory)
        dirs[:] = [x for x in dirs if not (d == root and x == '.git')]
        for name in dirs + files:
            p = d / name
            if p.is_symlink():
                die('symlink not permitted: ' + str(p.relative_to(root)))
        for name in files:
            p = d / name
            if p == root / '.git':
                continue
            actual.add(p.relative_to(root).as_posix())
    if actual - allowed or set(paths) - actual:
        die('unexpected files: ' + repr(sorted(actual - allowed)) +
            '; missing files: ' + repr(sorted(set(paths) - actual)))
    if role in ('a', 'b'):
        with (root / RATER_INPUTS[0]).open(newline='', encoding='utf-8-sig') as f:
            reader = csv.reader(f)
            rows = list(reader)
        if not rows or rows[0] != ['case_id'] or len(rows) != 47 or any(len(r) != 1 or not r[0].strip() for r in rows[1:]) or len({r[0] for r in rows[1:]}) != 46:
            die('template must contain exactly a case_id header and 46 unique IDs only')
        validate_source_index(root / 'labels/primary_source_index.csv', [r[0] for r in rows[1:]])
    print('Verified', len(actual), 'materialized files; Git history and host paths are NOT isolated.')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['create', 'verify'])
    p.add_argument('--role', required=True, choices=['a', 'b', 'hypothesis'])
    p.add_argument('--worktree', required=True)
    p.add_argument('--base', default='thesis/detection-gap-analysis')
    p.add_argument('--branch')
    p.add_argument('--protocol')
    p.add_argument('--manifest')
    p.add_argument('--output', action='append', default=[], help='Allowed new hypothesis output path; repeat as needed')
    a = p.parse_args()
    paths, outputs = manifest(a)
    root = Path(a.worktree).resolve()
    if a.action == 'create':
        if not a.branch:
            die('create requires --branch')
        if root.exists():
            die('worktree path already exists')
        tracked = set(git('ls-tree', '-r', '--name-only', a.base).splitlines())
        missing = set(paths) - tracked
        if missing:
            die('input paths missing from base commit: ' + repr(sorted(missing)))
        if set(outputs) & tracked:
            die('output paths must not exist in base commit')
        # Reject symlinks before creating anything; sparse patterns are exact rooted paths.
        for path in paths:
            entry = git('ls-tree', a.base, '--', path).split('\t', 1)[0]
            if not entry.startswith(('100644 blob ', '100755 blob ')):
                die('input is not a regular Git blob: ' + path)
        git('worktree', 'add', '--no-checkout', '-b', a.branch, str(root), a.base)
        try:
            # Git init enables extensions.worktreeConfig and migrates sparse settings.
            git('sparse-checkout', 'init', '--no-cone', cwd=root)
            if git('config', '--bool', 'extensions.worktreeConfig', cwd=root).strip() != 'true':
                die('per-worktree configuration was not enabled')
            git('config', '--worktree', 'core.sparseCheckout', 'true', cwd=root)
            if git('config', '--worktree', '--bool', 'core.sparseCheckout', cwd=root).strip() != 'true':
                die('per-worktree sparse checkout is not enabled')
            patterns = ''.join('/' + x + '\n' for x in paths + outputs)
            git('sparse-checkout', 'set', '--no-cone', '--stdin', cwd=root, input=patterns)
            git('checkout', cwd=root)
            verify(root, paths, outputs, a.role)
        except BaseException:
            print('Creation failed; inspect and remove the incomplete worktree explicitly.', file=sys.stderr)
            raise
    else:
        verify(root, paths, outputs, a.role)


if __name__ == '__main__':
    main()
