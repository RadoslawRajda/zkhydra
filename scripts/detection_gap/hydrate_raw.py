#!/usr/bin/env python3
"""Verify externally supplied Phase 1 inputs and expose only pinned files.

Source files are opened read-only. No copying, chmod, downloads, or tool runs.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import tempfile

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = Path(__file__).with_name('raw_inputs.json')


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_checksums(path):
    checks = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        digest, separator, name = line.partition('  ')
        if not separator or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError(f'Invalid SHA256SUMS line in {path}')
        if name in checks:
            raise ValueError(f'Duplicate SHA256SUMS path: {name}')
        checks[name] = digest
    return checks


def verify(source, inventory):
    """Return verified source paths; source accepts a snapshot or output root."""
    source = source.expanduser().resolve(strict=True)
    if not source.is_dir():
        raise ValueError(f'Source is not a directory: {source}')
    snapshot = source if (source / 'output').is_dir() else source.parent
    output = source / 'output' if (source / 'output').is_dir() else source
    checks_path = snapshot / 'SHA256SUMS'
    checks = read_checksums(checks_path) if checks_path.is_file() else None
    verified = []
    seen = set()
    for entry in inventory['files']:
        relative = PurePosixPath(entry['path'])
        if relative.is_absolute() or '..' in relative.parts or relative.parts[0] != 'output' or str(relative) in seen:
            raise ValueError(f'Unsafe or duplicate inventory path: {relative}')
        seen.add(str(relative))
        path = output.joinpath(*relative.parts[1:])
        if not path.is_file():
            raise ValueError(f'Missing required raw input: {path}')
        if checks is not None and checks.get(str(relative)) != entry['sha256']:
            raise ValueError(f'SHA256SUMS missing or mismatched entry: {relative}')
        if path.stat().st_size != entry['bytes'] or sha256(path) != entry['sha256']:
            raise ValueError(f'Raw input size or SHA-256 mismatch: {path}')
        verified.append((relative, path.resolve(strict=True)))
    return verified, checks_path if checks is not None else None


def hydrate(source, destination, inventory, check_only=False):
    # Never overlay an existing snapshot, including a broken symlink.
    if not check_only and (destination.exists() or destination.is_symlink()):
        raise ValueError(f'Destination already exists; refusing to replace it: {destination}')
    verified, checks_path = verify(source, inventory)
    if not check_only:
        destination.parent.mkdir(parents=True, exist_ok=True)
        # The staging directory contains links only; verification finishes first.
        with tempfile.TemporaryDirectory(prefix='.raw-hydration-', dir=destination.parent) as staging:
            staged = Path(staging) / 'raw'
            staged.mkdir()
            for relative, path in verified:
                link = staged.joinpath(*relative.parts)
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(path)
            if checks_path:
                (staged / 'SHA256SUMS').symlink_to(checks_path.resolve())
            staged.rename(destination)
    return len(verified), sum(entry['bytes'] for entry in inventory['files']), checks_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path, help='External data/raw snapshot or output directory containing the selected runs')
    parser.add_argument('--check-only', action='store_true', help='Verify the supplied source without creating links')
    args = parser.parse_args()
    try:
        inventory = json.loads(INVENTORY.read_text(encoding='utf-8'))
        count, size, checks = hydrate(args.source, ROOT / 'data/raw', inventory, args.check_only)
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Raw hydration failed: {error}\n')
    action = 'Verified' if args.check_only else 'Verified and linked'
    print(f'{action} {count} files ({size} bytes); source bytes unchanged.')
    print('Selected entries also match source SHA256SUMS.' if checks else 'No source SHA256SUMS; verified every selected file against the committed inventory.')


if __name__ == '__main__':
    main()
