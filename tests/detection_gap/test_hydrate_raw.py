"""Small synthetic fixtures verify hydration safety without external raw data."""
import hashlib
import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location('hydrate_raw', Path(__file__).resolve().parents[2] / 'scripts/detection_gap/hydrate_raw.py')
hydrator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hydrator)


def fixture(tmp_path):
    source = tmp_path / 'snapshot'
    path = source / 'output/run/target.json'
    path.parent.mkdir(parents=True)
    data = b'{"fixture": true}\n'
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    inventory = {'files': [{'path': 'output/run/target.json', 'bytes': len(data), 'sha256': digest}]}
    return source, path, inventory


def test_links_only_after_verification_and_preserves_source(tmp_path):
    source, path, inventory = fixture(tmp_path)
    before = path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode
    checks = source / 'SHA256SUMS'
    checks.write_text(f"{inventory['files'][0]['sha256']}  output/run/target.json\n")
    destination = tmp_path / 'checkout/data/raw'
    assert hydrator.hydrate(source / 'output', destination, inventory)[:2] == (1, len(before[0]))
    assert (destination / 'output/run/target.json').is_symlink()
    assert (destination / 'output/run/target.json').resolve() == path
    assert (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_mode) == before
    with pytest.raises(ValueError, match='already exists'):
        hydrator.hydrate(source, destination, inventory)


@pytest.mark.parametrize('failure', ['missing', 'corrupt', 'checksums', 'traversal'])
def test_fail_closed_without_destination(tmp_path, failure):
    source, path, inventory = fixture(tmp_path)
    if failure == 'missing':
        inventory['files'][0]['path'] = 'output/run/missing.json'
    elif failure == 'corrupt':
        path.write_bytes(b'wrong bytes')
    elif failure == 'checksums':
        (source / 'SHA256SUMS').write_text('0' * 64 + '  output/run/target.json\n')
    else:
        inventory['files'][0]['path'] = 'output/../outside'
    destination = tmp_path / 'checkout/data/raw'
    with pytest.raises(ValueError):
        hydrator.hydrate(source, destination, inventory)
    assert not destination.exists()


def test_check_only_creates_nothing(tmp_path):
    source, _, inventory = fixture(tmp_path)
    destination = tmp_path / 'checkout/data/raw'
    assert hydrator.hydrate(source, destination, inventory, check_only=True)[0] == 1
    assert not destination.parent.exists()
