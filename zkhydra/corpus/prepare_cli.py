"""Command line entrypoint for the corpus source cache."""

from __future__ import annotations

import argparse
from pathlib import Path

from zkhydra.corpus.manifest import load_manifest, prepare


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fetch pinned Circom corpus sources"
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("corpora/circom-security/manifest.toml"),
    )
    parser.add_argument(
        "--case", action="append", dest="cases", help="Prepare one case"
    )
    args = parser.parse_args()
    manifest = load_manifest(args.manifest)
    cache = args.manifest.parent / "cache/manifest-sources"
    selected = set(args.cases) if args.cases else None
    prepare(manifest, cache, selected)
    cases = manifest.selected(selected)
    targets = sum(1 + (case.original is not None) for case in cases)
    print(f"Prepared {len(cases)} cases and {targets} targets in {cache}")


if __name__ == "__main__":
    main()
