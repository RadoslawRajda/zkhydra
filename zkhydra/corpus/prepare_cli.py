"""Command line entrypoint for the corpus source cache."""

from __future__ import annotations

import argparse
import shutil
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
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Validate and stage targets without running any analysis tools",
    )
    parser.add_argument(
        "--reset-staging",
        action="store_true",
        help="Remove generated staged targets before preparing the corpus",
    )
    args = parser.parse_args()
    manifest_path = args.manifest.resolve()
    manifest = load_manifest(manifest_path)
    cache = manifest_path.parent / "cache/manifest-sources"
    selected = set(args.cases) if args.cases else None
    if args.reset_staging:
        shutil.rmtree(cache / "prepared", ignore_errors=True)
    prepare(manifest, cache, selected)
    cases = manifest.selected(selected)
    targets = sum(1 + (case.original is not None) for case in cases)
    verb = "Validated and staged" if args.validate_only else "Prepared"
    print(f"{verb} {len(cases)} cases and {targets} targets in {cache}")


if __name__ == "__main__":
    main()
