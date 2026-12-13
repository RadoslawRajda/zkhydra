"""Small, pinned source rewrites used by historical zkbugs setup scripts."""

from __future__ import annotations

import re
from pathlib import Path


def transform_source(profile: str | None, path: Path, data: bytes) -> bytes:
    """Apply the documented Circom 1 to 2 setup for Zkopru source files.

    zkbugs' pinned ``scripts/download_sources.sh`` applies these rewrites to
    ``packages/circuits/**/*.circom`` after checking out Zkopru. Reproduce
    them on staged copies so the immutable Git checkout remains untouched.
    """
    if path.suffix != ".circom":
        return data
    if profile == "zkbugs_telepathy_circom2":
        return _telepathy_circom2(path, data)
    if profile != "zkbugs_zkopru_circom2":
        return data
    parts = path.parts
    if not any(
        parts[index : index + 2] == ("packages", "circuits")
        for index in range(len(parts) - 1)
    ):
        return data
    result = data.replace(b"signal private input", b"signal input")
    if b"pragma circom" not in result:
        result = b"pragma circom 2.0.0;\n\n" + result
    result = re.sub(
        rb'(?m)^([ \t]*include "[^"\n]+\.circom")$', rb"\1;", result
    )
    if path.name in {"ownership_proof.circom", "inclusion_proof.circom"}:
        for line in (
            b"EdDSAPoseidonVerifier()",
            b"left[level].out",
            b"right[level].out",
        ):
            result = result.replace(line + b"\n", line + b";\n")
    return result


def _telepathy_circom2(path: Path, data: bytes) -> bytes:
    """Reproduce the two Telepathy rewrites in zkbugs' download_sources.sh."""
    parts = path.parts
    if not any(
        parts[index : index + 2] == ("circuits", "pairing")
        for index in range(len(parts) - 1)
    ):
        return data
    if path.name == "fp12.circom":
        data = re.sub(
            rb"(?m)^.*adders\[i\]\[j\]\.p\[m\] <== p\[m\];.*\n?",
            b"",
            data,
        )
        return data.replace(
            b"for(var j=0; j<k; j++) pow2[i].p[j] <== p[j];",
            b"// p is a template parameter, not a signal",
        )
    if path.name not in {"extra_field_circuits.circom", "extra_curve.circom"}:
        return data

    def fix_short(match: re.Match[bytes]) -> bytes:
        args = match.group(1)
        return (
            b"BigMultShortLong(" + args + b", 2*n + 10)"
            if args.count(b",") == 1
            else match.group(0)
        )

    def fix_unequal(match: re.Match[bytes]) -> bytes:
        args = match.group(1)
        return (
            b"BigMultShortLongUnequal(" + args + b", 2*n + 10)"
            if args.count(b",") == 2
            else match.group(0)
        )

    data = re.sub(rb"(?<!template )BigMultShortLong\(([^)]+)\)", fix_short, data)
    return re.sub(
        rb"(?<!template )BigMultShortLongUnequal\(([^)]+)\)", fix_unequal, data
    )
