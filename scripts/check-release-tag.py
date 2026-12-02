#!/usr/bin/env python3
"""Validate a release tag against the root Cargo manifest (Python 3.11+)."""

import re
import sys
import tomllib
from pathlib import Path


# SemVer 2.0.0, with optional prerelease and build identifiers.
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def release_version(tag: str, manifest_version: str) -> str:
    version = tag.removeprefix("v")
    match = SEMVER.fullmatch(version)
    if match is None or any(
        part.isdigit() and len(part) > 1 and part.startswith("0")
        for part in (match.group("prerelease") or "").split(".")
    ):
        raise ValueError(f"Invalid SemVer release tag: {tag!r}")
    if version != manifest_version:
        raise ValueError(
            f"Tag {tag!r} does not match Cargo.toml version {manifest_version!r}"
        )
    return version


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} <release-tag>")
    manifest = Path(__file__).resolve().parents[1] / "Cargo.toml"
    with manifest.open("rb") as file:
        package = tomllib.load(file)["package"]
    try:
        version = release_version(sys.argv[1], package["version"])
    except ValueError as error:
        sys.exit(str(error))
    print(version)


if __name__ == "__main__":
    main()
