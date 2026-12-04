#!/usr/bin/env python3
"""Compute the canonical migration-chain evidence used at runtime startup."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MIGRATIONS = ROOT / "supabase" / "migrations"
MIGRATION_NAME = re.compile(r"^(?P<version>[0-9]{14})_[A-Za-z0-9][A-Za-z0-9_.-]*\.sql$")
CHECKSUM = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_MIGRATIONS = 10_000
MAX_MIGRATION_BYTES = 32 * 1024 * 1024


class IntegrityError(ValueError):
    """The local migration set cannot produce authoritative release evidence."""


@dataclass(frozen=True)
class Integrity:
    applied_migration_version: str
    rls_migration_checksum: str
    migration_count: int


def compute(directory: Path) -> Integrity:
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise IntegrityError("migration path is not a directory")

    sql_entries = sorted(directory.glob("*.sql"), key=lambda path: path.name)
    if not sql_entries or len(sql_entries) > MAX_MIGRATIONS:
        raise IntegrityError("migration count is outside the supported range")

    versions: set[str] = set()
    records: list[tuple[str, str]] = []
    for path in sql_entries:
        match = MIGRATION_NAME.fullmatch(path.name)
        if match is None:
            raise IntegrityError(f"invalid migration filename: {path.name}")
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
            raise IntegrityError(f"migration is not a regular file: {path.name}")
        if metadata.st_size < 1 or metadata.st_size > MAX_MIGRATION_BYTES:
            raise IntegrityError(f"migration size is outside the supported range: {path.name}")
        version = match.group("version")
        if version in versions:
            raise IntegrityError(f"duplicate migration version: {version}")
        versions.add(version)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        records.append((version, digest))

    # A final LF is part of the contract. The database function constructs the
    # identical version:raw-file-sha256 records ordered by version.
    canonical = "".join(f"{version}:{digest}\n" for version, digest in records).encode("ascii")
    chain_digest = hashlib.sha256(canonical).hexdigest()
    return Integrity(
        applied_migration_version=records[-1][0],
        rls_migration_checksum=f"sha256:{chain_digest}",
        migration_count=len(records),
    )


def verify(result: Integrity, expected_version: str | None, expected_checksum: str | None) -> None:
    if (expected_version is None) != (expected_checksum is None):
        raise IntegrityError("expected version and checksum must be supplied together")
    if expected_version is None:
        return
    if not re.fullmatch(r"[0-9]{14}", expected_version) or not CHECKSUM.fullmatch(expected_checksum or ""):
        raise IntegrityError("expected evidence has an invalid format")
    if result.applied_migration_version != expected_version or result.rls_migration_checksum != expected_checksum:
        raise IntegrityError("migration release evidence does not match")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--migrations", type=Path, default=DEFAULT_MIGRATIONS)
    parser.add_argument("--format", choices=("json", "env"), default="json")
    parser.add_argument("--expected-version")
    parser.add_argument("--expected-checksum")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        result = compute(args.migrations)
        verify(result, args.expected_version, args.expected_checksum)
    except (IntegrityError, OSError) as error:
        print(f"migration integrity: {error}", file=sys.stderr)
        return 1
    if args.format == "env":
        print(f"EXPECTED_MIGRATION_VERSION={result.applied_migration_version}")
        print(f"EXPECTED_RLS_MIGRATION_CHECKSUM={result.rls_migration_checksum}")
        print(f"MIGRATION_COUNT={result.migration_count}")
    else:
        print(json.dumps(asdict(result), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

