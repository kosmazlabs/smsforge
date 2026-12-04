#!/usr/bin/env python3
"""Preflight and extract the exact local PostgreSQL backup tar contract."""

from __future__ import annotations

import argparse
import os
import stat
import sys
import tarfile
from pathlib import Path


class BackupArchiveError(ValueError):
    """The local backup archive does not match the bounded format."""


MEMBER_LIMITS = {
    "manifest.env": 16 * 1024,
    "migration-ledger.tsv": 4 * 1024 * 1024,
    "application-roles.tsv": 1024 * 1024,
    "database.dump": 1024 * 1024 * 1024,
}
EXPECTED_MEMBERS = tuple(MEMBER_LIMITS)
TAR_BLOCK_SIZE = 512
MIN_END_PADDING = 2 * TAR_BLOCK_SIZE
MAX_END_PADDING = 20 * TAR_BLOCK_SIZE
MAX_ARCHIVE_BYTES = (
    sum(MEMBER_LIMITS.values())
    + len(EXPECTED_MEMBERS) * TAR_BLOCK_SIZE
    + len(EXPECTED_MEMBERS) * (TAR_BLOCK_SIZE - 1)
    + MAX_END_PADDING
)
COPY_CHUNK_BYTES = 1024 * 1024


def _regular_file(path: Path, field: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise BackupArchiveError(f"{field} is unavailable") from error
    if not stat.S_ISREG(metadata.st_mode) or path.is_symlink():
        raise BackupArchiveError(f"{field} is not a regular file")
    return metadata


def _safe_destination(path: Path) -> None:
    if not path.is_absolute():
        raise BackupArchiveError("destination must be absolute")
    try:
        metadata = path.lstat()
    except OSError as error:
        raise BackupArchiveError("destination is unavailable") from error
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or path.is_symlink()
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise BackupArchiveError("destination is not a private owned directory")
    try:
        if any(path.iterdir()):
            raise BackupArchiveError("destination is not empty")
    except OSError as error:
        raise BackupArchiveError("destination could not be inspected") from error


def _padded_size(size: int) -> int:
    return (size + TAR_BLOCK_SIZE - 1) // TAR_BLOCK_SIZE * TAR_BLOCK_SIZE


def _validate_members(
    archive: tarfile.TarFile,
    archive_size: int,
) -> tuple[tarfile.TarInfo, ...]:
    try:
        members = tuple(archive.getmembers())
    except (OSError, tarfile.TarError) as error:
        raise BackupArchiveError("archive headers are invalid") from error
    names = tuple(member.name for member in members)
    if len(names) != len(set(names)):
        raise BackupArchiveError("archive contains duplicate members")
    if names != EXPECTED_MEMBERS:
        raise BackupArchiveError("archive member order or names do not match")

    expected_offset = 0
    total_size = 0
    for member in members:
        limit = MEMBER_LIMITS[member.name]
        if (
            member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE)
            or not member.isfile()
            or member.linkname != ""
            or member.pax_headers
            or getattr(member, "sparse", None)
        ):
            raise BackupArchiveError("archive members must be ordinary files")
        if member.size < 1 or member.size > limit:
            raise BackupArchiveError("archive member size is outside its bound")
        if member.uid != 0 or member.gid != 0 or stat.S_IMODE(member.mode) != 0o600:
            raise BackupArchiveError("archive member ownership or mode does not match")
        if member.offset != expected_offset or member.offset_data != member.offset + TAR_BLOCK_SIZE:
            raise BackupArchiveError("archive contains hidden or non-contiguous headers")
        expected_offset = member.offset_data + _padded_size(member.size)
        total_size += member.size

    if total_size > sum(MEMBER_LIMITS.values()):
        raise BackupArchiveError("archive content exceeds the total bound")
    padding_size = archive_size - expected_offset
    if padding_size < MIN_END_PADDING or padding_size > MAX_END_PADDING:
        raise BackupArchiveError("archive end padding does not match")
    return members


def _validate_zero_padding(path: Path, offset: int, archive_size: int) -> None:
    try:
        with path.open("rb", buffering=0) as source:
            source.seek(offset)
            remaining = archive_size - offset
            while remaining:
                chunk = source.read(min(remaining, COPY_CHUNK_BYTES))
                if not chunk or any(chunk):
                    raise BackupArchiveError("archive has non-zero trailing data")
                remaining -= len(chunk)
    except BackupArchiveError:
        raise
    except OSError as error:
        raise BackupArchiveError("archive padding could not be verified") from error


def _extract_members(
    archive: tarfile.TarFile,
    members: tuple[tarfile.TarInfo, ...],
    destination: Path,
) -> None:
    created: list[Path] = []
    try:
        for member in members:
            target = destination / member.name
            descriptor = os.open(
                target,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            created.append(target)
            copied = 0
            try:
                source = archive.extractfile(member)
                if source is None:
                    raise BackupArchiveError("archive member data is unavailable")
                with source, os.fdopen(descriptor, "wb", closefd=True) as output:
                    descriptor = -1
                    while True:
                        chunk = source.read(COPY_CHUNK_BYTES)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > member.size:
                            raise BackupArchiveError("archive member exceeded its declared size")
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
            if copied != member.size:
                raise BackupArchiveError("archive member is truncated")
            metadata = target.lstat()
            if not stat.S_ISREG(metadata.st_mode) or target.is_symlink() or stat.S_IMODE(metadata.st_mode) != 0o600:
                raise BackupArchiveError("extracted member is unsafe")
    except (BackupArchiveError, OSError, tarfile.TarError) as error:
        for target in reversed(created):
            try:
                target.unlink()
            except OSError:
                pass
        if isinstance(error, BackupArchiveError):
            raise
        raise BackupArchiveError("archive extraction failed") from error


def validate_and_extract(archive_path: Path, destination: Path) -> None:
    metadata = _regular_file(archive_path, "archive")
    if metadata.st_size < MIN_END_PADDING or metadata.st_size > MAX_ARCHIVE_BYTES:
        raise BackupArchiveError("archive size is outside the bound")
    _safe_destination(destination)
    try:
        with tarfile.open(archive_path, mode="r:") as archive:
            members = _validate_members(archive, metadata.st_size)
            last = members[-1]
            content_end = last.offset_data + _padded_size(last.size)
            _validate_zero_padding(archive_path, content_end, metadata.st_size)
            _extract_members(archive, members, destination)
    except BackupArchiveError:
        raise
    except (OSError, tarfile.TarError) as error:
        raise BackupArchiveError("archive is not a valid uncompressed tar") from error


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        validate_and_extract(args.archive, args.destination)
    except BackupArchiveError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
