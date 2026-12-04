#!/usr/bin/env python3
"""Validate an offline Trivy vulnerability DB against a trusted source lock."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any


LOCK_SCHEMA = "sms-platform.trivy-db-lock.v1"
LOCK_KEYS = {
    "schema",
    "trivy_image",
    "db_schema",
    "db_bytes",
    "db_sha256",
    "metadata_bytes",
    "metadata_sha256",
    "updated_at",
    "next_update",
    "downloaded_at",
}
METADATA_KEYS = {"Version", "UpdatedAt", "NextUpdate", "DownloadedAt"}
MAX_LOCK_BYTES = 16 * 1024
MAX_METADATA_BYTES = 16 * 1024
MAX_DB_BYTES = 4 * 1024 * 1024 * 1024
READ_SIZE = 1024 * 1024
MAX_CLOCK_SKEW_SECONDS = 300
MIN_UPDATE_INTERVAL_SECONDS = 6 * 60 * 60
MAX_UPDATE_INTERVAL_SECONDS = 48 * 60 * 60
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
UTC_PATTERN = re.compile(
    r"^(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})"
    r"T(?P<time>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?Z$"
)


class ValidationError(RuntimeError):
    """The offline DB cache or its trust lock violated a closed invariant."""


def fail(message: str) -> None:
    raise ValidationError(message)


def exact_int(value: Any, label: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        fail(f"{label} must be an integer")
    if value < minimum or value > maximum:
        fail(f"{label} is outside the closed bound")
    return value


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            fail("JSON contains a duplicate key")
        value[key] = item
    return value


def reject_constant(_: str) -> None:
    fail("JSON contains a non-finite number")


def parse_json(raw: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8", "strict"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValidationError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value


def parse_utc(value: Any, label: str) -> dt.datetime:
    if not isinstance(value, str):
        fail(f"{label} must be a UTC timestamp")
    match = UTC_PATTERN.fullmatch(value)
    if match is None:
        fail(f"{label} is not strict UTC RFC3339")
    fraction = (match.group("fraction") or "").ljust(6, "0")[:6]
    try:
        parsed = dt.datetime.strptime(
            f"{match.group('date')}T{match.group('time')}",
            "%Y-%m-%dT%H:%M:%S",
        ).replace(tzinfo=dt.timezone.utc, microsecond=int(fraction or "0"))
    except ValueError as error:
        raise ValidationError(f"{label} is not a valid UTC timestamp") from error
    return parsed


def validate_directory(
    path: pathlib.Path, expected_uid: int, expected_gid: int, expected_mode: int
) -> os.stat_result:
    if not path.is_absolute() or pathlib.Path(os.path.realpath(path)) != path:
        fail("Trivy cache directory path is not canonical")
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or metadata.st_gid != expected_gid
        or stat.S_IMODE(metadata.st_mode) != expected_mode
    ):
        fail("Trivy cache directory metadata is invalid")
    return metadata


def validate_directory_entries(path: pathlib.Path, expected: set[str]) -> None:
    observed = set(os.listdir(path))
    if observed != expected:
        fail("Trivy cache directory has an unexpected entry set")


def stat_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_uid,
        value.st_gid,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def read_regular(
    path: pathlib.Path,
    expected_uid: int,
    expected_gid: int,
    allowed_modes: set[int],
    maximum_bytes: int,
) -> tuple[bytes | None, int, str]:
    parent_fd = os.open(
        path.parent,
        os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
    )
    try:
        descriptor = os.open(
            path.name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_fd,
        )
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != expected_uid
                or before.st_gid != expected_gid
                or stat.S_IMODE(before.st_mode) not in allowed_modes
                or before.st_nlink != 1
                or before.st_size < 1
                or before.st_size > maximum_bytes
            ):
                fail("Trivy cache file metadata is invalid")
            digest = hashlib.sha256()
            captured = bytearray() if before.st_size <= MAX_METADATA_BYTES else None
            copied = 0
            while copied < before.st_size:
                chunk = os.read(descriptor, min(READ_SIZE, before.st_size - copied))
                if not chunk:
                    fail("Trivy cache file ended before its pinned size")
                copied += len(chunk)
                digest.update(chunk)
                if captured is not None:
                    captured.extend(chunk)
            if os.read(descriptor, 1):
                fail("Trivy cache file exceeded its pinned size")
            after = os.fstat(descriptor)
            path_after = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            if stat_identity(before) != stat_identity(after) or (
                path_after.st_dev,
                path_after.st_ino,
            ) != (after.st_dev, after.st_ino):
                fail("Trivy cache file changed while it was verified")
            return (
                bytes(captured) if captured is not None else None,
                copied,
                digest.hexdigest(),
            )
        finally:
            os.close(descriptor)
    finally:
        os.close(parent_fd)


def validate(
    cache_dir: pathlib.Path,
    lock_file: pathlib.Path,
    expected_uid: int,
    expected_gid: int,
    expected_trivy_image: str,
    minimum_valid_seconds: int,
) -> str:
    exact_int(expected_uid, "expected uid", 1, 2**31 - 1)
    exact_int(expected_gid, "expected gid", 1, 2**31 - 1)
    exact_int(
        minimum_valid_seconds,
        "minimum validity",
        1,
        MAX_UPDATE_INTERVAL_SECONDS,
    )
    if not expected_trivy_image or "@sha256:" not in expected_trivy_image:
        fail("expected Trivy image is not digest pinned")

    cache_root_before = validate_directory(
        cache_dir, expected_uid, expected_gid, 0o700
    )
    validate_directory_entries(cache_dir, {"db"})
    db_dir = cache_dir / "db"
    db_dir_before = validate_directory(db_dir, expected_uid, expected_gid, 0o500)
    validate_directory_entries(db_dir, {"metadata.json", "trivy.db"})

    lock_raw, _, _ = read_regular(
        lock_file,
        expected_uid,
        expected_gid,
        {0o400, 0o600, 0o644},
        MAX_LOCK_BYTES,
    )
    if lock_raw is None:
        fail("Trivy DB lock is oversized")
    lock = parse_json(lock_raw, "Trivy DB lock")
    if set(lock) != LOCK_KEYS:
        fail("Trivy DB lock has an invalid key set")
    if lock["schema"] != LOCK_SCHEMA:
        fail("Trivy DB lock schema is invalid")
    if lock["trivy_image"] != expected_trivy_image:
        fail("Trivy image does not match the DB lock")
    db_schema = exact_int(lock["db_schema"], "DB schema", 2, 2)
    db_bytes = exact_int(lock["db_bytes"], "DB bytes", 1, MAX_DB_BYTES)
    metadata_bytes = exact_int(
        lock["metadata_bytes"], "metadata bytes", 1, MAX_METADATA_BYTES
    )
    for key in ("db_sha256", "metadata_sha256"):
        if not isinstance(lock[key], str) or SHA256_PATTERN.fullmatch(lock[key]) is None:
            fail("Trivy DB lock contains an invalid digest")

    metadata_raw, observed_metadata_bytes, observed_metadata_sha256 = read_regular(
        db_dir / "metadata.json",
        expected_uid,
        expected_gid,
        {0o400},
        MAX_METADATA_BYTES,
    )
    if metadata_raw is None:
        fail("Trivy metadata is oversized")
    if (
        observed_metadata_bytes != metadata_bytes
        or observed_metadata_sha256 != lock["metadata_sha256"]
    ):
        fail("Trivy metadata does not match the trusted lock")
    metadata = parse_json(metadata_raw, "Trivy DB metadata")
    if set(metadata) != METADATA_KEYS:
        fail("Trivy DB metadata has an invalid key set")
    if exact_int(metadata["Version"], "metadata schema", 2, 2) != db_schema:
        fail("Trivy DB schema does not match the trusted lock")

    _, observed_db_bytes, observed_db_sha256 = read_regular(
        db_dir / "trivy.db",
        expected_uid,
        expected_gid,
        {0o400},
        MAX_DB_BYTES,
    )
    if (
        observed_db_bytes != db_bytes
        or observed_db_sha256 != lock["db_sha256"]
    ):
        fail("Trivy vulnerability DB does not match the trusted lock")

    timestamp_pairs = (
        ("UpdatedAt", "updated_at"),
        ("NextUpdate", "next_update"),
        ("DownloadedAt", "downloaded_at"),
    )
    parsed: dict[str, dt.datetime] = {}
    for metadata_key, lock_key in timestamp_pairs:
        if metadata[metadata_key] != lock[lock_key]:
            fail("Trivy DB timestamps do not match the trusted lock")
        parsed[metadata_key] = parse_utc(metadata[metadata_key], metadata_key)

    now = dt.datetime.now(dt.timezone.utc)
    if (
        parsed["UpdatedAt"] > now + dt.timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
        or parsed["DownloadedAt"] > now + dt.timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
        or parsed["DownloadedAt"] < parsed["UpdatedAt"]
    ):
        fail("Trivy DB timestamps violate the clock boundary")
    update_interval = parsed["NextUpdate"] - parsed["UpdatedAt"]
    if not (
        dt.timedelta(seconds=MIN_UPDATE_INTERVAL_SECONDS)
        <= update_interval
        <= dt.timedelta(seconds=MAX_UPDATE_INTERVAL_SECONDS)
    ):
        fail("Trivy DB update interval is outside the closed bound")
    remaining_seconds = int((parsed["NextUpdate"] - now).total_seconds())
    if remaining_seconds < minimum_valid_seconds:
        fail("Trivy vulnerability DB is stale or too close to expiry")

    if (
        stat_identity(cache_root_before) != stat_identity(cache_dir.stat())
        or stat_identity(db_dir_before) != stat_identity(db_dir.stat())
    ):
        fail("Trivy cache directories changed while they were verified")
    validate_directory_entries(cache_dir, {"db"})
    validate_directory_entries(db_dir, {"metadata.json", "trivy.db"})
    return (
        f"schema={db_schema}|db_bytes={db_bytes}|"
        f"next_update={metadata['NextUpdate']}|remaining_seconds={remaining_seconds}"
    )


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cache-dir", type=pathlib.Path, required=True)
    parser.add_argument("--lock-file", type=pathlib.Path, required=True)
    parser.add_argument("--expected-uid", type=int, required=True)
    parser.add_argument("--expected-gid", type=int, required=True)
    parser.add_argument("--expected-trivy-image", required=True)
    parser.add_argument("--minimum-valid-seconds", type=int, default=1800)
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    try:
        summary = validate(
            arguments.cache_dir,
            arguments.lock_file,
            arguments.expected_uid,
            arguments.expected_gid,
            arguments.expected_trivy_image,
            arguments.minimum_valid_seconds,
        )
    except (OSError, ValidationError) as error:
        print(f"Trivy DB cache validation failed: {error}", file=sys.stderr)
        return 2
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
