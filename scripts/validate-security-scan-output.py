#!/usr/bin/env python3
"""Validate private scanner output without disclosing report contents."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import stat
import sys
from typing import Any


MAX_LOG_BYTES = 1024 * 1024
MAX_GITLEAKS_REPORT_BYTES = 32 * 1024 * 1024
MAX_TRIVY_REPORT_BYTES = 64 * 1024 * 1024
READ_SIZE = 1024 * 1024
COVERAGE_PATTERN = re.compile(
    rb"permission denied|skipping (?:directory|file)|failed to read|unable to read",
    re.IGNORECASE,
)


class OutputError(RuntimeError):
    """Scanner output violated its private, bounded contract."""


def fail(message: str) -> None:
    raise OutputError(message)


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            fail("scanner JSON contains a duplicate key")
        value[key] = item
    return value


def reject_constant(_: str) -> None:
    fail("scanner JSON contains a non-finite number")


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


def read_private_file(
    path: pathlib.Path,
    expected_parent: pathlib.Path,
    expected_uid: int,
    expected_gid: int,
    maximum_bytes: int,
) -> bytes:
    if (
        not path.is_absolute()
        or not expected_parent.is_absolute()
        or path.parent != expected_parent
        or pathlib.Path(os.path.realpath(expected_parent)) != expected_parent
    ):
        fail("scanner output path is outside the private result directory")
    parent_metadata = expected_parent.lstat()
    if (
        not stat.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != expected_uid
        or parent_metadata.st_gid != expected_gid
        or stat.S_IMODE(parent_metadata.st_mode) != 0o700
    ):
        fail("scanner result directory metadata is invalid")
    parent_fd = os.open(
        expected_parent,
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
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_nlink != 1
                or before.st_size > maximum_bytes
            ):
                fail("scanner output file metadata is invalid")
            raw = bytearray()
            while len(raw) < before.st_size:
                chunk = os.read(
                    descriptor, min(READ_SIZE, before.st_size - len(raw))
                )
                if not chunk:
                    fail("scanner output ended before its pinned size")
                raw.extend(chunk)
            if os.read(descriptor, 1):
                fail("scanner output exceeded its pinned size")
            after = os.fstat(descriptor)
            path_after = os.stat(
                path.name, dir_fd=parent_fd, follow_symlinks=False
            )
            if stat_identity(before) != stat_identity(after) or (
                path_after.st_dev,
                path_after.st_ino,
            ) != (after.st_dev, after.st_ino):
                fail("scanner output changed while it was validated")
            return bytes(raw)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent_fd)


def strict_json(raw: bytes) -> Any:
    try:
        return json.loads(
            raw.decode("utf-8", "strict"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        raise OutputError("scanner report is not strict JSON") from error


def gitleaks_count(value: Any) -> int:
    if not isinstance(value, list):
        fail("Gitleaks report must be a JSON list")
    for finding in value:
        if not isinstance(finding, dict):
            fail("Gitleaks report contains an invalid finding")
        if not isinstance(finding.get("RuleID"), str):
            fail("Gitleaks finding has no rule identifier")
        if not isinstance(finding.get("File"), str):
            fail("Gitleaks finding has no file identifier")
        line = finding.get("StartLine")
        if isinstance(line, bool) or not isinstance(line, int) or line < 1:
            fail("Gitleaks finding has an invalid line identifier")
    return len(value)


def trivy_count(value: Any) -> int:
    if not isinstance(value, dict) or not isinstance(value.get("Results"), list):
        fail("Trivy report has an invalid top-level shape")
    count = 0
    for result in value["Results"]:
        if not isinstance(result, dict):
            fail("Trivy report contains an invalid result")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            fail("Trivy vulnerabilities must be a list or null")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                fail("Trivy report contains an invalid vulnerability")
            severity = vulnerability.get("Severity")
            if not isinstance(severity, str):
                fail("Trivy vulnerability has no severity")
            if severity in {"HIGH", "CRITICAL"}:
                count += 1
    return count


def validate(
    scanner: str,
    report: pathlib.Path,
    log: pathlib.Path,
    result_directory: pathlib.Path,
    expected_uid: int,
    expected_gid: int,
) -> str:
    if expected_uid <= 0 or expected_gid <= 0:
        fail("scanner output validator refuses root")
    maximum_report_bytes = (
        MAX_GITLEAKS_REPORT_BYTES
        if scanner == "gitleaks"
        else MAX_TRIVY_REPORT_BYTES
    )
    report_raw = read_private_file(
        report,
        result_directory,
        expected_uid,
        expected_gid,
        maximum_report_bytes,
    )
    log_raw = read_private_file(
        log,
        result_directory,
        expected_uid,
        expected_gid,
        MAX_LOG_BYTES,
    )
    value = strict_json(report_raw)
    findings = gitleaks_count(value) if scanner == "gitleaks" else trivy_count(value)
    coverage_warning = 1 if COVERAGE_PATTERN.search(log_raw) else 0
    return f"{findings}|{coverage_warning}"


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scanner", choices=("gitleaks", "trivy"), required=True)
    parser.add_argument("--report", type=pathlib.Path, required=True)
    parser.add_argument("--log", type=pathlib.Path, required=True)
    parser.add_argument("--result-directory", type=pathlib.Path, required=True)
    parser.add_argument("--expected-uid", type=int, required=True)
    parser.add_argument("--expected-gid", type=int, required=True)
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    try:
        summary = validate(
            arguments.scanner,
            arguments.report,
            arguments.log,
            arguments.result_directory,
            arguments.expected_uid,
            arguments.expected_gid,
        )
    except (OSError, OutputError) as error:
        print(f"security scanner output validation failed: {error}", file=sys.stderr)
        return 2
    print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
