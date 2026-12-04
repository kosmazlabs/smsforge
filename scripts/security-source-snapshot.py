#!/usr/bin/env python3
"""Build and verify a private, bounded source-only security scan snapshot."""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import stat
import subprocess
import sys
from dataclasses import dataclass


MAX_FILES = 10_000
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_PATH_BYTES = 4096
READ_SIZE = 1024 * 1024
REQUIRED_SOURCE_PATHS = {
    ".gitleaks.toml",
    ".gitleaks-edge.toml",
    "security/trivy-db-lock.json",
    "scripts/security-scan.sh",
    "scripts/security-source-snapshot.py",
    "scripts/validate-security-scan-output.py",
    "scripts/validate-trivy-db-cache.py",
}
ARTIFACT_SEGMENTS = {
    ".cache",
    ".corepack",
    ".local",
    ".pnpm-bin",
    ".pnpm-store",
    ".tmp",
    "__pycache__",
    "coverage",
    "dist",
    "node_modules",
}
ARTIFACT_ROOT_FILES = {
    "control-api",
    "integration-gateway",
    "message-api",
    "pipeline-worker",
    "provider-gateway",
    "smpp-server",
}
ARTIFACT_SUFFIXES = (
    ".log",
    ".orig",
    ".out",
    ".pyc",
    ".rej",
    ".test",
    ".tsbuildinfo",
)
FORBIDDEN_GIT_ENVIRONMENT = {
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_WORK_TREE",
}


class SnapshotError(RuntimeError):
    """The source inventory or snapshot violated a closed invariant."""


@dataclass(frozen=True)
class Inventory:
    paths: tuple[str, ...]
    tracked: int
    untracked: int
    ignored_included: int
    ignored_excluded: int
    head_present: bool
    raw_tracked: tuple[str, ...]
    raw_untracked: tuple[str, ...]
    raw_ignored: tuple[str, ...]


@dataclass(frozen=True)
class SourcePin:
    relative: str
    identity: tuple[int, ...]
    size: int
    digest: bytes


def fail(message: str) -> None:
    raise SnapshotError(message)


def run_git(
    root: pathlib.Path,
    *arguments: str,
    accepted_exit_codes: tuple[int, ...] = (0,),
) -> bytes:
    for name, value in os.environ.items():
        if value and (
            name in FORBIDDEN_GIT_ENVIRONMENT
            or name == "GIT_CONFIG"
            or name.startswith("GIT_CONFIG_")
        ):
            fail("Git source inventory environment is unsafe")
    result = subprocess.run(
        ["git", *arguments],
        cwd=root,
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode != 0 and result.returncode in accepted_exit_codes:
        return b""
    if result.returncode not in accepted_exit_codes:
        fail("git source inventory failed")
    return result.stdout


def parse_nul_paths(raw: bytes, label: str) -> tuple[str, ...]:
    if raw and not raw.endswith(b"\0"):
        fail(f"{label} inventory is not NUL terminated")
    values: list[str] = []
    for encoded in raw.split(b"\0"):
        if not encoded:
            continue
        if len(encoded) > MAX_PATH_BYTES:
            fail(f"{label} path is too long")
        try:
            value = encoded.decode("utf-8", "strict")
        except UnicodeDecodeError as error:
            raise SnapshotError(f"{label} path is not UTF-8") from error
        path = pathlib.PurePosixPath(value)
        if (
            path.is_absolute()
            or not path.parts
            or any(part in {"", ".", ".."} for part in path.parts)
            or "\\" in value
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            fail(f"{label} path is unsafe")
        values.append(value)
    if len(values) != len(set(values)):
        fail(f"{label} inventory contains a duplicate path")
    return tuple(sorted(values, key=lambda value: value.encode("utf-8")))


def ignored_artifact(path: str) -> bool:
    parts = pathlib.PurePosixPath(path).parts
    basename = parts[-1]
    if any(part in ARTIFACT_SEGMENTS for part in parts):
        return True
    if len(parts) == 1 and basename in ARTIFACT_ROOT_FILES:
        return True
    if basename == ".DS_Store" or basename == ".env" or basename.startswith(".env."):
        return True
    if basename.endswith(ARTIFACT_SUFFIXES):
        return True
    return path.startswith("deploy/offline/bundles/") or path.startswith(
        "docs/evidence/generated/"
    )


def validate_git_excludes(root: pathlib.Path) -> None:
    configured = run_git(
        root,
        "config",
        "--get",
        "core.excludesFile",
        accepted_exit_codes=(0, 1),
    )
    if configured.strip():
        fail("core.excludesFile is forbidden for the security source inventory")
    git_directory = root / ".git"
    git_metadata = git_directory.lstat()
    if not stat.S_ISDIR(git_metadata.st_mode):
        fail("security source inventory requires a local Git metadata directory")
    info_exclude = git_directory / "info" / "exclude"
    if os.path.lexists(info_exclude):
        metadata = info_exclude.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > 64 * 1024
        ):
            fail("Git info exclude is not a regular file")
        descriptor = os.open(
            info_exclude, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        )
        try:
            before = os.fstat(descriptor)
            if stat_identity(before) != stat_identity(metadata):
                fail("Git info exclude changed before it was read")
            raw = os.read(descriptor, metadata.st_size + 1)
            if len(raw) != metadata.st_size:
                fail("Git info exclude changed while it was read")
            after = os.fstat(descriptor)
            path_after = info_exclude.lstat()
            if (
                stat_identity(before) != stat_identity(after)
                or (path_after.st_dev, path_after.st_ino)
                != (after.st_dev, after.st_ino)
            ):
                fail("Git info exclude changed while it was read")
        finally:
            os.close(descriptor)
        for line in raw.decode("utf-8", "strict").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                fail("active Git info exclude rules are forbidden")


def collect_inventory(root: pathlib.Path) -> Inventory:
    validate_git_excludes(root)
    tracked = parse_nul_paths(
        run_git(root, "ls-files", "-z", "--cached"), "tracked"
    )
    untracked = parse_nul_paths(
        run_git(root, "ls-files", "-z", "--others", "--exclude-standard"),
        "untracked",
    )
    ignored = parse_nul_paths(
        run_git(
            root,
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
        ),
        "ignored",
    )
    if set(tracked) & set(untracked):
        fail("tracked and untracked inventories overlap")
    ignored_source = tuple(path for path in ignored if not ignored_artifact(path))
    ignored_artifacts = tuple(path for path in ignored if ignored_artifact(path))
    combined = tuple(
        sorted(
            set(tracked) | set(untracked) | set(ignored_source),
            key=lambda value: value.encode("utf-8"),
        )
    )
    if not REQUIRED_SOURCE_PATHS.issubset(combined):
        fail("required security source is absent from the inventory")
    if not combined or len(combined) > MAX_FILES:
        fail("security source file count is outside the closed bound")
    head_present = bool(
        run_git(
            root,
            "rev-parse",
            "--verify",
            "HEAD",
            accepted_exit_codes=(0, 1, 128),
        ).strip()
    )
    return Inventory(
        paths=combined,
        tracked=len(tracked),
        untracked=len(untracked),
        ignored_included=len(ignored_source),
        ignored_excluded=len(ignored_artifacts),
        head_present=head_present,
        raw_tracked=tracked,
        raw_untracked=untracked,
        raw_ignored=ignored,
    )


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


def open_parent(root_fd: int, parts: tuple[str, ...]) -> int:
    current = os.dup(root_fd)
    try:
        for part in parts:
            following = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=current,
            )
            os.close(current)
            current = following
        return current
    except BaseException:
        os.close(current)
        raise


def write_all(descriptor: int, value: bytes) -> None:
    offset = 0
    while offset < len(value):
        written = os.write(descriptor, value[offset:])
        if written <= 0:
            fail("snapshot write made no progress")
        offset += written


def add_manifest_entry(
    manifest: "hashlib._Hash", relative: str, size: int, digest: bytes
) -> None:
    manifest.update(relative.encode("utf-8"))
    manifest.update(b"\0")
    manifest.update(b"0400\0")
    manifest.update(str(size).encode("ascii"))
    manifest.update(b"\0")
    manifest.update(digest)
    manifest.update(b"\n")


def validate_output_root(output: pathlib.Path, expected_mode: int) -> os.stat_result:
    if not output.is_absolute() or output.is_symlink() or not output.is_dir():
        fail("snapshot output root is unsafe")
    metadata = output.stat()
    if (
        metadata.st_uid != os.geteuid()
        or metadata.st_gid != os.getegid()
        or stat.S_IMODE(metadata.st_mode) != expected_mode
    ):
        fail("snapshot output root metadata is invalid")
    return metadata


def copy_one(root_fd: int, output: pathlib.Path, relative: str) -> SourcePin:
    parts = pathlib.PurePosixPath(relative).parts
    parent_fd = open_parent(root_fd, parts[:-1])
    try:
        source_fd = os.open(
            parts[-1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent_fd
        )
        try:
            before = os.fstat(source_fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
                or before.st_size < 0
                or before.st_size > MAX_FILE_BYTES
            ):
                fail("source inventory contains an unsafe file")
            destination = output.joinpath(*parts)
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            destination_fd = os.open(
                destination,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_CLOEXEC
                | os.O_NOFOLLOW,
                0o400,
            )
            digest = hashlib.sha256()
            copied = 0
            try:
                while copied < before.st_size:
                    chunk = os.read(source_fd, min(READ_SIZE, before.st_size - copied))
                    if not chunk:
                        fail("source file ended before its pinned size")
                    copied += len(chunk)
                    digest.update(chunk)
                    write_all(destination_fd, chunk)
                if os.read(source_fd, 1):
                    fail("source file exceeded its pinned size")
                os.fchmod(destination_fd, 0o400)
                os.fsync(destination_fd)
            finally:
                os.close(destination_fd)
            after = os.fstat(source_fd)
            path_after = os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
            if stat_identity(before) != stat_identity(after) or (
                path_after.st_dev,
                path_after.st_ino,
            ) != (after.st_dev, after.st_ino):
                fail("source file changed while the snapshot was built")
            return SourcePin(
                relative=relative,
                identity=stat_identity(after),
                size=copied,
                digest=digest.digest(),
            )
        finally:
            os.close(source_fd)
    finally:
        os.close(parent_fd)


def pin_source_directories(
    root_fd: int, paths: tuple[str, ...]
) -> tuple[tuple[str, tuple[int, ...]], ...]:
    relative_directories = {""}
    for relative in paths:
        parts = pathlib.PurePosixPath(relative).parts
        for index in range(1, len(parts)):
            relative_directories.add(
                pathlib.PurePosixPath(*parts[:index]).as_posix()
            )
    pins: list[tuple[str, tuple[int, ...]]] = []
    for relative in sorted(
        relative_directories, key=lambda value: value.encode("utf-8")
    ):
        parts = () if not relative else pathlib.PurePosixPath(relative).parts
        descriptor = open_parent(root_fd, parts)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISDIR(metadata.st_mode):
                fail("source inventory parent is not a directory")
            pins.append((relative, stat_identity(metadata)))
        finally:
            os.close(descriptor)
    return tuple(pins)


def verify_source_directories(
    root_fd: int, pins: tuple[tuple[str, tuple[int, ...]], ...]
) -> None:
    for relative, expected_identity in pins:
        parts = () if not relative else pathlib.PurePosixPath(relative).parts
        descriptor = open_parent(root_fd, parts)
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or stat_identity(metadata) != expected_identity
            ):
                fail("source directory changed while the snapshot was built")
        finally:
            os.close(descriptor)


def verify_source_pin(root_fd: int, pin: SourcePin) -> None:
    parts = pathlib.PurePosixPath(pin.relative).parts
    parent_fd = open_parent(root_fd, parts[:-1])
    try:
        descriptor = os.open(
            parts[-1],
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
            dir_fd=parent_fd,
        )
        try:
            before = os.fstat(descriptor)
            if stat_identity(before) != pin.identity:
                fail("source file changed after it was copied")
            digest = hashlib.sha256()
            copied = 0
            while copied < before.st_size:
                chunk = os.read(descriptor, min(READ_SIZE, before.st_size - copied))
                if not chunk:
                    fail("source file ended before its verification size")
                copied += len(chunk)
                digest.update(chunk)
            if os.read(descriptor, 1):
                fail("source file exceeded its verification size")
            after = os.fstat(descriptor)
            path_after = os.stat(
                parts[-1], dir_fd=parent_fd, follow_symlinks=False
            )
            if (
                stat_identity(before) != stat_identity(after)
                or (path_after.st_dev, path_after.st_ino)
                != (after.st_dev, after.st_ino)
                or copied != pin.size
                or digest.digest() != pin.digest
            ):
                fail("source file changed after it was copied")
        finally:
            os.close(descriptor)
    finally:
        os.close(parent_fd)


def build(root: pathlib.Path, output: pathlib.Path) -> str:
    root = root.resolve(strict=True)
    if root.is_symlink() or not root.is_dir():
        fail("source root is unsafe")
    if pathlib.Path(run_git(root, "rev-parse", "--show-toplevel").decode().strip()) != root:
        fail("source root is not the exact Git toplevel")
    validate_output_root(output, 0o700)
    if any(output.iterdir()):
        fail("snapshot output root is not empty")
    if os.path.commonpath((str(root), str(output))) == str(root):
        fail("snapshot output must be outside the source root")

    root_before = root.stat()
    inventory = collect_inventory(root)
    root_fd = os.open(
        root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    total = 0
    manifest = hashlib.sha256()
    source_pins: list[SourcePin] = []
    try:
        directory_pins = pin_source_directories(root_fd, inventory.paths)
        for relative in inventory.paths:
            source_pin = copy_one(root_fd, output, relative)
            source_pins.append(source_pin)
            total += source_pin.size
            if total > MAX_TOTAL_BYTES:
                fail("security source snapshot exceeds the total byte bound")
            add_manifest_entry(
                manifest,
                source_pin.relative,
                source_pin.size,
                source_pin.digest,
            )
        for source_pin in source_pins:
            verify_source_pin(root_fd, source_pin)
        verify_source_directories(root_fd, directory_pins)
    finally:
        os.close(root_fd)

    inventory_after = collect_inventory(root)
    if (
        inventory.raw_tracked != inventory_after.raw_tracked
        or inventory.raw_untracked != inventory_after.raw_untracked
        or inventory.raw_ignored != inventory_after.raw_ignored
        or stat_identity(root_before) != stat_identity(root.stat())
    ):
        fail("source inventory changed while the snapshot was built")

    directories = [output]
    directories.extend(path for path in output.rglob("*") if path.is_dir())
    for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
        if directory.is_symlink():
            fail("snapshot contains a symlink directory")
        directory.chmod(0o500)

    return "|".join(
        (
            str(len(inventory.paths)),
            str(total),
            manifest.hexdigest(),
            str(inventory.tracked),
            str(inventory.untracked),
            str(inventory.ignored_included),
            str(inventory.ignored_excluded),
            "1" if inventory.head_present else "0",
        )
    )


def validate_expected_integrity(
    expected_files: int, expected_bytes: int, expected_sha256: str
) -> None:
    if expected_files < 1 or expected_files > MAX_FILES:
        fail("expected snapshot file count is outside the closed bound")
    if expected_bytes < 0 or expected_bytes > MAX_TOTAL_BYTES:
        fail("expected snapshot byte count is outside the closed bound")
    if len(expected_sha256) != 64 or any(
        character not in "0123456789abcdef" for character in expected_sha256
    ):
        fail("expected snapshot digest is invalid")


def verify(
    output: pathlib.Path,
    expected_files: int,
    expected_bytes: int,
    expected_sha256: str,
) -> str:
    validate_expected_integrity(expected_files, expected_bytes, expected_sha256)
    root_before = validate_output_root(output, 0o500)
    manifest = hashlib.sha256()
    total = 0
    count = 0
    relative_files: list[str] = []
    actual_directories: set[str] = set()
    for current, directory_names, file_names in os.walk(
        output, topdown=True, followlinks=False
    ):
        directory_names.sort(key=lambda value: value.encode("utf-8"))
        file_names.sort(key=lambda value: value.encode("utf-8"))
        current_path = pathlib.Path(current)
        current_metadata = current_path.lstat()
        if (
            not stat.S_ISDIR(current_metadata.st_mode)
            or stat.S_IMODE(current_metadata.st_mode) != 0o500
            or current_metadata.st_uid != os.geteuid()
            or current_metadata.st_gid != os.getegid()
        ):
            fail("snapshot directory metadata drifted")
        current_relative = current_path.relative_to(output).as_posix()
        actual_directories.add("" if current_relative == "." else current_relative)
        for name in directory_names:
            candidate = current_path / name
            metadata = candidate.lstat()
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o500
                or metadata.st_uid != os.geteuid()
                or metadata.st_gid != os.getegid()
            ):
                fail("snapshot contains an unsafe directory")
        for name in file_names:
            candidate = current_path / name
            relative_files.append(candidate.relative_to(output).as_posix())

    relative_files.sort(key=lambda value: value.encode("utf-8"))
    if len(relative_files) != len(set(relative_files)):
        fail("snapshot contains a duplicate file path")
    expected_directories = {""}
    for relative in relative_files:
        parts = pathlib.PurePosixPath(relative).parts
        for index in range(1, len(parts)):
            expected_directories.add(pathlib.PurePosixPath(*parts[:index]).as_posix())
    if actual_directories != expected_directories:
        fail("snapshot directory inventory drifted")

    root_fd = os.open(
        output, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    )
    try:
        for relative in relative_files:
            parts = pathlib.PurePosixPath(relative).parts
            parent_fd = open_parent(root_fd, parts[:-1])
            try:
                descriptor = os.open(
                    parts[-1],
                    os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                    dir_fd=parent_fd,
                )
                try:
                    before = os.fstat(descriptor)
                    if (
                        not stat.S_ISREG(before.st_mode)
                        or stat.S_IMODE(before.st_mode) != 0o400
                        or before.st_uid != os.geteuid()
                        or before.st_gid != os.getegid()
                        or before.st_nlink != 1
                        or before.st_size > MAX_FILE_BYTES
                    ):
                        fail("snapshot file metadata drifted")
                    digest = hashlib.sha256()
                    copied = 0
                    while copied < before.st_size:
                        chunk = os.read(
                            descriptor, min(READ_SIZE, before.st_size - copied)
                        )
                        if not chunk:
                            fail("snapshot file ended before its pinned size")
                        copied += len(chunk)
                        digest.update(chunk)
                    if os.read(descriptor, 1):
                        fail("snapshot file exceeded its pinned size")
                    after = os.fstat(descriptor)
                    path_after = os.stat(
                        parts[-1], dir_fd=parent_fd, follow_symlinks=False
                    )
                    if stat_identity(before) != stat_identity(after) or (
                        path_after.st_dev,
                        path_after.st_ino,
                    ) != (after.st_dev, after.st_ino):
                        fail("snapshot file changed while it was verified")
                finally:
                    os.close(descriptor)
            finally:
                os.close(parent_fd)
            total += copied
            count += 1
            if total > MAX_TOTAL_BYTES or count > MAX_FILES:
                fail("snapshot verification exceeded a closed bound")
            add_manifest_entry(manifest, relative, copied, digest.digest())
    finally:
        os.close(root_fd)
    if count == 0:
        fail("snapshot is empty")
    if stat_identity(root_before) != stat_identity(output.stat()):
        fail("snapshot root changed while it was verified")
    observed_sha256 = manifest.hexdigest()
    if (
        count != expected_files
        or total != expected_bytes
        or observed_sha256 != expected_sha256
    ):
        fail("snapshot integrity does not match the build pin")
    return f"{count}|{total}|{observed_sha256}"


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subcommands = parser.add_subparsers(dest="command", required=True)
    build_parser = subcommands.add_parser("build")
    build_parser.add_argument("--root", type=pathlib.Path, required=True)
    build_parser.add_argument("--output", type=pathlib.Path, required=True)
    verify_parser = subcommands.add_parser("verify")
    verify_parser.add_argument("--output", type=pathlib.Path, required=True)
    verify_parser.add_argument("--expected-files", type=int, required=True)
    verify_parser.add_argument("--expected-bytes", type=int, required=True)
    verify_parser.add_argument("--expected-sha256", required=True)
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    try:
        if arguments.command == "build":
            print(build(arguments.root, arguments.output))
        else:
            print(
                verify(
                    arguments.output,
                    arguments.expected_files,
                    arguments.expected_bytes,
                    arguments.expected_sha256,
                )
            )
    except (OSError, SnapshotError, UnicodeError) as error:
        print(f"security source snapshot failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
