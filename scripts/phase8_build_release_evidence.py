#!/usr/bin/env python3
"""Build a canonical, hash-bound release evidence inventory.

This tool inventories release inputs.  It deliberately does not sign artifacts,
resolve OCI graphs from a registry, or decide that external evidence is valid.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

import migration_release_integrity


ROOT = Path(__file__).resolve().parent.parent
FORMAT_VERSION = 1
MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_SBOM_BYTES = 32 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
MAX_SOURCE_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_IMAGES = 32
MAX_EVIDENCE = 256
DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
HEX_OBJECT_ID = re.compile(r"^[0-9a-f]{40,64}$")
RELEASE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$")
RECORD_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,255}$")
OUTPUT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$")
OCI_COMPONENT = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$")
OCI_HOST = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
RFC3339_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
SPDX_ELEMENT_ID = re.compile(r"^SPDXRef-[A-Za-z0-9.-]+$")
SPDX_NAMESPACE = re.compile(r"^(?:https?://[^\s]+|urn:[A-Za-z0-9][A-Za-z0-9:._/-]+)$")
CYCLONEDX_SERIAL = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
CYCLONEDX_COMPONENT_TYPES = {
    "application",
    "container",
    "data",
    "device",
    "device-driver",
    "file",
    "firmware",
    "framework",
    "library",
    "machine-learning-model",
    "operating-system",
    "platform",
}

EXPECTED_IMAGES = {
    "control-api",
    "integration-gateway",
    "media-gateway",
    "message-api",
    "pipeline-worker",
    "provider-gateway",
    "smpp-server",
    "web",
}
REQUIRED_EVIDENCE_KINDS = {
    "build-provenance",
    "configuration",
    "license-report",
    "security-scan",
    "signature-verification",
    "test-report",
}


class EvidenceError(ValueError):
    """Release evidence cannot be built without weakening its contract."""


def fail(message: str) -> None:
    raise EvidenceError(message)


@dataclass(frozen=True)
class OutputTarget:
    parent: Path
    descriptor: int
    device: int
    inode: int
    manifest_name: str
    checksum_name: str


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def strict_json(payload: bytes, field: str) -> Any:
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"{field} is not strict UTF-8 JSON: {error}")


def exact_keys(value: Any, expected: set[str], field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        fail(f"{field} must be an object")
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        fail(f"{field} keys differ; missing={missing}, extra={extra}")
    return value


def open_directory_without_symlinks(directory: Path, field: str) -> int:
    if not directory.is_absolute() or directory.anchor != os.sep:
        fail(f"{field} directory must be an absolute POSIX path")
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        fail("release evidence requires O_DIRECTORY and O_NOFOLLOW support")

    parts = directory.parts
    if any(part in ("", ".", "..") for part in parts[1:]):
        fail(f"{field} directory must not contain traversal components")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        descriptor = os.open(os.sep, flags)
    except OSError as error:
        fail(f"{field} directory cannot be opened safely: {error}")
    try:
        for part in parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=descriptor)
            except OSError as error:
                fail(f"{field} must not traverse a symlink or unsafe directory: {error}")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def bounded_regular_file(base: Path, relative: Any, maximum: int, field: str) -> tuple[Path, bytes]:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        fail(f"{field} must be a non-empty POSIX relative path")
    components = relative.split("/")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or any(part in ("", ".", "..") for part in components):
        fail(f"{field} must not contain absolute or traversal components")

    directory_descriptor = open_directory_without_symlinks(base, field)
    try:
        directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        for part in components[:-1]:
            try:
                child = os.open(part, directory_flags, dir_fd=directory_descriptor)
            except OSError as error:
                fail(f"{field} must not traverse a symlink or unsafe directory: {error}")
            os.close(directory_descriptor)
            directory_descriptor = child
        try:
            descriptor = os.open(
                components[-1],
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=directory_descriptor,
            )
        except OSError as error:
            fail(f"{field} must be a regular file and must not be a symlink: {error}")
    finally:
        os.close(directory_descriptor)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            fail(f"{field} is not a regular file")
        if before.st_size < 1 or before.st_size > maximum:
            fail(f"{field} size is outside 1..{maximum} bytes")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(descriptor)
        if len(payload) != before.st_size or before.st_size != after.st_size:
            fail(f"{field} changed while it was being read")
        if (before.st_dev, before.st_ino, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_mtime_ns,
        ):
            fail(f"{field} metadata changed while it was being read")
        return base.joinpath(*components), payload
    finally:
        os.close(descriptor)


def validate_digest(value: Any, field: str) -> str:
    if not isinstance(value, str):
        fail(f"{field} must be a SHA-256 digest")
    match = DIGEST.fullmatch(value)
    if match is None or len(set(match.group(1))) == 1:
        fail(f"{field} must be a non-placeholder SHA-256 digest")
    return value


def validate_oci_repository(value: Any, field: str) -> str:
    message = f"{field} must be a tag-free, digest-free OCI repository without a scheme or query"
    if not isinstance(value, str) or not 1 <= len(value) <= 512 or not value.isascii():
        fail(message)
    if value != value.lower() or any(character in value for character in ("@", "?", "#")):
        fail(message)
    if "://" in value or value.startswith("/") or value.endswith("/"):
        fail(message)

    parts = value.split("/")
    if not parts or any(not part for part in parts):
        fail(message)
    path_parts = parts
    if ":" in parts[0]:
        if len(parts) < 2 or parts[0].count(":") != 1:
            fail(message)
        host, port = parts[0].rsplit(":", 1)
        if OCI_HOST.fullmatch(host) is None or re.fullmatch(r"[1-9][0-9]{0,4}", port) is None:
            fail(message)
        if int(port) > 65_535:
            fail(message)
        path_parts = parts[1:]
    if any(":" in part or OCI_COMPONENT.fullmatch(part) is None for part in path_parts):
        fail(message)
    return value


def nonempty_text(value: Any, maximum: int = 1024) -> bool:
    return (
        isinstance(value, str)
        and value == value.strip()
        and 1 <= len(value) <= maximum
        and all(ord(character) >= 0x20 and ord(character) != 0x7F for character in value)
    )


def valid_utc_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or RFC3339_UTC.fullmatch(value) is None:
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def sbom_fail(field: str, detail: str) -> None:
    fail(f"{field} must be a complete supported SPDX 2.3 or CycloneDX 1.6 JSON document: {detail}")


def validate_spdx_sbom(
    value: dict[str, Any], field: str, expected_image: str, architecture: str
) -> str:
    if value.get("spdxVersion") != "SPDX-2.3":
        sbom_fail(field, "unsupported SPDX version")
    if value.get("dataLicense") != "CC0-1.0" or value.get("SPDXID") != "SPDXRef-DOCUMENT":
        sbom_fail(field, "invalid SPDX document identity or data license")
    if value.get("name") != f"{expected_image}-{architecture}":
        sbom_fail(field, "SPDX document name does not match the image and architecture")
    namespace = value.get("documentNamespace")
    if not isinstance(namespace, str) or len(namespace) > 2048 or SPDX_NAMESPACE.fullmatch(namespace) is None:
        sbom_fail(field, "SPDX document namespace is missing or invalid")

    creation = value.get("creationInfo")
    if not isinstance(creation, dict) or not valid_utc_timestamp(creation.get("created")):
        sbom_fail(field, "SPDX creationInfo.created must be a canonical UTC timestamp")
    creators = creation.get("creators")
    if not isinstance(creators, list) or not creators:
        sbom_fail(field, "SPDX creationInfo.creators must be non-empty")
    creator_prefixes = ("Tool: ", "Organization: ", "Person: ")
    if any(not nonempty_text(creator) or not creator.startswith(creator_prefixes) for creator in creators):
        sbom_fail(field, "SPDX creator entries have an invalid shape")

    packages = value.get("packages")
    if not isinstance(packages, list) or not packages:
        sbom_fail(field, "SPDX package inventory must be non-empty")
    package_ids: set[str] = set()
    packages_by_id: dict[str, dict[str, Any]] = {}
    required_text = (
        "name",
        "versionInfo",
        "downloadLocation",
        "licenseConcluded",
        "licenseDeclared",
        "copyrightText",
    )
    for index, package in enumerate(packages):
        if not isinstance(package, dict):
            sbom_fail(field, f"SPDX packages[{index}] must be an object")
        identifier = package.get("SPDXID")
        if not isinstance(identifier, str) or SPDX_ELEMENT_ID.fullmatch(identifier) is None:
            sbom_fail(field, f"SPDX packages[{index}].SPDXID is invalid")
        if identifier in package_ids:
            sbom_fail(field, "SPDX package identifiers must be unique")
        if any(not nonempty_text(package.get(key), 2048) for key in required_text):
            sbom_fail(field, f"SPDX packages[{index}] is missing required package identity/license fields")
        if type(package.get("filesAnalyzed")) is not bool:
            sbom_fail(field, f"SPDX packages[{index}].filesAnalyzed must be boolean")
        package_ids.add(identifier)
        packages_by_id[identifier] = package

    described = value.get("documentDescribes")
    if (
        not isinstance(described, list)
        or len(described) != 1
        or described[0] not in package_ids
    ):
        sbom_fail(field, "SPDX documentDescribes must identify exactly one inventoried package")
    subject = packages_by_id[described[0]]
    if subject.get("name") != expected_image:
        sbom_fail(field, "SPDX described package name does not match the image")
    architecture_references = [
        reference
        for reference in subject.get("externalRefs", [])
        if isinstance(reference, dict)
        and reference.get("referenceType") == "sms-platform-architecture"
    ]
    if architecture_references != [
        {
            "referenceCategory": "OTHER",
            "referenceType": "sms-platform-architecture",
            "referenceLocator": architecture,
        }
    ]:
        sbom_fail(field, "SPDX described package architecture does not match the platform")
    return "spdx-json"


def validate_cyclonedx_component(value: Any, field: str, detail: str) -> str:
    if not isinstance(value, dict):
        sbom_fail(field, f"{detail} must be an object")
    identifier = value.get("bom-ref")
    if not nonempty_text(identifier, 2048):
        sbom_fail(field, f"{detail}.bom-ref is missing")
    if value.get("type") not in CYCLONEDX_COMPONENT_TYPES:
        sbom_fail(field, f"{detail}.type is unsupported")
    if not nonempty_text(value.get("name")) or not nonempty_text(value.get("version")):
        sbom_fail(field, f"{detail} is missing name or version")
    return identifier


def validate_cyclonedx_tools(value: Any, field: str) -> None:
    if isinstance(value, list):
        if not value or any(
            not isinstance(tool, dict)
            or not nonempty_text(tool.get("name"))
            or ("vendor" in tool and not nonempty_text(tool.get("vendor")))
            or ("version" in tool and not nonempty_text(tool.get("version")))
            for tool in value
        ):
            sbom_fail(field, "CycloneDX metadata.tools list is invalid")
        return
    if isinstance(value, dict):
        components = value.get("components")
        if not isinstance(components, list) or not components:
            sbom_fail(field, "CycloneDX metadata.tools.components must be non-empty")
        identifiers = {
            validate_cyclonedx_component(component, field, f"metadata.tools.components[{index}]")
            for index, component in enumerate(components)
        }
        if len(identifiers) != len(components):
            sbom_fail(field, "CycloneDX tool component identifiers must be unique")
        return
    sbom_fail(field, "CycloneDX metadata.tools is missing")


def validate_cyclonedx_sbom(
    value: dict[str, Any], field: str, expected_image: str, architecture: str
) -> str:
    if value.get("bomFormat") != "CycloneDX" or value.get("specVersion") != "1.6":
        sbom_fail(field, "unsupported CycloneDX version")
    serial = value.get("serialNumber")
    if not isinstance(serial, str) or CYCLONEDX_SERIAL.fullmatch(serial) is None:
        sbom_fail(field, "CycloneDX serialNumber must be a UUID URN")
    if type(value.get("version")) is not int or value["version"] < 1:
        sbom_fail(field, "CycloneDX document version must be a positive integer")

    metadata = value.get("metadata")
    if not isinstance(metadata, dict) or not valid_utc_timestamp(metadata.get("timestamp")):
        sbom_fail(field, "CycloneDX metadata.timestamp must be a canonical UTC timestamp")
    validate_cyclonedx_tools(metadata.get("tools"), field)
    subject = metadata.get("component")
    validate_cyclonedx_component(subject, field, "metadata.component")
    if subject.get("name") != expected_image:
        sbom_fail(field, "CycloneDX metadata.component name does not match the image")
    properties = subject.get("properties")
    architecture_properties = [
        property_value
        for property_value in properties
        if isinstance(property_value, dict)
        and property_value.get("name") == "sms.platform.architecture"
    ] if isinstance(properties, list) else []
    if architecture_properties != [
        {"name": "sms.platform.architecture", "value": architecture}
    ]:
        sbom_fail(field, "CycloneDX metadata.component architecture does not match the platform")

    components = value.get("components")
    if not isinstance(components, list) or not components:
        sbom_fail(field, "CycloneDX component inventory must be non-empty")
    identifiers = {
        validate_cyclonedx_component(component, field, f"components[{index}]")
        for index, component in enumerate(components)
    }
    if len(identifiers) != len(components):
        sbom_fail(field, "CycloneDX component identifiers must be unique")
    return "cyclonedx-json"


def validate_sbom(payload: bytes, field: str, expected_image: str, architecture: str) -> str:
    value = strict_json(payload, field)
    if not isinstance(value, dict):
        sbom_fail(field, "top level must be an object")
    if "spdxVersion" in value:
        return validate_spdx_sbom(value, field, expected_image, architecture)
    if "bomFormat" in value or "specVersion" in value:
        return validate_cyclonedx_sbom(value, field, expected_image, architecture)
    sbom_fail(field, "format identity is missing")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def sha256(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def git_environment() -> dict[str, str]:
    environment = dict(os.environ)
    environment.update(
        {
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
            "LANG": "C",
        }
    )
    return environment


def run_git(repository: Path, arguments: list[str], timeout: int = 30) -> bytes:
    try:
        result = subprocess.run(
            ["git", "-C", str(repository), *arguments],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=git_environment(),
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        fail(f"git {' '.join(arguments)} failed safely: {error}")
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()[:500]
        fail(f"git {' '.join(arguments)} failed: {detail}")
    return result.stdout


def validate_git_index(repository: Path) -> None:
    tagged = run_git(repository, ["ls-files", "-v", "-z"])
    for record in tagged.split(b"\0"):
        if not record:
            continue
        if len(record) < 3 or record[1:2] != b" ":
            fail("Git returned a malformed tagged index record")
        marker = record[:1]
        if marker == b"S" or marker.islower():
            fail("Git index must not contain assume-unchanged or skip-worktree entries")

    staged = run_git(repository, ["ls-files", "--stage", "-z"])
    for record in staged.split(b"\0"):
        if not record:
            continue
        metadata, separator, _ = record.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3:
            fail("Git returned a malformed staged index record")
        mode, object_id, stage = fields
        try:
            identifier = object_id.decode("ascii")
        except UnicodeDecodeError:
            fail("Git returned a malformed staged object identifier")
        if HEX_OBJECT_ID.fullmatch(identifier) is None:
            fail("Git returned a malformed staged object identifier")
        if stage != b"0":
            fail("Git index must not contain unmerged entries")
        if mode == b"160000":
            fail("Git index must not contain submodules")


def source_identity(repository: Path) -> dict[str, Any]:
    try:
        repository = repository.resolve(strict=True)
    except OSError as error:
        fail(f"repository cannot be resolved: {error}")
    if not repository.is_dir():
        fail("repository must be a directory")

    top = Path(run_git(repository, ["rev-parse", "--show-toplevel"]).decode().strip()).resolve()
    if top != repository:
        fail("repository must identify the exact Git worktree root")

    commit = run_git(repository, ["rev-parse", "--verify", "HEAD^{commit}"]).decode().strip()
    tree = run_git(repository, ["rev-parse", "--verify", "HEAD^{tree}"]).decode().strip()
    epoch = run_git(repository, ["show", "-s", "--format=%ct", "HEAD"]).decode().strip()
    status_output = run_git(repository, ["status", "--porcelain=v1", "--untracked-files=all"])
    if not HEX_OBJECT_ID.fullmatch(commit) or not HEX_OBJECT_ID.fullmatch(tree):
        fail("Git returned a malformed source object identifier")
    if not epoch.isdigit() or int(epoch) > 4_102_444_800:
        fail("Git commit timestamp is outside the supported range")
    validate_git_index(repository)
    if status_output:
        fail("repository must have no staged, modified, deleted, or untracked files")

    archive = run_git(repository, ["archive", "--format=tar", "--prefix=source/", "HEAD"], timeout=120)
    if not archive or len(archive) > MAX_SOURCE_ARCHIVE_BYTES:
        fail("canonical source archive size is outside the supported range")

    second_commit = run_git(repository, ["rev-parse", "--verify", "HEAD^{commit}"]).decode().strip()
    second_tree = run_git(repository, ["rev-parse", "--verify", "HEAD^{tree}"]).decode().strip()
    second_status = run_git(repository, ["status", "--porcelain=v1", "--untracked-files=all"])
    if (second_commit, second_tree) != (commit, tree) or second_status:
        fail("repository changed while release evidence was being collected")

    return {
        "archive_sha256": sha256(archive),
        "archive_size": len(archive),
        "commit": commit,
        "commit_epoch": int(epoch),
        "tree": tree,
        "worktree_clean": True,
    }


def committed_migration_integrity(
    repository: Path, commit: str
) -> tuple[migration_release_integrity.Integrity, set[str]]:
    tree = run_git(
        repository,
        ["ls-tree", "-r", "-z", "--full-tree", commit, "--", "supabase/migrations"],
    )
    migration_root = PurePosixPath("supabase/migrations")
    versions: set[str] = set()
    names: set[str] = set()
    records: list[tuple[str, str]] = []
    for raw_record in tree.split(b"\0"):
        if not raw_record:
            continue
        metadata, separator, raw_path = raw_record.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3:
            fail("Git returned a malformed migration tree record")
        mode, object_type, raw_object_id = fields
        try:
            path_text = raw_path.decode("utf-8")
            object_id = raw_object_id.decode("ascii")
        except UnicodeDecodeError:
            fail("Git returned a malformed migration tree record")
        path = PurePosixPath(path_text)
        if path.suffix != ".sql":
            continue
        if path.parent != migration_root:
            fail("committed migrations must be direct files under supabase/migrations")
        match = migration_release_integrity.MIGRATION_NAME.fullmatch(path.name)
        if match is None or path.name in names:
            fail(f"invalid or duplicate committed migration filename: {path.name}")
        if object_type != b"blob" or mode not in (b"100644", b"100755"):
            fail(f"committed migration is not a regular file: {path.name}")
        if HEX_OBJECT_ID.fullmatch(object_id) is None:
            fail("Git returned a malformed migration object identifier")
        version = match.group("version")
        if version in versions:
            fail(f"duplicate committed migration version: {version}")
        raw_size = run_git(repository, ["cat-file", "-s", object_id])
        try:
            size = int(raw_size.decode("ascii").strip())
        except (UnicodeDecodeError, ValueError):
            fail(f"Git returned a malformed migration size: {path.name}")
        if size < 1 or size > migration_release_integrity.MAX_MIGRATION_BYTES:
            fail(f"committed migration size is outside the supported range: {path.name}")
        payload = run_git(repository, ["cat-file", "blob", object_id])
        if len(payload) != size:
            fail(f"committed migration changed while it was read: {path.name}")
        versions.add(version)
        names.add(path.name)
        records.append((version, hashlib.sha256(payload).hexdigest()))

    if not records or len(records) > migration_release_integrity.MAX_MIGRATIONS:
        fail("committed migration count is outside the supported range")
    records.sort(key=lambda value: value[0])
    canonical = "".join(f"{version}:{digest}\n" for version, digest in records).encode("ascii")
    return (
        migration_release_integrity.Integrity(
            applied_migration_version=records[-1][0],
            rls_migration_checksum=sha256(canonical),
            migration_count=len(records),
        ),
        names,
    )


def release_migration_integrity(repository: Path, commit: str) -> migration_release_integrity.Integrity:
    directory = repository / "supabase" / "migrations"
    try:
        metadata = directory.lstat()
    except OSError as error:
        fail(f"migration directory cannot be inspected: {error}")
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("migration directory must be a real directory")

    committed, committed_names = committed_migration_integrity(repository, commit)
    working_names = {path.name for path in directory.glob("*.sql")}
    if working_names != committed_names:
        fail(
            "working migration set must exactly match committed HEAD migrations; "
            f"missing={sorted(committed_names - working_names)}, extra={sorted(working_names - committed_names)}"
        )
    working = migration_release_integrity.compute(directory)
    if working != committed:
        fail("working migration chain must exactly match committed HEAD migrations")
    return working


def load_specification(path: Path) -> tuple[Path, dict[str, Any], bytes]:
    if not path.is_absolute():
        fail("input path must be absolute")
    base = path.parent
    _, payload = bounded_regular_file(base, path.name, MAX_INPUT_BYTES, "input")
    specification = strict_json(payload, "input")
    specification = exact_keys(
        specification,
        {"format_version", "release_version", "images", "evidence"},
        "input",
    )
    if specification["format_version"] != FORMAT_VERSION:
        fail(f"input.format_version must equal {FORMAT_VERSION}")
    if not isinstance(specification["release_version"], str) or not RELEASE_VERSION.fullmatch(
        specification["release_version"]
    ):
        fail("input.release_version has an invalid format")
    return base, specification, canonical_json(specification)


def inventory_files(base: Path, specification: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw_images = specification["images"]
    if not isinstance(raw_images, list) or not 1 <= len(raw_images) <= MAX_IMAGES:
        fail(f"input.images must contain 1..{MAX_IMAGES} records")

    claimed_paths: set[str] = set()
    image_names: set[str] = set()
    image_repositories: set[str] = set()
    image_digests: dict[str, str] = {}
    images: list[dict[str, Any]] = []
    for index, raw_image in enumerate(raw_images):
        image = exact_keys(raw_image, {"name", "repository", "manifest_digest", "platforms"}, f"images[{index}]")
        name = image["name"]
        repository = image["repository"]
        if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
            fail(f"images[{index}].name has an invalid format")
        if name in image_names:
            fail(f"duplicate image name: {name}")
        image_names.add(name)
        repository = validate_oci_repository(repository, f"images[{index}].repository")
        if repository.rsplit("/", 1)[-1] != name:
            fail(f"image {name} repository must end with its exact logical image name")
        if repository in image_repositories:
            fail(f"image {name} repository is reused across production images")
        image_repositories.add(repository)
        manifest_digest = validate_digest(image["manifest_digest"], f"images[{index}].manifest_digest")
        if manifest_digest in image_digests:
            fail(
                f"image {name} manifest digest is reused from {image_digests[manifest_digest]}"
            )
        image_digests[manifest_digest] = f"image {name} manifest"
        platforms = exact_keys(image["platforms"], {"amd64", "arm64"}, f"images[{index}].platforms")
        platform_records: dict[str, Any] = {}
        platform_digests: set[str] = set()
        for architecture in ("amd64", "arm64"):
            platform = exact_keys(
                platforms[architecture], {"digest", "sbom"}, f"images[{index}].platforms.{architecture}"
            )
            digest = validate_digest(platform["digest"], f"images[{index}].platforms.{architecture}.digest")
            if digest == manifest_digest or digest in platform_digests:
                fail(f"image {name} manifest and platform digests must be distinct")
            if digest in image_digests:
                fail(f"image {name}/{architecture} digest is reused from {image_digests[digest]}")
            image_digests[digest] = f"image {name}/{architecture}"
            platform_digests.add(digest)
            sbom_path = platform["sbom"]
            if not isinstance(sbom_path, str) or sbom_path in claimed_paths:
                fail(f"image {name}/{architecture} SBOM path is duplicated or invalid")
            claimed_paths.add(sbom_path)
            _, sbom_payload = bounded_regular_file(
                base, sbom_path, MAX_SBOM_BYTES, f"image {name}/{architecture} SBOM"
            )
            platform_records[architecture] = {
                "digest": digest,
                "sbom": {
                    "format": validate_sbom(
                        sbom_payload,
                        f"image {name}/{architecture} SBOM",
                        name,
                        architecture,
                    ),
                    "path": sbom_path,
                    "sha256": sha256(sbom_payload),
                    "size": len(sbom_payload),
                },
            }
        images.append(
            {
                "manifest_digest": manifest_digest,
                "name": name,
                "platforms": platform_records,
                "repository": repository,
            }
        )

    if image_names != EXPECTED_IMAGES:
        fail(
            "image inventory must exactly cover production deployables; "
            f"missing={sorted(EXPECTED_IMAGES - image_names)}, extra={sorted(image_names - EXPECTED_IMAGES)}"
        )

    raw_evidence = specification["evidence"]
    if not isinstance(raw_evidence, list) or not 1 <= len(raw_evidence) <= MAX_EVIDENCE:
        fail(f"input.evidence must contain 1..{MAX_EVIDENCE} records")
    evidence_names: set[str] = set()
    evidence_kinds: set[str] = set()
    evidence_records: list[dict[str, Any]] = []
    for index, raw_record in enumerate(raw_evidence):
        record = exact_keys(raw_record, {"name", "kind", "path"}, f"evidence[{index}]")
        name, kind, relative = record["name"], record["kind"], record["path"]
        if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
            fail(f"evidence[{index}].name has an invalid format")
        if name in evidence_names:
            fail(f"duplicate evidence name: {name}")
        evidence_names.add(name)
        if not isinstance(kind, str) or not RECORD_NAME.fullmatch(kind):
            fail(f"evidence[{index}].kind has an invalid format")
        evidence_kinds.add(kind)
        if not isinstance(relative, str) or relative in claimed_paths:
            fail(f"evidence {name} path is duplicated or invalid")
        claimed_paths.add(relative)
        _, payload = bounded_regular_file(base, relative, MAX_EVIDENCE_BYTES, f"evidence {name}")
        evidence_records.append(
            {"kind": kind, "name": name, "path": relative, "sha256": sha256(payload), "size": len(payload)}
        )

    missing_kinds = REQUIRED_EVIDENCE_KINDS - evidence_kinds
    if missing_kinds:
        fail(f"release evidence is missing required kinds: {sorted(missing_kinds)}")
    return sorted(images, key=lambda value: value["name"]), sorted(evidence_records, key=lambda value: value["name"])


def build(repository: Path, input_path: Path) -> dict[str, Any]:
    try:
        repository = repository.resolve(strict=True)
    except OSError as error:
        fail(f"repository cannot be resolved: {error}")
    source = source_identity(repository)
    base, specification, canonical_input = load_specification(input_path)
    images, evidence = inventory_files(base, specification)
    migrations = release_migration_integrity(repository, source["commit"])
    second_source = source_identity(repository)
    if second_source != source:
        fail("repository identity changed while the manifest was being assembled")
    return {
        "claim_scope": {
            "evidence_files": "hash-bound-not-semantically-accepted",
            "image_digests": "declared-not-registry-resolved",
            "production_release_approved": False,
            "sboms": "supported-structure-and-bytes-associated-with-platform-not-signed-attestation",
            "source": "clean-committed-git-tree",
        },
        "evidence": evidence,
        "format_version": FORMAT_VERSION,
        "images": images,
        "input_sha256": sha256(canonical_input),
        "migrations": {
            "count": migrations.migration_count,
            "high_water_version": migrations.applied_migration_version,
            "rls_chain_sha256": migrations.rls_migration_checksum,
        },
        "release_version": specification["release_version"],
        "source": source,
        "tool_sha256": sha256(Path(__file__).resolve().read_bytes()),
    }


def validate_output_directory(metadata: os.stat_result) -> None:
    if not stat.S_ISDIR(metadata.st_mode):
        fail("output parent must be a directory")
    if metadata.st_uid != os.geteuid():
        fail("output parent must be owned by the effective user")
    if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        fail("output parent must not be group- or world-writable")


def entry_exists_at(directory_descriptor: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=directory_descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as error:
        fail(f"output entry {name} cannot be inspected safely: {error}")
    return True


def output_paths(output: Path, confirmation: Path, repository: Path) -> OutputTarget:
    if not output.is_absolute() or not confirmation.is_absolute():
        fail("output and confirm-output paths must be absolute")
    if output != confirmation:
        fail("confirm-output must exactly match output")
    if not OUTPUT_NAME.fullmatch(output.name):
        fail("output filename must be a bounded .json name")
    parent = output.parent
    try:
        repository = repository.resolve(strict=True)
    except OSError as error:
        fail(f"repository path cannot be resolved: {error}")
    candidate = parent / output.name
    try:
        candidate.relative_to(repository)
    except ValueError:
        pass
    else:
        fail("output must be outside the source repository")

    descriptor = open_directory_without_symlinks(parent, "output")
    try:
        metadata = os.fstat(descriptor)
        validate_output_directory(metadata)
        checksum_name = output.name + ".sha256"
        if entry_exists_at(descriptor, output.name) or entry_exists_at(descriptor, checksum_name):
            fail("output and checksum paths must not already exist")
        return OutputTarget(
            parent=parent,
            descriptor=descriptor,
            device=metadata.st_dev,
            inode=metadata.st_ino,
            manifest_name=output.name,
            checksum_name=checksum_name,
        )
    except BaseException:
        os.close(descriptor)
        raise


def verify_output_parent(target: OutputTarget) -> None:
    pinned = os.fstat(target.descriptor)
    validate_output_directory(pinned)
    if (pinned.st_dev, pinned.st_ino) != (target.device, target.inode):
        fail("pinned output parent identity changed")
    current_descriptor = open_directory_without_symlinks(target.parent, "output")
    try:
        current = os.fstat(current_descriptor)
        validate_output_directory(current)
        if (current.st_dev, current.st_ino) != (target.device, target.inode):
            fail("output parent path changed while release evidence was being published")
    finally:
        os.close(current_descriptor)


def temporary_name(final_name: str, role: str) -> str:
    return f".{final_name}.{role}.{os.getpid()}.{secrets.token_hex(16)}.tmp"


def unlink_expected_at(target: OutputTarget, name: str, identity: tuple[int, int]) -> None:
    try:
        metadata = os.stat(name, dir_fd=target.descriptor, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as error:
        fail(f"temporary output {name} cannot be inspected for cleanup: {error}")
    if (metadata.st_dev, metadata.st_ino) != identity:
        fail(f"refusing to remove replaced output entry: {name}")
    try:
        os.unlink(name, dir_fd=target.descriptor)
    except OSError as error:
        fail(f"output entry {name} cannot be removed safely: {error}")


def write_temporary_at(target: OutputTarget, final_name: str, role: str, payload: bytes) -> tuple[str, tuple[int, int]]:
    name = temporary_name(final_name, role)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        descriptor = os.open(name, flags, 0o600, dir_fd=target.descriptor)
    except OSError as error:
        fail(f"{role} temporary output cannot be created safely: {error}")
    identity: tuple[int, int] | None = None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            fail(f"{role} temporary output is not a regular file")
        identity = (metadata.st_dev, metadata.st_ino)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written < 1:
                fail(f"failed to write {role} temporary output")
            view = view[written:]
        os.fsync(descriptor)
    except BaseException:
        os.close(descriptor)
        if identity is not None:
            unlink_expected_at(target, name, identity)
        raise
    os.close(descriptor)
    if identity is None:
        fail(f"{role} temporary output identity is missing")
    return name, identity


def link_no_replace_at(
    target: OutputTarget, temporary: str, final_name: str, identity: tuple[int, int]
) -> None:
    linked = False
    try:
        os.link(
            temporary,
            final_name,
            src_dir_fd=target.descriptor,
            dst_dir_fd=target.descriptor,
            follow_symlinks=False,
        )
        linked = True
    except FileExistsError:
        fail(f"output entry already exists: {final_name}")
    except OSError as error:
        fail(f"output entry {final_name} cannot be published atomically: {error}")
    try:
        metadata = os.stat(final_name, dir_fd=target.descriptor, follow_symlinks=False)
        if (metadata.st_dev, metadata.st_ino) != identity or not stat.S_ISREG(metadata.st_mode):
            fail(f"published output entry identity differs: {final_name}")
    except BaseException:
        if linked:
            unlink_expected_at(target, final_name, identity)
        raise


def publish_outputs(target: OutputTarget, payload: bytes) -> None:
    checksum = hashlib.sha256(payload).hexdigest()
    checksum_payload = f"{checksum}  {target.manifest_name}\n".encode("ascii")
    manifest_temp: tuple[str, tuple[int, int]] | None = None
    checksum_temp: tuple[str, tuple[int, int]] | None = None
    manifest_temp_present = False
    checksum_temp_present = False
    manifest_published = False
    checksum_published = False
    try:
        verify_output_parent(target)
        manifest_temp = write_temporary_at(target, target.manifest_name, "manifest", payload)
        manifest_temp_present = True
        checksum_temp = write_temporary_at(target, target.checksum_name, "checksum", checksum_payload)
        checksum_temp_present = True
        os.fsync(target.descriptor)

        verify_output_parent(target)
        link_no_replace_at(target, checksum_temp[0], target.checksum_name, checksum_temp[1])
        checksum_published = True
        os.fsync(target.descriptor)

        verify_output_parent(target)
        link_no_replace_at(target, manifest_temp[0], target.manifest_name, manifest_temp[1])
        manifest_published = True
        unlink_expected_at(target, manifest_temp[0], manifest_temp[1])
        manifest_temp_present = False
        unlink_expected_at(target, checksum_temp[0], checksum_temp[1])
        checksum_temp_present = False
        os.fsync(target.descriptor)
        verify_output_parent(target)
    except BaseException:
        if manifest_published and manifest_temp is not None:
            unlink_expected_at(target, target.manifest_name, manifest_temp[1])
        if checksum_published and checksum_temp is not None:
            unlink_expected_at(target, target.checksum_name, checksum_temp[1])
        if manifest_temp_present and manifest_temp is not None:
            unlink_expected_at(target, manifest_temp[0], manifest_temp[1])
        if checksum_temp_present and checksum_temp is not None:
            unlink_expected_at(target, checksum_temp[0], checksum_temp[1])
        os.fsync(target.descriptor)
        raise


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--confirm-output", type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    target: OutputTarget | None = None
    try:
        target = output_paths(args.output, args.confirm_output, args.repository)
        manifest = build(args.repository, args.input)
        payload = canonical_json(manifest)
        publish_outputs(target, payload)
    except (EvidenceError, migration_release_integrity.IntegrityError, OSError) as error:
        print(f"release evidence: {error}", file=sys.stderr)
        return 1
    finally:
        if target is not None:
            os.close(target.descriptor)
    print(f"release evidence: wrote {args.output} ({hashlib.sha256(payload).hexdigest()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
