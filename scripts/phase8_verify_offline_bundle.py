#!/usr/bin/env python3
"""Verify a Phase 8 offline bundle without extraction or network access."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

import phase8_build_release_evidence as release_evidence


DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:+-]{0,255}$")
ARCHES = ("amd64", "arm64")
ATTESTATION_SCHEMA = "sms.phase8.image-platform-attestation.v1"
SIGNATURE_ALGORITHM = "openssl-dgst-sha256"
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_SBOM_BYTES = 16 * 1024 * 1024
MAX_ATTESTATION_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_BULK_FILE_BYTES = (8 * 1024 * 1024 * 1024) - 1
MAX_BUNDLE_BYTES = 128 * 1024 * 1024 * 1024
MAX_TRUST_MATERIAL_BYTES = 1024 * 1024
MAX_OPENSSL_BINARY_BYTES = 64 * 1024 * 1024
EXPECTED_IMAGES = release_evidence.EXPECTED_IMAGES
MAX_FILES = (len(EXPECTED_IMAGES) * len(ARCHES) * 4) + 512
OPENSSL_TIMEOUT_SECONDS = 10
SIGNATURE_POLICY = {
    "attestation_schema": ATTESTATION_SCHEMA,
    "detached_signature_algorithm": SIGNATURE_ALGORITHM,
    "trust_source": "external-operator-supplied-key-or-certificate-required",
}
ROLE_SIZE_LIMITS = {
    "oci-archive": MAX_BULK_FILE_BYTES,
    "sbom": MAX_SBOM_BYTES,
    "attestation": MAX_ATTESTATION_BYTES,
    "signature": MAX_SIGNATURE_BYTES,
    "artifact": MAX_BULK_FILE_BYTES,
}


class VerificationError(ValueError):
    """Bundle integrity or safety validation failed."""


def fail(message: str) -> None:
    raise VerificationError(message)


def valid_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(DIGEST.fullmatch(value)) and len(set(value.removeprefix("sha256:"))) > 1


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def strict_json(payload: bytes, field: str) -> Any:
    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                fail(f"{field} contains a duplicate JSON key: {key}")
            value[key] = item
        return value

    def reject_constant(value: str) -> None:
        fail(f"{field} contains a non-finite JSON constant: {value}")

    try:
        return json.loads(payload, object_pairs_hook=object_pairs, parse_constant=reject_constant)
    except json.JSONDecodeError as exc:
        fail(f"{field} is invalid JSON: {exc}")


def regular_absolute(
    path_value: str, field: str, maximum_size: int, *, executable: bool = False
) -> Path:
    path = Path(path_value)
    if not path.is_absolute():
        fail(f"{field} must be absolute")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            if stat.S_ISLNK(current.lstat().st_mode):
                fail(f"{field} contains a symlink path component")
        except FileNotFoundError:
            fail(f"{field} does not exist")
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        fail(f"{field} does not exist")
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        fail(f"{field} must be a regular non-symlink file")
    if metadata.st_size == 0 or metadata.st_size > maximum_size:
        fail(f"{field} must contain between 1 and {maximum_size} bytes")
    if executable and not os.access(path, os.X_OK):
        fail(f"{field} must be executable")
    return path


def bounded_file_bytes(path: Path, maximum_size: int, field: str) -> bytes:
    with path.open("rb") as handle:
        payload = handle.read(maximum_size + 1)
    if not payload or len(payload) > maximum_size:
        fail(f"{field} must contain between 1 and {maximum_size} bytes")
    return payload


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def stream_sha256(handle: BinaryIO) -> tuple[str, int, bytes | None]:
    digest = hashlib.sha256()
    size = 0
    capture = bytearray()
    while chunk := handle.read(1024 * 1024):
        digest.update(chunk)
        size += len(chunk)
        if size <= MAX_SBOM_BYTES:
            capture.extend(chunk)
    return digest.hexdigest(), size, bytes(capture) if size <= MAX_SBOM_BYTES else None


def create_memfd(payload: bytes, label: str) -> int:
    if not hasattr(os, "memfd_create"):
        fail("this verifier requires Linux memfd support for extraction-free signature verification")
    descriptor = os.memfd_create(label, flags=getattr(os, "MFD_CLOEXEC", 0))
    try:
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                fail("cannot stage signature verification bytes in memory")
            view = view[written:]
        os.lseek(descriptor, 0, os.SEEK_SET)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def openssl_run(
    binary: Path,
    arguments: list[str],
    *,
    input_payload: bytes | None = None,
    pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            [str(binary), *arguments],
            input=input_payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            close_fds=True,
            pass_fds=pass_fds,
            timeout=OPENSSL_TIMEOUT_SECONDS,
            env={"LANG": "C", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"},
            shell=False,
        )
    except subprocess.TimeoutExpired:
        fail("pinned OpenSSL command exceeded the verification timeout")
    except OSError as exc:
        fail(f"pinned OpenSSL command could not start: {exc}")


def external_public_key(args: argparse.Namespace, openssl_binary: Path) -> bytes:
    public_key_path = getattr(args, "trusted_public_key", None)
    certificate_path = getattr(args, "trusted_certificate", None)
    if bool(public_key_path) == bool(certificate_path):
        fail("exactly one external trusted public key or certificate is required")
    field = "--trusted-public-key" if public_key_path else "--trusted-certificate"
    path = regular_absolute(
        public_key_path or certificate_path,
        field,
        MAX_TRUST_MATERIAL_BYTES,
    )
    material = bounded_file_bytes(path, MAX_TRUST_MATERIAL_BYTES, field)
    expected_digest = getattr(args, "trusted_material_sha256", None)
    if not isinstance(expected_digest, str) or not HEX64.fullmatch(expected_digest):
        fail("--trusted-material-sha256 must be an externally recorded lowercase SHA-256")
    if hashlib.sha256(material).hexdigest() != expected_digest:
        fail("external trust material does not match --trusted-material-sha256")
    if public_key_path:
        return material

    certificate_fd = create_memfd(material, "sms-phase8-trusted-certificate")
    try:
        result = openssl_run(
            openssl_binary,
            ["x509", "-in", f"/proc/self/fd/{certificate_fd}", "-pubkey", "-noout"],
            pass_fds=(certificate_fd,),
        )
    finally:
        os.close(certificate_fd)
    if result.returncode != 0 or not result.stdout or len(result.stdout) > MAX_TRUST_MATERIAL_BYTES:
        fail("external trusted certificate is not a supported PEM X.509 certificate")
    return result.stdout


def verify_detached_signature(
    openssl_binary: Path,
    public_key: bytes,
    attestation: bytes,
    signature: bytes,
    subject: str,
) -> None:
    key_fd = create_memfd(public_key, "sms-phase8-trusted-public-key")
    signature_fd = create_memfd(signature, "sms-phase8-attestation-signature")
    try:
        result = openssl_run(
            openssl_binary,
            [
                "dgst",
                "-sha256",
                "-verify",
                f"/proc/self/fd/{key_fd}",
                "-signature",
                f"/proc/self/fd/{signature_fd}",
            ],
            input_payload=attestation,
            pass_fds=(key_fd, signature_fd),
        )
    finally:
        os.close(signature_fd)
        os.close(key_fd)
    if result.returncode != 0:
        fail(f"detached attestation signature verification failed: {subject}")


def expected_attestation(
    image_name: str,
    architecture: str,
    manifest_digest: str,
    platform_digest: str,
    oci_archive_sha256: str,
    sbom_sha256: str,
) -> dict[str, str]:
    return {
        "architecture": architecture,
        "image_name": image_name,
        "manifest_digest": manifest_digest,
        "oci_archive_sha256": f"sha256:{oci_archive_sha256}",
        "platform_digest": platform_digest,
        "sbom_sha256": f"sha256:{sbom_sha256}",
        "schema": ATTESTATION_SCHEMA,
        "signature_algorithm": SIGNATURE_ALGORITHM,
    }


def safe_member(member: tarfile.TarInfo, epoch: int | None) -> None:
    path = PurePosixPath(member.name)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        fail(f"unsafe archive path: {member.name}")
    if not member.isreg():
        fail(f"only regular files are allowed in the archive: {member.name}")
    if member.uid != 0 or member.gid != 0 or member.uname or member.gname:
        fail(f"non-deterministic archive ownership: {member.name}")
    if member.mode != 0o644:
        fail(f"unexpected archive mode: {member.name}")
    if member.pax_headers:
        fail(f"PAX metadata is not permitted: {member.name}")
    if epoch is not None and member.mtime != epoch:
        fail(f"non-deterministic archive timestamp: {member.name}")


def verify_manifest_shape(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    expected = {
        "format_version",
        "bundle_version",
        "source_date_epoch",
        "input_sha256",
        "network_access",
        "signature_verification",
        "architectures",
        "images",
        "artifacts",
        "files",
    }
    if set(manifest) != expected or manifest["format_version"] != 2:
        fail("manifest keys or format_version are invalid")
    epoch = manifest["source_date_epoch"]
    if (
        isinstance(epoch, bool)
        or not isinstance(epoch, int)
        or epoch < 0
        or epoch > 4_102_444_800
    ):
        fail("manifest source_date_epoch is invalid")
    if manifest["network_access"] != "forbidden":
        fail("manifest does not declare network access forbidden")
    if manifest["architectures"] != list(ARCHES):
        fail("manifest must declare exactly amd64 and arm64")
    if not isinstance(manifest["input_sha256"], str) or not HEX64.fullmatch(manifest["input_sha256"]):
        fail("manifest input_sha256 is invalid")
    if not isinstance(manifest["bundle_version"], str) or not SAFE_NAME.fullmatch(
        manifest["bundle_version"]
    ):
        fail("manifest bundle_version is invalid")
    if manifest["signature_verification"] != SIGNATURE_POLICY:
        fail("manifest signature policy or external trust boundary is invalid")
    files = manifest["files"]
    if not isinstance(files, list) or not files or len(files) > MAX_FILES:
        fail(f"manifest files must contain between 1 and {MAX_FILES} entries")
    by_path: dict[str, dict[str, Any]] = {}
    previous = ""
    for record in files:
        if not isinstance(record, dict):
            fail("manifest file records must be objects")
        required = {"path", "sha256", "size", "role", "subject"}
        optional = {"architecture", "kind"}
        if not required.issubset(record) or not set(record).issubset(required | optional):
            fail("manifest file record keys are invalid")
        path = record["path"]
        if not isinstance(path, str) or path <= previous or path in by_path:
            fail("manifest file paths must be unique and sorted")
        safe_path = PurePosixPath(path)
        if safe_path.is_absolute() or any(part in {"", ".", ".."} for part in safe_path.parts):
            fail(f"unsafe manifest path: {path}")
        if not isinstance(record["sha256"], str) or not HEX64.fullmatch(record["sha256"]):
            fail(f"invalid file checksum: {path}")
        if isinstance(record["size"], bool) or not isinstance(record["size"], int) or record["size"] <= 0:
            fail(f"invalid file size: {path}")
        if record["role"] not in ROLE_SIZE_LIMITS:
            fail(f"invalid file role: {path}")
        if record["size"] > ROLE_SIZE_LIMITS[record["role"]]:
            fail(f"file exceeds the {record['role']} size limit: {path}")
        if not isinstance(record["subject"], str) or not SAFE_NAME.fullmatch(record["subject"]):
            fail(f"invalid file subject: {path}")
        if record["role"] == "artifact":
            if "architecture" in record or not isinstance(record.get("kind"), str) or not record["kind"]:
                fail(f"artifact metadata is invalid: {path}")
        elif record.get("architecture") not in ARCHES or "kind" in record:
            fail(f"image platform metadata is invalid: {path}")
        by_path[path] = record
        previous = path
    return by_path


def validate_image_contract(
    manifest: dict[str, Any],
    records: dict[str, dict[str, Any]],
    payloads: dict[str, bytes | None],
    openssl_binary: Path,
    public_key: bytes,
) -> None:
    images = manifest["images"]
    if not isinstance(images, list) or len(images) != len(EXPECTED_IMAGES):
        fail(f"manifest images must contain exactly {len(EXPECTED_IMAGES)} production entries")
    names: set[str] = set()
    image_digests: set[str] = set()
    referenced: set[str] = set()
    for image in images:
        if not isinstance(image, dict) or set(image) != {"name", "manifest_digest", "platforms"}:
            fail("image manifest record is invalid")
        if not isinstance(image["name"], str) or not SAFE_NAME.fullmatch(image["name"]):
            fail("image name is invalid")
        if image["name"] in names:
            fail("duplicate image name in manifest")
        names.add(image["name"])
        if not valid_digest(image["manifest_digest"]):
            fail(f"image {image['name']} lacks a pinned multi-architecture digest")
        if image["manifest_digest"] in image_digests:
            fail(f"image {image['name']} manifest digest is reused across production images")
        image_digests.add(image["manifest_digest"])
        platforms = image["platforms"]
        if not isinstance(platforms, dict) or set(platforms) != set(ARCHES):
            fail(f"image {image['name']} lacks amd64 or arm64")
        for arch in ARCHES:
            platform = platforms[arch]
            if not isinstance(platform, dict) or set(platform) != {
                "digest",
                "oci_archive",
                "sbom",
                "attestation",
                "signature",
            }:
                fail(f"image {image['name']}/{arch} platform record is invalid")
            if not valid_digest(platform["digest"]):
                fail(f"image {image['name']}/{arch} lacks a pinned platform digest")
            if platform["digest"] in image_digests:
                fail(f"image {image['name']}/{arch} digest is reused across production images")
            image_digests.add(platform["digest"])
            for role in ("oci_archive", "sbom", "attestation", "signature"):
                path = platform[role]
                expected_role = role.replace("_", "-")
                if path not in records or records[path]["role"] != expected_role:
                    fail(f"image {image['name']}/{arch} has an invalid {role} reference")
                if records[path].get("architecture") != arch or records[path]["subject"] != image["name"]:
                    fail(f"image {image['name']}/{arch} {role} metadata mismatch")
                if path in referenced:
                    fail(f"image payload reference is duplicated: {path}")
                referenced.add(path)
            sbom_payload = payloads.get(platform["sbom"])
            if sbom_payload is None:
                fail(f"SBOM for {image['name']}/{arch} is too large or unavailable")
            try:
                release_evidence.validate_sbom(
                    sbom_payload,
                    f"SBOM for {image['name']}/{arch}",
                    image["name"],
                    arch,
                )
            except release_evidence.EvidenceError as error:
                fail(str(error))
            attestation_payload = payloads.get(platform["attestation"])
            if attestation_payload is None:
                fail(f"attestation for {image['name']}/{arch} is too large or unavailable")
            attestation = strict_json(
                attestation_payload, f"attestation for {image['name']}/{arch}"
            )
            expected = expected_attestation(
                image["name"],
                arch,
                image["manifest_digest"],
                platform["digest"],
                records[platform["oci_archive"]]["sha256"],
                records[platform["sbom"]]["sha256"],
            )
            if not isinstance(attestation, dict) or attestation != expected:
                fail(f"attestation fields or payload hashes mismatch for {image['name']}/{arch}")
            if canonical_json(attestation) != attestation_payload:
                fail(f"attestation for {image['name']}/{arch} is not canonical JSON")
            signature_payload = payloads.get(platform["signature"])
            if signature_payload is None:
                fail(f"signature for {image['name']}/{arch} is too large or unavailable")
            verify_detached_signature(
                openssl_binary,
                public_key,
                attestation_payload,
                signature_payload,
                f"{image['name']}/{arch}",
            )
    if names != EXPECTED_IMAGES:
        fail(
            "manifest image inventory must exactly cover production deployables; "
            f"missing={sorted(EXPECTED_IMAGES - names)}, extra={sorted(names - EXPECTED_IMAGES)}"
        )
    recorded = {path for path, record in records.items() if record["role"] != "artifact"}
    if referenced != recorded:
        fail("image references do not exactly match image file records")


def validate_artifact_contract(manifest: dict[str, Any], records: dict[str, dict[str, Any]]) -> None:
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or not artifacts or len(artifacts) > 512:
        fail("manifest artifacts must contain between 1 and 512 entries")
    names: set[str] = set()
    referenced: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != {"name", "kind", "path"}:
            fail("artifact manifest record is invalid")
        if (
            not isinstance(artifact["name"], str)
            or not SAFE_NAME.fullmatch(artifact["name"])
            or artifact["name"] in names
        ):
            fail("artifact names must be non-empty and unique")
        if not isinstance(artifact["kind"], str) or not SAFE_NAME.fullmatch(artifact["kind"]):
            fail(f"artifact {artifact['name']} kind is invalid")
        path = artifact["path"]
        if not isinstance(path, str) or path not in records or records[path]["role"] != "artifact":
            fail(f"artifact {artifact['name']} path is invalid")
        record = records[path]
        if record["subject"] != artifact["name"] or record["kind"] != artifact["kind"]:
            fail(f"artifact {artifact['name']} metadata mismatch")
        names.add(artifact["name"])
        referenced.add(path)
    recorded = {path for path, record in records.items() if record["role"] == "artifact"}
    if referenced != recorded:
        fail("artifact references do not exactly match artifact file records")


def validate_canonical_tar_layout(bundle: Path, members: list[tarfile.TarInfo]) -> None:
    expected_header = 0
    for member in members:
        if member.offset != expected_header or member.offset_data != expected_header + tarfile.BLOCKSIZE:
            fail(f"archive contains noncanonical header layout at {member.name}")
        padded_size = ((member.size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE
        expected_header = member.offset_data + padded_size
    expected_size = (
        (expected_header + (2 * tarfile.BLOCKSIZE) + tarfile.RECORDSIZE - 1) // tarfile.RECORDSIZE
    ) * tarfile.RECORDSIZE
    if bundle.stat().st_size != expected_size:
        fail("archive has noncanonical trailing data or record padding")
    with bundle.open("rb") as handle:
        handle.seek(expected_header)
        while chunk := handle.read(1024 * 1024):
            if any(chunk):
                fail("archive end-of-record padding must contain only zero bytes")


def verify(args: argparse.Namespace) -> None:
    openssl_binary = regular_absolute(
        args.openssl_binary,
        "--openssl-binary",
        MAX_OPENSSL_BINARY_BYTES,
        executable=True,
    )
    expected_openssl_digest = getattr(args, "openssl_sha256", None)
    if not isinstance(expected_openssl_digest, str) or not HEX64.fullmatch(
        expected_openssl_digest
    ):
        fail("--openssl-sha256 must be an externally recorded lowercase SHA-256")
    if file_sha256(openssl_binary) != expected_openssl_digest:
        fail("OpenSSL binary does not match --openssl-sha256")
    public_key = external_public_key(args, openssl_binary)

    bundle = regular_absolute(args.bundle, "--bundle", MAX_BUNDLE_BYTES)
    checksum = regular_absolute(args.checksum_file, "--checksum-file", 256)
    if args.expected_bundle != str(bundle):
        fail("--expected-bundle must exactly equal --bundle")
    expected_checksum = f"{file_sha256(bundle)}  {bundle.name}\n"
    try:
        actual_checksum = checksum.read_text(encoding="ascii")
    except UnicodeDecodeError:
        fail("checksum file must contain ASCII")
    if actual_checksum != expected_checksum:
        fail("bundle checksum file does not exactly match the local bundle")

    with tarfile.open(bundle, mode="r:") as archive:
        members: list[tarfile.TarInfo] = []
        for member in archive:
            if len(members) >= MAX_FILES + 1:
                fail(f"archive contains more than {MAX_FILES + 1} members")
            members.append(member)
        if not members or members[0].name != "manifest.json":
            fail("manifest.json must be the first archive member")
        names = [member.name for member in members]
        if len(names) != len(set(names)):
            fail("archive contains duplicate member names")
        validate_canonical_tar_layout(bundle, members)
        safe_member(members[0], None)
        manifest_file = archive.extractfile(members[0])
        if manifest_file is None:
            fail("manifest.json cannot be read")
        manifest_raw = manifest_file.read(MAX_MANIFEST_BYTES + 1)
        if len(manifest_raw) > MAX_MANIFEST_BYTES:
            fail("manifest.json is too large")
        manifest = strict_json(manifest_raw, "manifest.json")
        if not isinstance(manifest, dict) or canonical_json(manifest) != manifest_raw:
            fail("manifest.json must use canonical deterministic JSON encoding")
        records = verify_manifest_shape(manifest)
        epoch = manifest["source_date_epoch"]
        expected_names = ["manifest.json", *sorted(records)]
        if names != expected_names:
            fail("archive members must exactly match the sorted manifest file set")
        payloads: dict[str, bytes | None] = {}
        for member in members:
            safe_member(member, epoch)
            if member.name == "manifest.json":
                continue
            record = records[member.name]
            if member.size != record["size"]:
                fail(f"archive member declared size mismatch: {member.name}")
            handle = archive.extractfile(member)
            if handle is None:
                fail(f"archive member cannot be read: {member.name}")
            digest, size, payload = stream_sha256(handle)
            if digest != record["sha256"] or size != record["size"] or size != member.size:
                fail(f"archive member integrity mismatch: {member.name}")
            payloads[member.name] = payload
        validate_image_contract(manifest, records, payloads, openssl_binary, public_key)
        validate_artifact_contract(manifest, records)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--bundle", required=True, help="absolute local bundle path")
    result.add_argument("--checksum-file", required=True, help="absolute local checksum path")
    result.add_argument("--expected-bundle", required=True, help="must exactly match --bundle")
    result.add_argument("--openssl-binary", required=True, help="absolute pinned local OpenSSL binary")
    result.add_argument(
        "--openssl-sha256", required=True, help="externally recorded SHA-256 of the OpenSSL binary"
    )
    trust = result.add_mutually_exclusive_group(required=True)
    trust.add_argument("--trusted-public-key", help="absolute external trusted PEM public key")
    trust.add_argument("--trusted-certificate", help="absolute external trusted PEM X.509 certificate")
    result.add_argument(
        "--trusted-material-sha256",
        required=True,
        help="externally recorded SHA-256 of the selected trust material",
    )
    return result


def main() -> int:
    try:
        verify(parser().parse_args())
    except (VerificationError, OSError, UnicodeError, tarfile.TarError) as exc:
        print(f"offline bundle rejected: {exc}", file=sys.stderr)
        return 2
    print("offline bundle bytes, payload hashes and all amd64/arm64 detached signatures are valid")
    print("signatures were verified with externally supplied, SHA-256-pinned local trust material")
    print("production signing policy, isolated installation and target readiness remain separate gates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
