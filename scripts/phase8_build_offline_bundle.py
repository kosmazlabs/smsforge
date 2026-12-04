#!/usr/bin/env python3
"""Build a deterministic, network-free Phase 8 offline artifact bundle."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

import phase8_build_release_evidence as release_evidence


DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@:+-]{0,255}$")
ARCHES = ("amd64", "arm64")
ATTESTATION_SCHEMA = "sms.phase8.image-platform-attestation.v1"
SIGNATURE_ALGORITHM = "openssl-dgst-sha256"
MAX_INPUT_BYTES = 1024 * 1024
MAX_SBOM_BYTES = 16 * 1024 * 1024
MAX_ATTESTATION_BYTES = 64 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_BULK_FILE_BYTES = (8 * 1024 * 1024 * 1024) - 1
EXPECTED_IMAGES = release_evidence.EXPECTED_IMAGES
MAX_IMAGES = len(EXPECTED_IMAGES)
MAX_ARTIFACTS = 512


class BundleError(ValueError):
    """An offline bundle input violates a fail-closed rule."""


def fail(message: str) -> None:
    raise BundleError(message)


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
        fail(f"{field} is not JSON: {exc}")


def sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def exact_keys(value: dict[str, Any], expected: set[str], field: str) -> None:
    if set(value) != expected:
        fail(
            f"{field} keys mismatch; missing={sorted(expected - value.keys())}, "
            f"extra={sorted(value.keys() - expected)}"
        )


def safe_name(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SAFE_NAME.fullmatch(value) or ".." in value:
        fail(f"{field} is not a safe non-placeholder name")
    if any(marker in value.lower() for marker in ("todo", "tbd", "replace", "placeholder", "example")):
        fail(f"{field} contains a placeholder")
    return value


def valid_digest(value: Any) -> bool:
    return isinstance(value, str) and bool(DIGEST.fullmatch(value)) and len(set(value.removeprefix("sha256:"))) > 1


def regular_local_file(root: Path, relative: Any, field: str, maximum_size: int) -> Path:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        fail(f"{field} must be a non-empty relative path")
    lexical = Path(relative)
    if any(part in {"", ".", ".."} for part in lexical.parts):
        fail(f"{field} contains an unsafe path segment")
    candidate = root / lexical
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        fail(f"{field} does not exist")
    try:
        resolved.relative_to(root)
    except ValueError:
        fail(f"{field} escapes the source directory")
    current = root
    for part in lexical.parts:
        current = current / part
        metadata = current.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            fail(f"{field} contains a symlink")
    metadata = resolved.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size == 0:
        fail(f"{field} must be a non-empty regular file")
    if metadata.st_size > maximum_size:
        fail(f"{field} exceeds the {maximum_size}-byte size limit")
    return resolved


def read_bounded(path: Path, maximum_size: int, field: str) -> bytes:
    with path.open("rb") as handle:
        payload = handle.read(maximum_size + 1)
    if len(payload) > maximum_size:
        fail(f"{field} exceeds the {maximum_size}-byte size limit")
    return payload


def validate_sbom(path: Path, field: str, image_name: str, architecture: str) -> None:
    payload = read_bounded(path, MAX_SBOM_BYTES, field)
    try:
        release_evidence.validate_sbom(payload, field, image_name, architecture)
    except release_evidence.EvidenceError as error:
        fail(str(error))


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


def validate_attestation(path: Path, expected: dict[str, str], field: str) -> None:
    payload = read_bounded(path, MAX_ATTESTATION_BYTES, field)
    value = strict_json(payload, field)
    if not isinstance(value, dict) or value != expected:
        fail(f"{field} fields do not match the image platform and actual file hashes")
    if canonical_json(value) != payload:
        fail(f"{field} must use canonical deterministic JSON encoding")


def add_regular_file(
    archive: tarfile.TarFile, source: Path, bundle_path: str, size: int, epoch: int
) -> None:
    info = tarfile.TarInfo(bundle_path)
    info.size = size
    info.mtime = epoch
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    with source.open("rb") as handle:
        archive.addfile(info, handle)


def add_bytes(archive: tarfile.TarFile, payload: bytes, bundle_path: str, epoch: int) -> None:
    info = tarfile.TarInfo(bundle_path)
    info.size = len(payload)
    info.mtime = epoch
    info.mode = 0o644
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    archive.addfile(info, fileobj=io.BytesIO(payload))


def build_manifest(source: Path, specification: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Path]]:
    exact_keys(
        specification,
        {"format_version", "bundle_version", "source_date_epoch", "images", "artifacts"},
        "bundle-input.json",
    )
    if specification["format_version"] != 2:
        fail("format_version must be 2")
    bundle_version = safe_name(specification["bundle_version"], "bundle_version")
    epoch = specification["source_date_epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0 or epoch > 4_102_444_800:
        fail("source_date_epoch must be a safe Unix timestamp")
    if (
        not isinstance(specification["images"], list)
        or len(specification["images"]) != MAX_IMAGES
    ):
        fail(f"images must contain exactly {MAX_IMAGES} production entries")
    if (
        not isinstance(specification["artifacts"], list)
        or not specification["artifacts"]
        or len(specification["artifacts"]) > MAX_ARTIFACTS
    ):
        fail(f"artifacts must contain between 1 and {MAX_ARTIFACTS} entries")

    files: dict[str, Path] = {}
    records: list[dict[str, Any]] = []
    claimed_paths: set[Path] = set()
    claimed_files: set[tuple[int, int]] = set()

    def claim(relative: Any, field: str, maximum_size: int) -> Path:
        source_path = regular_local_file(source, relative, field, maximum_size)
        metadata = source_path.stat()
        identity = (metadata.st_dev, metadata.st_ino)
        if source_path in claimed_paths or identity in claimed_files:
            fail(f"{field} duplicates another bundle input file")
        claimed_paths.add(source_path)
        claimed_files.add(identity)
        return source_path

    def record_file(
        bundle_path: str,
        source_path: Path,
        role: str,
        subject: str,
        architecture: str | None = None,
        kind: str | None = None,
    ) -> tuple[str, int]:
        digest, size = sha256_file(source_path)
        files[bundle_path] = source_path
        record: dict[str, Any] = {
            "path": bundle_path,
            "sha256": digest,
            "size": size,
            "role": role,
            "subject": subject,
        }
        if architecture is not None:
            record["architecture"] = architecture
        if kind is not None:
            record["kind"] = kind
        records.append(record)
        return digest, size

    image_records: list[dict[str, Any]] = []
    image_names: set[str] = set()
    image_digests: set[str] = set()
    for image_index, image in enumerate(specification["images"]):
        if not isinstance(image, dict):
            fail(f"images[{image_index}] must be an object")
        exact_keys(image, {"name", "manifest_digest", "platforms"}, f"images[{image_index}]")
        name = safe_name(image["name"], f"images[{image_index}].name")
        if name in image_names:
            fail(f"duplicate image name: {name}")
        image_names.add(name)
        if not valid_digest(image["manifest_digest"]):
            fail(f"images[{image_index}].manifest_digest must be digest-pinned")
        if image["manifest_digest"] in image_digests:
            fail(f"image {name} manifest digest is reused across production images")
        image_digests.add(image["manifest_digest"])
        platforms = image["platforms"]
        if not isinstance(platforms, dict) or set(platforms) != set(ARCHES):
            fail(f"image {name} must contain exactly amd64 and arm64 platforms")
        platform_records: dict[str, Any] = {}
        for arch in ARCHES:
            platform = platforms[arch]
            if not isinstance(platform, dict):
                fail(f"image {name} platform {arch} must be an object")
            exact_keys(
                platform,
                {"digest", "oci_archive", "sbom", "attestation", "signature"},
                f"image {name}/{arch}",
            )
            if not valid_digest(platform["digest"]):
                fail(f"image {name}/{arch}.digest must be digest-pinned")
            if platform["digest"] in image_digests:
                fail(f"image {name}/{arch} digest is reused across production images")
            image_digests.add(platform["digest"])
            prefix = f"payload/images/{image_index:04d}/{arch}"
            oci_path = claim(
                platform["oci_archive"], f"image {name}/{arch}.oci_archive", MAX_BULK_FILE_BYTES
            )
            sbom_path = claim(platform["sbom"], f"image {name}/{arch}.sbom", MAX_SBOM_BYTES)
            validate_sbom(sbom_path, f"image {name}/{arch}.sbom", name, arch)
            oci_digest, _ = record_file(
                f"{prefix}/image.oci.tar", oci_path, "oci-archive", name, architecture=arch
            )
            sbom_digest, _ = record_file(
                f"{prefix}/sbom.json", sbom_path, "sbom", name, architecture=arch
            )
            attestation_path = claim(
                platform["attestation"],
                f"image {name}/{arch}.attestation",
                MAX_ATTESTATION_BYTES,
            )
            validate_attestation(
                attestation_path,
                expected_attestation(
                    name,
                    arch,
                    image["manifest_digest"],
                    platform["digest"],
                    oci_digest,
                    sbom_digest,
                ),
                f"image {name}/{arch}.attestation",
            )
            signature_path = claim(
                platform["signature"], f"image {name}/{arch}.signature", MAX_SIGNATURE_BYTES
            )
            record_file(
                f"{prefix}/attestation.json",
                attestation_path,
                "attestation",
                name,
                architecture=arch,
            )
            record_file(
                f"{prefix}/attestation.sig",
                signature_path,
                "signature",
                name,
                architecture=arch,
            )
            platform_record: dict[str, Any] = {
                "digest": platform["digest"],
                "oci_archive": f"{prefix}/image.oci.tar",
                "sbom": f"{prefix}/sbom.json",
                "attestation": f"{prefix}/attestation.json",
                "signature": f"{prefix}/attestation.sig",
            }
            platform_records[arch] = platform_record
        image_records.append(
            {"name": name, "manifest_digest": image["manifest_digest"], "platforms": platform_records}
        )

    if image_names != EXPECTED_IMAGES:
        fail(
            "image inventory must exactly cover production deployables; "
            f"missing={sorted(EXPECTED_IMAGES - image_names)}, extra={sorted(image_names - EXPECTED_IMAGES)}"
        )

    artifact_names: set[str] = set()
    artifact_records: list[dict[str, Any]] = []
    for artifact_index, artifact in enumerate(specification["artifacts"]):
        if not isinstance(artifact, dict):
            fail(f"artifacts[{artifact_index}] must be an object")
        exact_keys(artifact, {"name", "kind", "path"}, f"artifacts[{artifact_index}]")
        name = safe_name(artifact["name"], f"artifacts[{artifact_index}].name")
        kind = safe_name(artifact["kind"], f"artifacts[{artifact_index}].kind")
        if name in artifact_names:
            fail(f"duplicate artifact name: {name}")
        artifact_names.add(name)
        source_path = claim(
            artifact["path"], f"artifact {name}.path", MAX_BULK_FILE_BYTES
        )
        bundle_path = f"payload/artifacts/{artifact_index:04d}/artifact"
        record_file(bundle_path, source_path, "artifact", name, kind=kind)
        artifact_records.append({"name": name, "kind": kind, "path": bundle_path})

    input_digest = hashlib.sha256(canonical_json(specification)).hexdigest()
    manifest = {
        "format_version": 2,
        "bundle_version": bundle_version,
        "source_date_epoch": epoch,
        "input_sha256": input_digest,
        "network_access": "forbidden",
        "signature_verification": {
            "attestation_schema": ATTESTATION_SCHEMA,
            "detached_signature_algorithm": SIGNATURE_ALGORITHM,
            "trust_source": "external-operator-supplied-key-or-certificate-required",
        },
        "architectures": list(ARCHES),
        "images": image_records,
        "artifacts": artifact_records,
        "files": sorted(records, key=lambda item: item["path"]),
    }
    return manifest, files


def validated_root(raw: str, field: str) -> Path:
    path = Path(raw)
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
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        fail(f"{field} must be a real directory, not a symlink")
    return path.resolve(strict=True)


def build(args: argparse.Namespace) -> Path:
    source = validated_root(args.source, "--source")
    output = Path(args.output)
    if not output.is_absolute() or output.suffix != ".tar":
        fail("--output must be an absolute .tar path")
    if args.confirm_output != str(output):
        fail("--confirm-output must exactly equal --output")
    parent = validated_root(str(output.parent), "output parent")
    output = parent / output.name
    checksum = output.with_name(output.name + ".sha256")
    if output.exists() or checksum.exists() or output.is_symlink() or checksum.is_symlink():
        fail("output bundle and checksum targets must not already exist")
    input_path = regular_local_file(
        source, "bundle-input.json", "bundle-input.json", MAX_INPUT_BYTES
    )
    specification = strict_json(
        read_bounded(input_path, MAX_INPUT_BYTES, "bundle-input.json"), "bundle-input.json"
    )
    if not isinstance(specification, dict):
        fail("bundle-input.json must contain an object")
    manifest, files = build_manifest(source, specification)
    epoch = manifest["source_date_epoch"]
    manifest_bytes = canonical_json(manifest)

    with tempfile.TemporaryDirectory(prefix=".phase8-offline-", dir=parent) as temporary:
        staged = Path(temporary) / "bundle.tar"
        with tarfile.open(staged, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            add_bytes(archive, manifest_bytes, "manifest.json", epoch)
            file_by_path = {item["path"]: item for item in manifest["files"]}
            for bundle_path in sorted(files):
                add_regular_file(archive, files[bundle_path], bundle_path, file_by_path[bundle_path]["size"], epoch)
        bundle_digest, _ = sha256_file(staged)
        staged_checksum = Path(temporary) / "bundle.tar.sha256"
        with staged_checksum.open("w", encoding="ascii") as handle:
            handle.write(f"{bundle_digest}  {output.name}\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(staged, 0o644)
        os.chmod(staged_checksum, 0o644)
        with staged.open("rb") as handle:
            os.fsync(handle.fileno())
        # Hard links are an atomic O_EXCL-style publication because the temp
        # directory is on the output filesystem. Unlike os.replace, they can
        # never overwrite a target created after the initial guard.
        os.link(staged, output, follow_symlinks=False)
        os.link(staged_checksum, checksum, follow_symlinks=False)
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    return output


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--source", required=True, help="absolute local source directory")
    result.add_argument("--output", required=True, help="absolute new .tar path")
    result.add_argument("--confirm-output", required=True, help="must exactly match --output")
    return result


def main() -> int:
    try:
        output = build(parser().parse_args())
    except (BundleError, OSError, UnicodeError, tarfile.TarError) as exc:
        print(f"offline bundle rejected: {exc}", file=sys.stderr)
        return 2
    print(f"created deterministic local bundle: {output}")
    print("pre-signed canonical attestations are hash-consistent and packaged")
    print("signature trust was not evaluated; use the verifier with external pinned trust material")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
