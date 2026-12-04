from __future__ import annotations

import argparse
import hashlib
import json
import jsonschema
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OPENSSL = Path("/usr/bin/openssl")
sys.path.insert(0, str(ROOT / "scripts"))
import phase8_build_offline_bundle as builder  # noqa: E402
import phase8_verify_offline_bundle as verifier  # noqa: E402


def write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def openssl(*arguments: str) -> None:
    result = subprocess.run(
        [str(OPENSSL), *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
        env={"LANG": "C", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"},
        shell=False,
    )
    if result.returncode != 0:
        raise AssertionError(f"OpenSSL fixture command failed: {arguments!r}: {result.stderr!r}")


def make_key_material(root: Path, prefix: str) -> tuple[Path, Path, Path]:
    private_key = root / f"{prefix}-private.pem"
    public_key = root / f"{prefix}-public.pem"
    certificate = root / f"{prefix}-certificate.pem"
    openssl(
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        str(private_key),
    )
    openssl("pkey", "-in", str(private_key), "-pubout", "-out", str(public_key))
    openssl(
        "req",
        "-new",
        "-x509",
        "-sha256",
        "-key",
        str(private_key),
        "-out",
        str(certificate),
        "-days",
        "1",
        "-subj",
        f"/CN={prefix}",
    )
    return private_key, public_key, certificate


def make_source(root: Path, private_key: Path) -> None:
    images: list[dict[str, object]] = []
    for image_name in sorted(builder.EXPECTED_IMAGES):
        manifest_digest = "sha256:" + hashlib.sha256(
            f"{image_name}-manifest".encode()
        ).hexdigest()
        platforms: dict[str, dict[str, str]] = {}
        for arch in ("amd64", "arm64"):
            oci_relative = f"images/{image_name}-{arch}.oci.tar"
            sbom_relative = f"sbom/{image_name}-{arch}.spdx.json"
            attestation_relative = f"attestations/{image_name}-{arch}.json"
            signature_relative = f"signatures/{image_name}-{arch}.sig"
            oci_path = root / oci_relative
            sbom_path = root / sbom_relative
            attestation_path = root / attestation_relative
            signature_path = root / signature_relative
            spdx = {
                "SPDXID": "SPDXRef-DOCUMENT",
                "creationInfo": {
                    "created": "2026-08-24T00:00:00Z",
                    "creators": ["Tool: sms-offline-fixture-1.0"],
                },
                "dataLicense": "CC0-1.0",
                "documentDescribes": ["SPDXRef-Package"],
                "documentNamespace": f"https://local.invalid/spdx/{image_name}/{arch}/2026.08.24",
                "name": f"{image_name}-{arch}",
                "packages": [
                    {
                        "SPDXID": "SPDXRef-Package",
                        "copyrightText": "NOASSERTION",
                        "downloadLocation": "NOASSERTION",
                        "externalRefs": [
                            {
                                "referenceCategory": "OTHER",
                                "referenceLocator": arch,
                                "referenceType": "sms-platform-architecture",
                            }
                        ],
                        "filesAnalyzed": False,
                        "licenseConcluded": "NOASSERTION",
                        "licenseDeclared": "NOASSERTION",
                        "name": image_name,
                        "versionInfo": "2026.08.24",
                    }
                ],
                "spdxVersion": "SPDX-2.3",
            }
            write(oci_path, f"local-oci-{image_name}-{arch}\n".encode())
            write(sbom_path, builder.canonical_json(spdx))
            platform_digest = "sha256:" + hashlib.sha256(
                f"{image_name}-{arch}".encode()
            ).hexdigest()
            attestation = builder.expected_attestation(
                image_name,
                arch,
                manifest_digest,
                platform_digest,
                sha256(oci_path),
                sha256(sbom_path),
            )
            write(attestation_path, builder.canonical_json(attestation))
            signature_path.parent.mkdir(parents=True, exist_ok=True)
            openssl(
                "dgst",
                "-sha256",
                "-sign",
                str(private_key),
                "-out",
                str(signature_path),
                str(attestation_path),
            )
            platforms[arch] = {
                "digest": platform_digest,
                "oci_archive": oci_relative,
                "sbom": sbom_relative,
                "attestation": attestation_relative,
                "signature": signature_relative,
            }
        images.append(
            {
                "name": image_name,
                "manifest_digest": manifest_digest,
                "platforms": platforms,
            }
        )
    write(root / "charts/sms-platform.tgz", b"local-chart-bytes\n")
    specification = {
        "format_version": 2,
        "bundle_version": "1.0.0-test",
        "source_date_epoch": 1_700_000_000,
        "images": images,
        "artifacts": [
            {"name": "sms-platform-chart", "kind": "helm-chart", "path": "charts/sms-platform.tgz"}
        ],
    }
    write(root / "bundle-input.json", json.dumps(specification, indent=2).encode() + b"\n")


def build_args(source: Path, output: Path) -> argparse.Namespace:
    return argparse.Namespace(source=str(source), output=str(output), confirm_output=str(output))


def verify_args(
    bundle: Path,
    *,
    public_key: Path | None = None,
    certificate: Path | None = None,
) -> argparse.Namespace:
    trust = public_key or certificate
    if trust is None:
        raise AssertionError("test verifier arguments need external trust material")
    return argparse.Namespace(
        bundle=str(bundle),
        checksum_file=str(bundle.with_name(bundle.name + ".sha256")),
        expected_bundle=str(bundle),
        openssl_binary=str(OPENSSL),
        openssl_sha256=sha256(OPENSSL),
        trusted_public_key=str(public_key) if public_key else None,
        trusted_certificate=str(certificate) if certificate else None,
        trusted_material_sha256=sha256(trust),
    )


def rewrite_bundle_manifest(bundle: Path, mutate) -> None:
    with tarfile.open(bundle, "r:") as archive:
        members = archive.getmembers()
        payloads = {
            member.name: archive.extractfile(member).read()  # type: ignore[union-attr]
            for member in members
        }
    manifest = json.loads(payloads["manifest.json"])
    mutate(manifest)
    payloads["manifest.json"] = builder.canonical_json(manifest)
    replacement = bundle.with_name(bundle.name + ".rewrite")
    with tarfile.open(replacement, "w:", format=tarfile.USTAR_FORMAT) as archive:
        for member in members:
            builder.add_bytes(
                archive,
                payloads[member.name],
                member.name,
                manifest["source_date_epoch"],
            )
    replacement.replace(bundle)
    bundle.with_name(bundle.name + ".sha256").write_text(
        f"{sha256(bundle)}  {bundle.name}\n", encoding="ascii"
    )


class OfflineBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="phase8-offline-test-")
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.output = self.root / "output"
        self.crypto = self.root / "external-trust"
        self.source.mkdir()
        self.output.mkdir()
        self.crypto.mkdir()
        self.private_key, self.public_key, self.certificate = make_key_material(
            self.crypto, "release-test"
        )
        make_source(self.source, self.private_key)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def build(self, name: str = "bundle.tar") -> Path:
        bundle = self.output / name
        builder.build(build_args(self.source, bundle))
        return bundle

    def resign_source_platform(self, image_name: str, architecture: str) -> None:
        specification = json.loads((self.source / "bundle-input.json").read_bytes())
        image = next(item for item in specification["images"] if item["name"] == image_name)
        platform = image["platforms"][architecture]
        oci_path = self.source / platform["oci_archive"]
        sbom_path = self.source / platform["sbom"]
        attestation_path = self.source / platform["attestation"]
        signature_path = self.source / platform["signature"]
        attestation = builder.expected_attestation(
            image_name,
            architecture,
            image["manifest_digest"],
            platform["digest"],
            sha256(oci_path),
            sha256(sbom_path),
        )
        write(attestation_path, builder.canonical_json(attestation))
        openssl(
            "dgst", "-sha256", "-sign", str(self.private_key),
            "-out", str(signature_path), str(attestation_path),
        )

    def test_build_is_byte_deterministic_and_verifies_with_external_public_key(self) -> None:
        first = self.build("first.tar")
        second = self.build("second.tar")
        self.assertEqual(hashlib.sha256(first.read_bytes()).digest(), hashlib.sha256(second.read_bytes()).digest())
        verifier.verify(verify_args(first, public_key=self.public_key))
        verifier.verify(verify_args(second, public_key=self.public_key))

    def test_offline_example_is_schema_valid_and_matches_builder_inventory(self) -> None:
        example = json.loads(
            (ROOT / "deploy/offline/bundle-input.example.json").read_text(encoding="utf-8")
        )
        schema = json.loads(
            (ROOT / "deploy/offline/bundle-input.schema.json").read_text(encoding="utf-8")
        )
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.Draft202012Validator(schema).validate(example)
        self.assertEqual(
            {image["name"] for image in example["images"]},
            builder.EXPECTED_IMAGES,
        )
        self.assertEqual(len(example["images"]), len(builder.EXPECTED_IMAGES))
        digests: set[str] = set()
        for image in example["images"]:
            self.assertEqual(set(image["platforms"]), set(builder.ARCHES))
            self.assertTrue(builder.valid_digest(image["manifest_digest"]))
            digests.add(image["manifest_digest"])
            for architecture in builder.ARCHES:
                platform = image["platforms"][architecture]
                self.assertTrue(builder.valid_digest(platform["digest"]))
                digests.add(platform["digest"])
                self.assertIn(f"/{image['name']}-{architecture}.", platform["oci_archive"])
                self.assertIn(f"/{image['name']}-{architecture}.", platform["sbom"])
        self.assertEqual(len(digests), len(builder.EXPECTED_IMAGES) * 3)

    def test_external_certificate_can_supply_the_pinned_public_key(self) -> None:
        verifier.verify(verify_args(self.build(), certificate=self.certificate))

    def test_wrong_external_public_key_is_rejected(self) -> None:
        _, wrong_public_key, _ = make_key_material(self.crypto, "wrong-release")
        with self.assertRaisesRegex(verifier.VerificationError, "signature verification failed"):
            verifier.verify(verify_args(self.build(), public_key=wrong_public_key))

    def test_tampered_signature_is_rejected_cryptographically(self) -> None:
        signature = self.source / "signatures/control-api-amd64.sig"
        payload = bytearray(signature.read_bytes())
        payload[-1] ^= 1
        write(signature, bytes(payload))
        with self.assertRaisesRegex(verifier.VerificationError, "signature verification failed"):
            verifier.verify(verify_args(self.build(), public_key=self.public_key))

    def test_oci_tamper_is_rejected_against_presigned_attestation(self) -> None:
        path = self.source / "images/control-api-amd64.oci.tar"
        write(path, path.read_bytes() + b"tamper")
        with self.assertRaisesRegex(builder.BundleError, "fields do not match"):
            self.build()

    def test_sbom_tamper_is_rejected_against_presigned_attestation(self) -> None:
        path = self.source / "sbom/control-api-arm64.spdx.json"
        value = json.loads(path.read_bytes())
        value["name"] = "tampered"
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "document name does not match"):
            self.build()

    def test_noncanonical_attestation_is_rejected_before_packaging(self) -> None:
        path = self.source / "attestations/control-api-amd64.json"
        write(path, json.dumps(json.loads(path.read_bytes()), indent=2).encode() + b"\n")
        with self.assertRaisesRegex(builder.BundleError, "canonical deterministic"):
            self.build()

    def test_platform_digest_tamper_is_rejected_against_presigned_attestation(self) -> None:
        path = self.source / "bundle-input.json"
        value = json.loads(path.read_bytes())
        value["images"][0]["platforms"]["amd64"]["digest"] = (
            "sha256:" + hashlib.sha256(b"different-platform").hexdigest()
        )
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "fields do not match"):
            self.build()

    def test_exact_output_confirmation_is_required(self) -> None:
        output = self.output / "bundle.tar"
        requested = build_args(self.source, output)
        requested.confirm_output = str(self.output / "different.tar")
        with self.assertRaisesRegex(builder.BundleError, "exactly equal"):
            builder.build(requested)

    def test_missing_arm64_is_rejected(self) -> None:
        path = self.source / "bundle-input.json"
        value = json.loads(path.read_bytes())
        del value["images"][0]["platforms"]["arm64"]
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "exactly amd64 and arm64"):
            self.build()

    def test_exact_image_inventory_and_cross_image_digest_uniqueness_are_required(self) -> None:
        path = self.source / "bundle-input.json"
        value = json.loads(path.read_bytes())
        value["images"].pop()
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "exactly 8 production entries"):
            self.build()

        make_source(self.source, self.private_key)
        value = json.loads(path.read_bytes())
        value["images"][1]["manifest_digest"] = value["images"][0]["manifest_digest"]
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "manifest digest is reused"):
            self.build()

    def test_signed_unsupported_spdx_and_wrong_subject_are_rejected(self) -> None:
        sbom_path = self.source / "sbom/media-gateway-amd64.spdx.json"
        value = json.loads(sbom_path.read_bytes())
        value["spdxVersion"] = "SPDX-NOT-A-REAL-DOCUMENT"
        write(sbom_path, builder.canonical_json(value))
        self.resign_source_platform("media-gateway", "amd64")
        with self.assertRaisesRegex(builder.BundleError, "unsupported SPDX version"):
            self.build()

        make_source(self.source, self.private_key)
        value = json.loads(sbom_path.read_bytes())
        value["packages"][0]["name"] = "control-api"
        write(sbom_path, builder.canonical_json(value))
        self.resign_source_platform("media-gateway", "amd64")
        with self.assertRaisesRegex(builder.BundleError, "package name does not match"):
            self.build()

    def test_verifier_rejects_signed_image_subset_even_with_valid_remaining_signatures(self) -> None:
        bundle = self.build()
        rewrite_bundle_manifest(bundle, lambda manifest: manifest["images"].pop())
        with self.assertRaisesRegex(verifier.VerificationError, "exactly 8 production entries"):
            verifier.verify(verify_args(bundle, public_key=self.public_key))

    def test_symlinked_local_artifact_is_rejected(self) -> None:
        signature = self.source / "signatures/control-api-amd64.sig"
        target = self.source / "signatures/real.sig"
        signature.rename(target)
        signature.symlink_to(target.name)
        with self.assertRaisesRegex(builder.BundleError, "symlink"):
            self.build()

    def test_symlinked_external_trust_material_is_rejected(self) -> None:
        link = self.crypto / "public-link.pem"
        link.symlink_to(self.public_key.name)
        bundle = self.build()
        args = verify_args(bundle, public_key=self.public_key)
        args.trusted_public_key = str(link)
        with self.assertRaisesRegex(verifier.VerificationError, "symlink"):
            verifier.verify(args)

    def test_empty_signature_is_rejected(self) -> None:
        write(self.source / "signatures/control-api-arm64.sig", b"")
        with self.assertRaisesRegex(builder.BundleError, "non-empty regular file"):
            self.build()

    def test_oversize_signature_is_rejected(self) -> None:
        write(
            self.source / "signatures/control-api-arm64.sig",
            b"x" * (builder.MAX_SIGNATURE_BYTES + 1),
        )
        with self.assertRaisesRegex(builder.BundleError, "size limit"):
            self.build()

    def test_duplicate_input_file_is_rejected(self) -> None:
        path = self.source / "bundle-input.json"
        value = json.loads(path.read_bytes())
        value["images"][0]["platforms"]["arm64"]["signature"] = (
            value["images"][0]["platforms"]["amd64"]["signature"]
        )
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "duplicates another"):
            self.build()

    def test_duplicate_json_key_is_rejected(self) -> None:
        path = self.source / "bundle-input.json"
        payload = path.read_text(encoding="utf-8").replace(
            '"format_version": 2,', '"format_version": 2,\n  "format_version": 2,', 1
        )
        write(path, payload.encode())
        with self.assertRaisesRegex(builder.BundleError, "duplicate JSON key"):
            self.build()

    def test_traversal_input_path_is_rejected(self) -> None:
        path = self.source / "bundle-input.json"
        value = json.loads(path.read_bytes())
        value["artifacts"][0]["path"] = "../outside.tgz"
        write(path, json.dumps(value).encode())
        with self.assertRaisesRegex(builder.BundleError, "unsafe path segment"):
            self.build()

    def test_invalid_sbom_is_rejected(self) -> None:
        write(self.source / "sbom/control-api-amd64.spdx.json", b'{"name":"not-an-sbom"}')
        with self.assertRaisesRegex(builder.BundleError, "complete supported SPDX 2.3"):
            self.build()

    def test_wrong_trust_material_hash_pin_is_rejected(self) -> None:
        args = verify_args(self.build(), public_key=self.public_key)
        args.trusted_material_sha256 = "0" * 64
        with self.assertRaisesRegex(verifier.VerificationError, "trust material does not match"):
            verifier.verify(args)

    def test_wrong_openssl_binary_hash_pin_is_rejected(self) -> None:
        args = verify_args(self.build(), public_key=self.public_key)
        args.openssl_sha256 = "0" * 64
        with self.assertRaisesRegex(verifier.VerificationError, "OpenSSL binary does not match"):
            verifier.verify(args)

    def test_external_trust_material_is_mandatory(self) -> None:
        args = verify_args(self.build(), public_key=self.public_key)
        args.trusted_public_key = None
        with self.assertRaisesRegex(verifier.VerificationError, "exactly one external"):
            verifier.verify(args)

    def test_outer_checksum_tamper_is_rejected_before_archive_use(self) -> None:
        bundle = self.build()
        with bundle.open("ab") as handle:
            handle.write(b"tamper")
        with self.assertRaisesRegex(verifier.VerificationError, "checksum"):
            verifier.verify(verify_args(bundle, public_key=self.public_key))

    def test_rechecksummed_trailing_archive_data_is_rejected(self) -> None:
        bundle = self.build()
        with bundle.open("ab") as handle:
            handle.write(b"\0" * 10_240)
        bundle.with_name(bundle.name + ".sha256").write_text(
            f"{sha256(bundle)}  {bundle.name}\n", encoding="ascii"
        )
        with self.assertRaisesRegex(verifier.VerificationError, "noncanonical trailing"):
            verifier.verify(verify_args(bundle, public_key=self.public_key))

    def test_tools_have_no_network_client_imports_or_shell_subprocess(self) -> None:
        for script in (
            ROOT / "scripts/phase8_build_offline_bundle.py",
            ROOT / "scripts/phase8_verify_offline_bundle.py",
        ):
            source = script.read_text(encoding="utf-8")
            for forbidden in ("import requests", "import urllib", "import socket", "shell=True"):
                self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
