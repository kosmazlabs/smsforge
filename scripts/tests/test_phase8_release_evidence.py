from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
import phase8_build_release_evidence as release_evidence  # noqa: E402


def digest(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sms-release-evidence-")
        self.root = Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.staging = self.root / "staging"
        self.staging.mkdir()
        self.run_git("init", "-q")
        migrations = self.repository / "supabase" / "migrations"
        migrations.mkdir(parents=True)
        (migrations / "20260823000100_initial.sql").write_text("BEGIN;\nSELECT 1;\nCOMMIT;\n", encoding="utf-8")
        (self.repository / "README.md").write_text("release fixture\n", encoding="utf-8")
        self.commit("initial")
        self.specification = self.make_specification()
        self.input_path = self.staging / "release-input.json"
        self.save_specification()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_git(self, *arguments: str, input_payload: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
        environment = dict(os.environ)
        environment.update({"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        return subprocess.run(
            ["git", "-C", str(self.repository), *arguments],
            check=True,
            input=input_payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )

    def commit(self, message: str) -> None:
        self.run_git("add", "--all")
        self.commit_staged(message)

    def commit_staged(self, message: str) -> None:
        self.run_git(
            "-c",
            "user.name=Release Fixture",
            "-c",
            "user.email=release-fixture@local.invalid",
            "commit",
            "-q",
            "-m",
            message,
        )

    def write_staging(self, relative: str, payload: bytes) -> None:
        path = self.staging / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)

    def make_specification(self) -> dict[str, object]:
        images: list[dict[str, object]] = []
        for name in sorted(release_evidence.EXPECTED_IMAGES):
            platforms: dict[str, object] = {}
            for architecture in ("amd64", "arm64"):
                relative = f"sbom/{name}-{architecture}.spdx.json"
                sbom = {
                    "SPDXID": "SPDXRef-DOCUMENT",
                    "creationInfo": {
                        "created": "2026-08-24T00:00:00Z",
                        "creators": ["Tool: sms-release-fixture-1.0"],
                    },
                    "dataLicense": "CC0-1.0",
                    "documentDescribes": ["SPDXRef-Package"],
                    "documentNamespace": f"https://local.invalid/spdx/{name}/{architecture}/2026.08.24",
                    "name": f"{name}-{architecture}",
                    "packages": [
                        {
                            "SPDXID": "SPDXRef-Package",
                            "copyrightText": "NOASSERTION",
                            "downloadLocation": "NOASSERTION",
                            "filesAnalyzed": False,
                            "licenseConcluded": "NOASSERTION",
                            "licenseDeclared": "NOASSERTION",
                            "name": name,
                            "externalRefs": [
                                {
                                    "referenceCategory": "OTHER",
                                    "referenceType": "sms-platform-architecture",
                                    "referenceLocator": architecture,
                                }
                            ],
                            "versionInfo": "2026.08.24",
                        }
                    ],
                    "spdxVersion": "SPDX-2.3",
                }
                self.write_staging(relative, release_evidence.canonical_json(sbom))
                platforms[architecture] = {
                    "digest": digest(f"platform:{name}:{architecture}"),
                    "sbom": relative,
                }
            images.append(
                {
                    "manifest_digest": digest(f"manifest:{name}"),
                    "name": name,
                    "platforms": platforms,
                    "repository": f"registry.local.invalid/sms/{name}",
                }
            )

        evidence: list[dict[str, str]] = []
        for kind in sorted(release_evidence.REQUIRED_EVIDENCE_KINDS):
            relative = f"evidence/{kind}.json"
            self.write_staging(relative, release_evidence.canonical_json({"kind": kind, "result": "fixture"}))
            evidence.append({"kind": kind, "name": kind, "path": relative})
        return {
            "evidence": evidence,
            "format_version": 1,
            "images": images,
            "release_version": "2026.08.24-test.1",
        }

    def save_specification(self) -> None:
        self.input_path.write_bytes(release_evidence.canonical_json(self.specification))

    def image(self, name: str = "control-api") -> dict[str, object]:
        images = self.specification["images"]
        self.assertIsInstance(images, list)
        return next(value for value in images if value["name"] == name)  # type: ignore[index, union-attr]

    def test_manifest_is_deterministic_complete_and_explicitly_non_approving(self) -> None:
        self.assertEqual(
            release_evidence.EXPECTED_IMAGES,
            {
                "control-api",
                "integration-gateway",
                "media-gateway",
                "message-api",
                "pipeline-worker",
                "provider-gateway",
                "smpp-server",
                "web",
            },
        )
        first = release_evidence.build(self.repository, self.input_path)
        second = release_evidence.build(self.repository, self.input_path)
        self.assertEqual(release_evidence.canonical_json(first), release_evidence.canonical_json(second))
        self.assertEqual([item["name"] for item in first["images"]], sorted(release_evidence.EXPECTED_IMAGES))
        media = next(item for item in first["images"] if item["name"] == "media-gateway")
        self.assertEqual(set(media["platforms"]), {"amd64", "arm64"})
        self.assertTrue(
            all(platform["sbom"]["format"] == "spdx-json" for platform in media["platforms"].values())
        )
        self.assertFalse(first["claim_scope"]["production_release_approved"])
        self.assertEqual(first["claim_scope"]["image_digests"], "declared-not-registry-resolved")
        self.assertEqual(
            first["claim_scope"]["sboms"],
            "supported-structure-and-bytes-associated-with-platform-not-signed-attestation",
        )
        self.assertTrue(first["source"]["worktree_clean"])
        self.assertEqual(first["migrations"]["count"], 1)
        self.assertRegex(first["source"]["archive_sha256"], r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(
            {record["kind"] for record in first["evidence"]}, release_evidence.REQUIRED_EVIDENCE_KINDS
        )

    def test_dirty_or_untracked_repository_is_rejected(self) -> None:
        (self.repository / "untracked.txt").write_text("not released\n", encoding="utf-8")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "no staged, modified, deleted, or untracked"):
            release_evidence.build(self.repository, self.input_path)

    def test_repository_without_a_commit_is_rejected(self) -> None:
        empty = self.root / "empty-repository"
        empty.mkdir()
        subprocess.run(["git", "-C", str(empty), "init", "-q"], check=True)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "rev-parse"):
            release_evidence.source_identity(empty)

    def test_input_file_and_parent_symlinks_are_rejected_before_resolution(self) -> None:
        input_link = self.root / "release-input-link.json"
        input_link.symlink_to(self.input_path)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "symlink"):
            release_evidence.build(self.repository, input_link)

        staging_link = self.root / "staging-link"
        staging_link.symlink_to(self.staging, target_is_directory=True)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "symlink"):
            release_evidence.build(self.repository, staging_link / self.input_path.name)

    def test_assume_unchanged_and_skip_worktree_index_entries_are_rejected(self) -> None:
        path = "supabase/migrations/20260823000100_initial.sql"
        self.run_git("update-index", "--assume-unchanged", path)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "assume-unchanged or skip-worktree"):
            release_evidence.build(self.repository, self.input_path)
        self.run_git("update-index", "--no-assume-unchanged", path)

        self.run_git("update-index", "--skip-worktree", path)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "assume-unchanged or skip-worktree"):
            release_evidence.build(self.repository, self.input_path)

    def test_submodule_and_unmerged_index_entries_are_rejected(self) -> None:
        head = self.run_git("rev-parse", "HEAD").stdout.decode("ascii").strip()
        self.run_git("update-index", "--add", "--cacheinfo", f"160000,{head},external/source")
        self.commit_staged("gitlink fixture")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "must not contain submodules"):
            release_evidence.build(self.repository, self.input_path)

        self.run_git("reset", "--hard", "HEAD^")
        blob = self.run_git("rev-parse", "HEAD:README.md").stdout.strip()
        self.run_git("update-index", "--force-remove", "README.md")
        conflict = b"".join(b"100644 " + blob + f" {stage}\tREADME.md\0".encode("ascii") for stage in (1, 2, 3))
        self.run_git("update-index", "-z", "--index-info", input_payload=conflict)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "must not contain unmerged entries"):
            release_evidence.build(self.repository, self.input_path)

    def test_inventory_requires_every_production_image(self) -> None:
        images = self.specification["images"]
        self.assertIsInstance(images, list)
        images.pop()  # type: ignore[union-attr]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "exactly cover production deployables"):
            release_evidence.build(self.repository, self.input_path)

    def test_oci_repository_rejects_scheme_tag_query_and_digest_but_allows_registry_port(self) -> None:
        image = self.image()
        image["repository"] = "registry.local.invalid:5443/sms/control-api"
        self.save_specification()
        manifest = release_evidence.build(self.repository, self.input_path)
        actual = next(value for value in manifest["images"] if value["name"] == "control-api")
        self.assertEqual(actual["repository"], image["repository"])

        invalid = (
            "https://registry.local.invalid/sms/control-api",
            "registry.local.invalid/sms/control-api:latest",
            "registry.local.invalid/sms/control-api?channel=prod",
            "registry.local.invalid/sms/control-api@sha256:" + "1a" * 32,
        )
        for repository in invalid:
            with self.subTest(repository=repository):
                image["repository"] = repository
                self.save_specification()
                with self.assertRaisesRegex(release_evidence.EvidenceError, "tag-free, digest-free"):
                    release_evidence.build(self.repository, self.input_path)

    def test_placeholder_and_reused_digests_are_rejected(self) -> None:
        image = self.image()
        image["manifest_digest"] = "sha256:" + "f" * 64
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "non-placeholder"):
            release_evidence.build(self.repository, self.input_path)

        self.specification = self.make_specification()
        image = self.image()
        platforms = image["platforms"]
        self.assertIsInstance(platforms, dict)
        platforms["arm64"]["digest"] = platforms["amd64"]["digest"]  # type: ignore[index]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "must be distinct"):
            release_evidence.build(self.repository, self.input_path)

    def test_repository_and_cross_image_digest_aliases_are_rejected(self) -> None:
        media = self.image("media-gateway")
        media["repository"] = self.image("control-api")["repository"]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "exact logical image name"):
            release_evidence.build(self.repository, self.input_path)

        self.specification = self.make_specification()
        media = self.image("media-gateway")
        control = self.image("control-api")
        media["manifest_digest"] = control["manifest_digest"]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "manifest digest is reused"):
            release_evidence.build(self.repository, self.input_path)

        self.specification = self.make_specification()
        media = self.image("media-gateway")
        control = self.image("control-api")
        media["platforms"]["amd64"]["digest"] = control["platforms"]["arm64"]["digest"]  # type: ignore[index]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "digest is reused"):
            release_evidence.build(self.repository, self.input_path)

    def test_sbom_subject_is_bound_to_exact_image_and_architecture(self) -> None:
        media = self.image("media-gateway")
        platforms = media["platforms"]
        self.assertIsInstance(platforms, dict)
        sbom_path = self.staging / platforms["amd64"]["sbom"]  # type: ignore[index]
        document = json.loads(sbom_path.read_bytes())
        document["packages"][0]["name"] = "control-api"
        sbom_path.write_bytes(release_evidence.canonical_json(document))
        with self.assertRaisesRegex(release_evidence.EvidenceError, "package name does not match"):
            release_evidence.build(self.repository, self.input_path)

        self.specification = self.make_specification()
        media = self.image("media-gateway")
        platforms = media["platforms"]
        sbom_path = self.staging / platforms["amd64"]["sbom"]  # type: ignore[index]
        document = json.loads(sbom_path.read_bytes())
        document["packages"][0]["externalRefs"][0]["referenceLocator"] = "arm64"
        sbom_path.write_bytes(release_evidence.canonical_json(document))
        with self.assertRaisesRegex(release_evidence.EvidenceError, "architecture does not match"):
            release_evidence.build(self.repository, self.input_path)

    def test_invalid_or_symlinked_sbom_is_rejected(self) -> None:
        image = self.image()
        platforms = image["platforms"]
        self.assertIsInstance(platforms, dict)
        sbom_path = self.staging / platforms["amd64"]["sbom"]  # type: ignore[index]
        sbom_path.write_text('{"name":"not-an-sbom"}\n', encoding="utf-8")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "complete supported SPDX 2.3"):
            release_evidence.build(self.repository, self.input_path)

        sbom_path.unlink()
        target = self.staging / "real-sbom.json"
        target.write_text('{"spdxVersion":"SPDX-2.3"}\n', encoding="utf-8")
        sbom_path.symlink_to(target)
        with self.assertRaisesRegex(release_evidence.EvidenceError, "symlink"):
            release_evidence.build(self.repository, self.input_path)

    def test_sbom_requires_supported_version_real_metadata_subject_and_inventory(self) -> None:
        image = self.image()
        platforms = image["platforms"]
        self.assertIsInstance(platforms, dict)
        sbom_path = self.staging / platforms["amd64"]["sbom"]  # type: ignore[index]
        valid_spdx = json.loads(sbom_path.read_bytes())
        invalid = (
            {"spdxVersion": "SPDX-NOT-A-REAL-DOCUMENT"},
            {"spdxVersion": "SPDX-2.2"},
            {
                "SPDXID": "SPDXRef-DOCUMENT",
                "dataLicense": "CC0-1.0",
                "spdxVersion": "SPDX-2.3",
            },
            {**valid_spdx, "packages": []},
            {"bomFormat": "CycloneDX", "specVersion": "1.6"},
            {"bomFormat": "CycloneDX", "specVersion": "1.5"},
            {
                "bomFormat": "CycloneDX",
                "components": [],
                "metadata": {
                    "component": {
                        "bom-ref": "subject",
                        "name": "control-api",
                        "type": "container",
                        "version": "1.0.0",
                    },
                    "timestamp": "2026-08-24T00:00:00Z",
                    "tools": [{"name": "fixture", "version": "1.0.0"}],
                },
                "serialNumber": "urn:uuid:123e4567-e89b-42d3-a456-426614174000",
                "specVersion": "1.6",
                "version": 1,
            },
        )
        for document in invalid:
            with self.subTest(document=document):
                sbom_path.write_bytes(release_evidence.canonical_json(document))
                with self.assertRaisesRegex(release_evidence.EvidenceError, "complete supported SPDX 2.3"):
                    release_evidence.build(self.repository, self.input_path)

        cyclonedx = {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "bom-ref": "pkg:golang/local.invalid/dependency@1.2.3",
                    "name": "dependency",
                    "type": "library",
                    "version": "1.2.3",
                }
            ],
            "metadata": {
                "component": {
                    "bom-ref": "pkg:oci/control-api@2026.08.24",
                    "name": "control-api",
                    "properties": [
                        {"name": "sms.platform.architecture", "value": "amd64"}
                    ],
                    "type": "container",
                    "version": "2026.08.24",
                },
                "timestamp": "2026-08-24T00:00:00Z",
                "tools": [{"name": "fixture-generator", "vendor": "local.invalid", "version": "1.0.0"}],
            },
            "serialNumber": "urn:uuid:123e4567-e89b-42d3-a456-426614174000",
            "specVersion": "1.6",
            "version": 1,
        }
        sbom_path.write_bytes(release_evidence.canonical_json(cyclonedx))
        manifest = release_evidence.build(self.repository, self.input_path)
        actual = next(value for value in manifest["images"] if value["name"] == "control-api")
        self.assertEqual(actual["platforms"]["amd64"]["sbom"]["format"], "cyclonedx-json")

    def test_required_evidence_kinds_and_unique_paths_are_enforced(self) -> None:
        evidence = self.specification["evidence"]
        self.assertIsInstance(evidence, list)
        evidence.pop()  # type: ignore[union-attr]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "missing required kinds"):
            release_evidence.build(self.repository, self.input_path)

        self.specification = self.make_specification()
        evidence = self.specification["evidence"]
        self.assertIsInstance(evidence, list)
        evidence[1]["path"] = evidence[0]["path"]  # type: ignore[index]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "path is duplicated"):
            release_evidence.build(self.repository, self.input_path)

    def test_duplicate_json_keys_and_traversal_are_rejected(self) -> None:
        self.input_path.write_text('{"format_version":1,"format_version":1}\n', encoding="utf-8")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "duplicate JSON key"):
            release_evidence.build(self.repository, self.input_path)

        self.specification = self.make_specification()
        image = self.image()
        platforms = image["platforms"]
        self.assertIsInstance(platforms, dict)
        platforms["amd64"]["sbom"] = "../outside.json"  # type: ignore[index]
        self.save_specification()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "traversal"):
            release_evidence.build(self.repository, self.input_path)

    def test_cli_writes_canonical_manifest_and_checksum_without_overwrite(self) -> None:
        output = self.root / "release-evidence.json"
        arguments = [
            "--repository",
            str(self.repository),
            "--input",
            str(self.input_path),
            "--output",
            str(output),
            "--confirm-output",
            str(output),
        ]
        self.assertEqual(release_evidence.main(arguments), 0)
        payload = output.read_bytes()
        self.assertEqual(payload, release_evidence.canonical_json(json.loads(payload)))
        checksum = Path(str(output) + ".sha256").read_text(encoding="ascii")
        self.assertEqual(checksum, f"{hashlib.sha256(payload).hexdigest()}  {output.name}\n")
        self.assertEqual(release_evidence.main(arguments), 1)

    def test_output_parent_must_be_secure_and_symlink_free(self) -> None:
        unsafe = self.root / "unsafe-output"
        unsafe.mkdir(mode=0o770)
        unsafe.chmod(0o770)
        try:
            output = unsafe / "release-evidence.json"
            with self.assertRaisesRegex(release_evidence.EvidenceError, "group- or world-writable"):
                release_evidence.output_paths(output, output, self.repository)
        finally:
            unsafe.chmod(0o700)

        safe = self.root / "safe-output"
        safe.mkdir(mode=0o700)
        linked = self.root / "linked-output"
        linked.symlink_to(safe, target_is_directory=True)
        output = linked / "release-evidence.json"
        with self.assertRaisesRegex(release_evidence.EvidenceError, "symlink"):
            release_evidence.output_paths(output, output, self.repository)

    def test_output_parent_swap_is_rejected_without_writing_either_directory(self) -> None:
        parent = self.root / "publish-output"
        parent.mkdir(mode=0o700)
        attacker = self.root / "attacker-output"
        attacker.mkdir(mode=0o700)
        moved = self.root / "pinned-output"
        output = parent / "release-evidence.json"
        target = release_evidence.output_paths(output, output, self.repository)
        parent.rename(moved)
        parent.symlink_to(attacker, target_is_directory=True)
        try:
            with self.assertRaisesRegex(release_evidence.EvidenceError, "symlink|path changed"):
                release_evidence.publish_outputs(target, b"{}\n")
        finally:
            os.close(target.descriptor)
            parent.unlink()
            moved.rename(parent)
        self.assertFalse((parent / output.name).exists())
        self.assertFalse((parent / f"{output.name}.sha256").exists())
        self.assertFalse((attacker / output.name).exists())
        self.assertFalse((attacker / f"{output.name}.sha256").exists())

    def test_checksum_write_failure_leaves_no_manifest_or_temporary_files(self) -> None:
        parent = self.root / "failed-output"
        parent.mkdir(mode=0o700)
        output = parent / "release-evidence.json"
        target = release_evidence.output_paths(output, output, self.repository)
        original_write = os.write
        writes = 0

        def injected_failure(descriptor, payload):
            nonlocal writes
            writes += 1
            if writes == 2:
                raise OSError("injected checksum write failure")
            return original_write(descriptor, payload)

        try:
            with mock.patch.object(release_evidence.os, "write", side_effect=injected_failure):
                with self.assertRaisesRegex(OSError, "injected checksum"):
                    release_evidence.publish_outputs(target, b"{}\n")
        finally:
            os.close(target.descriptor)
        self.assertEqual(writes, 2)
        self.assertEqual(list(parent.iterdir()), [])

    def test_manifest_publish_failure_rolls_back_published_checksum(self) -> None:
        parent = self.root / "publish-failure-output"
        parent.mkdir(mode=0o700)
        output = parent / "release-evidence.json"
        target = release_evidence.output_paths(output, output, self.repository)
        original_link = os.link
        links = 0

        def injected_failure(source, destination, **kwargs):
            nonlocal links
            links += 1
            if links == 2:
                raise FileExistsError("injected manifest publish collision")
            return original_link(source, destination, **kwargs)

        try:
            with mock.patch.object(release_evidence.os, "link", side_effect=injected_failure):
                with self.assertRaisesRegex(release_evidence.EvidenceError, "already exists"):
                    release_evidence.publish_outputs(target, b"{}\n")
        finally:
            os.close(target.descriptor)
        self.assertEqual(list(parent.iterdir()), [])

    def test_checksum_is_published_before_manifest_final_name(self) -> None:
        parent = self.root / "ordered-output"
        parent.mkdir(mode=0o700)
        output = parent / "release-evidence.json"
        target = release_evidence.output_paths(output, output, self.repository)
        linked: list[str] = []
        original_link = os.link

        def recording_link(source, destination, **kwargs):
            linked.append(destination)
            return original_link(source, destination, **kwargs)

        try:
            with mock.patch.object(release_evidence.os, "link", side_effect=recording_link):
                release_evidence.publish_outputs(target, b"{}\n")
        finally:
            os.close(target.descriptor)
        self.assertEqual(linked, [f"{output.name}.sha256", output.name])

    def test_committed_migration_change_changes_source_and_chain_identity(self) -> None:
        first = release_evidence.build(self.repository, self.input_path)
        migration = self.repository / "supabase" / "migrations" / "20260823000200_second.sql"
        migration.write_text("BEGIN;\nSELECT 2;\nCOMMIT;\n", encoding="utf-8")
        self.commit("second migration")
        second = release_evidence.build(self.repository, self.input_path)
        self.assertNotEqual(first["source"]["commit"], second["source"]["commit"])
        self.assertNotEqual(first["source"]["archive_sha256"], second["source"]["archive_sha256"])
        self.assertNotEqual(first["migrations"]["rls_chain_sha256"], second["migrations"]["rls_chain_sha256"])
        self.assertEqual(second["migrations"]["count"], 2)

    def test_ignored_or_modified_worktree_migrations_cannot_diverge_from_head(self) -> None:
        ignore = self.repository / "supabase" / "migrations" / ".gitignore"
        ignore.write_text("20260823000200_ignored.sql\n", encoding="utf-8")
        self.commit("ignore fixture")
        ignored = ignore.parent / "20260823000200_ignored.sql"
        ignored.write_text("BEGIN;\nSELECT 2;\nCOMMIT;\n", encoding="utf-8")
        self.assertEqual(self.run_git("status", "--porcelain=v1", "--untracked-files=all").stdout, b"")
        with self.assertRaisesRegex(release_evidence.EvidenceError, "must exactly match committed HEAD migrations"):
            release_evidence.build(self.repository, self.input_path)

        ignored.unlink()
        migration = ignore.parent / "20260823000100_initial.sql"
        migration.write_text("BEGIN;\nSELECT 9;\nCOMMIT;\n", encoding="utf-8")
        commit = self.run_git("rev-parse", "HEAD").stdout.decode("ascii").strip()
        with self.assertRaisesRegex(release_evidence.EvidenceError, "chain must exactly match"):
            release_evidence.release_migration_integrity(self.repository, commit)


if __name__ == "__main__":
    unittest.main()
