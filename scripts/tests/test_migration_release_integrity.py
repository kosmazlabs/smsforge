from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS))
import migration_release_integrity as integrity  # noqa: E402


class MigrationReleaseIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sms-migration-integrity-")
        self.directory = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def add(self, name: str, content: bytes) -> None:
        (self.directory / name).write_bytes(content)

    def test_canonical_chain_is_ordered_and_has_final_lf(self) -> None:
        self.add("20260823000200_second.sql", b"BEGIN;\nSELECT 2;\nCOMMIT;\n")
        self.add("20260823000100_first.sql", b"BEGIN;\nSELECT 1;\nCOMMIT;\n")
        result = integrity.compute(self.directory)
        records = []
        for version, content in (
            ("20260823000100", b"BEGIN;\nSELECT 1;\nCOMMIT;\n"),
            ("20260823000200", b"BEGIN;\nSELECT 2;\nCOMMIT;\n"),
        ):
            records.append(f"{version}:{hashlib.sha256(content).hexdigest()}\n")
        expected = "sha256:" + hashlib.sha256("".join(records).encode("ascii")).hexdigest()
        self.assertEqual(result.applied_migration_version, "20260823000200")
        self.assertEqual(result.rls_migration_checksum, expected)
        self.assertEqual(result.migration_count, 2)
        integrity.verify(result, result.applied_migration_version, result.rls_migration_checksum)

    def test_tamper_changes_chain_and_verify_fails_closed(self) -> None:
        self.add("20260823000100_first.sql", b"BEGIN;\nCOMMIT;\n")
        original = integrity.compute(self.directory)
        self.add("20260823000100_first.sql", b"BEGIN;\nSELECT 1;\nCOMMIT;\n")
        changed = integrity.compute(self.directory)
        self.assertNotEqual(original.rls_migration_checksum, changed.rls_migration_checksum)
        with self.assertRaisesRegex(integrity.IntegrityError, "does not match"):
            integrity.verify(changed, original.applied_migration_version, original.rls_migration_checksum)

    def test_invalid_names_duplicate_versions_and_symlinks_are_rejected(self) -> None:
        self.add("bad.sql", b"BEGIN; COMMIT;")
        with self.assertRaisesRegex(integrity.IntegrityError, "filename"):
            integrity.compute(self.directory)

        (self.directory / "bad.sql").unlink()
        self.add("20260823000100_first.sql", b"BEGIN; COMMIT;")
        self.add("20260823000100_second.sql", b"BEGIN; COMMIT;")
        with self.assertRaisesRegex(integrity.IntegrityError, "duplicate"):
            integrity.compute(self.directory)

        (self.directory / "20260823000100_second.sql").unlink()
        target = self.directory / "target"
        target.write_bytes(b"BEGIN; COMMIT;")
        (self.directory / "20260823000200_link.sql").symlink_to(target)
        with self.assertRaisesRegex(integrity.IntegrityError, "regular file"):
            integrity.compute(self.directory)

    def test_verify_requires_complete_well_formed_pair(self) -> None:
        result = integrity.Integrity("20260823000100", "sha256:" + "a" * 64, 1)
        with self.assertRaisesRegex(integrity.IntegrityError, "together"):
            integrity.verify(result, result.applied_migration_version, None)
        with self.assertRaisesRegex(integrity.IntegrityError, "invalid format"):
            integrity.verify(result, "latest", "sha256:" + "a" * 64)


if __name__ == "__main__":
    unittest.main()
