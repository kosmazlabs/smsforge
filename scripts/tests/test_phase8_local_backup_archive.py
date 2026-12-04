from __future__ import annotations

import io
import os
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import validate_local_backup_archive as validator  # noqa: E402


PAYLOADS = {
    "manifest.env": b"format_version=2\n",
    "migration-ledger.tsv": b"20260823000100|roles|sha256:test\n",
    "application-roles.tsv": b"svc_test|t|f\n",
    "database.dump": b"PGDMP\x00test-dump",
}


def regular_entry(name: str) -> dict[str, object]:
    return {
        "name": name,
        "payload": PAYLOADS[name],
        "type": tarfile.REGTYPE,
        "linkname": "",
        "mode": 0o600,
        "uid": 0,
        "gid": 0,
        "pax_headers": {},
    }


def canonical_entries() -> list[dict[str, object]]:
    return [regular_entry(name) for name in validator.EXPECTED_MEMBERS]


def write_archive(
    path: Path,
    entries: list[dict[str, object]],
    *,
    archive_format: int = tarfile.USTAR_FORMAT,
) -> None:
    with tarfile.open(path, mode="w", format=archive_format) as archive:
        for entry in entries:
            payload = entry["payload"]
            assert isinstance(payload, bytes)
            member = tarfile.TarInfo(str(entry["name"]))
            member.type = entry["type"]
            member.linkname = str(entry["linkname"])
            member.mode = int(entry["mode"])
            member.uid = int(entry["uid"])
            member.gid = int(entry["gid"])
            member.mtime = 0
            member.pax_headers = dict(entry["pax_headers"])
            member.size = len(payload) if member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
            source = io.BytesIO(payload) if member.size else None
            archive.addfile(member, source)


class LocalBackupArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="phase8-backup-archive-test-")
        self.root = Path(self.temporary.name)
        self.archive = self.root / "backup.tar"
        self.destination = self.root / "extract"
        self.destination.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def assert_rejected(
        self,
        entries: list[dict[str, object]],
        message: str,
        *,
        archive_format: int = tarfile.USTAR_FORMAT,
    ) -> None:
        write_archive(self.archive, entries, archive_format=archive_format)
        with self.assertRaisesRegex(validator.BackupArchiveError, message):
            validator.validate_and_extract(self.archive, self.destination)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_canonical_archive_extracts_exact_private_regular_files(self) -> None:
        write_archive(self.archive, canonical_entries())
        validator.validate_and_extract(self.archive, self.destination)

        self.assertEqual(
            tuple(path.name for path in sorted(self.destination.iterdir())),
            tuple(sorted(validator.EXPECTED_MEMBERS)),
        )
        for name, payload in PAYLOADS.items():
            path = self.destination / name
            self.assertEqual(path.read_bytes(), payload)
            self.assertTrue(path.is_file())
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_traversal_absolute_and_extra_paths_are_rejected_before_extraction(self) -> None:
        for unsafe_name in ("../manifest.env", "/manifest.env", "nested/manifest.env", "extra"):
            with self.subTest(name=unsafe_name):
                entries = canonical_entries()
                entries[0]["name"] = unsafe_name
                self.assert_rejected(entries, "member order or names")

    def test_duplicate_member_is_rejected_before_extraction(self) -> None:
        entries = canonical_entries()
        entries.append(regular_entry("manifest.env"))
        self.assert_rejected(entries, "duplicate members")

    def test_links_and_special_files_are_rejected_before_extraction(self) -> None:
        for member_type, linkname in (
            (tarfile.SYMTYPE, "/etc/passwd"),
            (tarfile.LNKTYPE, "manifest.env"),
            (tarfile.FIFOTYPE, ""),
            (tarfile.CHRTYPE, ""),
        ):
            with self.subTest(member_type=member_type):
                entries = canonical_entries()
                entries[-1]["type"] = member_type
                entries[-1]["linkname"] = linkname
                self.assert_rejected(entries, "ordinary files")

    def test_oversized_member_and_archive_are_rejected_before_extraction(self) -> None:
        entries = canonical_entries()
        entries[0]["payload"] = b"x" * (validator.MEMBER_LIMITS["manifest.env"] + 1)
        self.assert_rejected(entries, "outside its bound")

        self.archive.unlink()
        with self.archive.open("wb") as archive:
            archive.truncate(validator.MAX_ARCHIVE_BYTES + 1)
        with self.assertRaisesRegex(validator.BackupArchiveError, "archive size"):
            validator.validate_and_extract(self.archive, self.destination)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_hidden_pax_header_is_rejected_before_extraction(self) -> None:
        entries = canonical_entries()
        entries[0]["pax_headers"] = {"comment": "hidden-header"}
        self.assert_rejected(entries, "ordinary files|hidden", archive_format=tarfile.PAX_FORMAT)

    def test_wrong_order_owner_and_mode_are_rejected_before_extraction(self) -> None:
        entries = canonical_entries()
        entries[0], entries[1] = entries[1], entries[0]
        self.assert_rejected(entries, "member order or names")

        entries = canonical_entries()
        entries[-1]["uid"] = 1000
        self.assert_rejected(entries, "ownership or mode")

        entries = canonical_entries()
        entries[-1]["mode"] = 0o644
        self.assert_rejected(entries, "ownership or mode")

    def test_nonzero_trailing_data_is_rejected_before_extraction(self) -> None:
        write_archive(self.archive, canonical_entries())
        with self.archive.open("r+b") as archive:
            archive.seek(-1, os.SEEK_END)
            archive.write(b"x")
        with self.assertRaisesRegex(validator.BackupArchiveError, "non-zero trailing data"):
            validator.validate_and_extract(self.archive, self.destination)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_archive_and_destination_symlinks_are_rejected(self) -> None:
        real_archive = self.root / "real.tar"
        write_archive(real_archive, canonical_entries())
        self.archive.symlink_to(real_archive.name)
        with self.assertRaisesRegex(validator.BackupArchiveError, "regular file"):
            validator.validate_and_extract(self.archive, self.destination)

        self.archive.unlink()
        self.destination.rmdir()
        real_destination = self.root / "real-extract"
        real_destination.mkdir(mode=0o700)
        self.destination.symlink_to(real_destination.name, target_is_directory=True)
        with self.assertRaisesRegex(validator.BackupArchiveError, "private owned directory"):
            validator.validate_and_extract(real_archive, self.destination)

    def test_restore_script_locks_exact_source_and_restored_inventory(self) -> None:
        tables: list[str] = []
        pattern = re.compile(r"^CREATE TABLE ([a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*)", re.MULTILINE)
        for migration in sorted((ROOT / "supabase/migrations").glob("*.sql")):
            tables.extend(pattern.findall(migration.read_text(encoding="utf-8")))
        self.assertEqual(len(tables), 169)
        self.assertEqual(len(tables), len(set(tables)))
        self.assertEqual(
            {table.partition(".")[0] for table in tables},
            {
                "audit",
                "billing",
                "campaign",
                "compliance",
                "contacts",
                "iam",
                "media",
                "messaging",
                "objectstore",
                "onboarding",
                "platform",
                "reporting",
            },
        )

        restore_script = (ROOT / "scripts/restore-verify.sh").read_text(encoding="utf-8")
        self.assertIn("EXPECTED_APPLICATION_TABLE_COUNT=169", restore_script)
        self.assertIn('python3 "${ARCHIVE_VALIDATOR}"', restore_script)
        self.assertIn(
            'cmp -s "${EXPECTED_TABLES_FILE}" "${RESTORED_TABLES_FILE}"',
            restore_script,
        )
        self.assertNotIn("tar -xf", restore_script)
        self.assertLess(
            restore_script.index('cmp -s "${EXPECTED_TABLES_FILE}" "${RESTORED_TABLES_FILE}"'),
            restore_script.index("ledger_relation_exists="),
        )
        self.assertLess(
            restore_script.index('[ "${table_count}" = "${EXPECTED_APPLICATION_TABLE_COUNT}" ]'),
            restore_script.index('[ "${non_force_rls_count}" = 0 ]'),
        )


if __name__ == "__main__":
    unittest.main()
