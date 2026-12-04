from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "scripts" / "validate-trivy-db-cache.py"
TRIVY_IMAGE = (
    "aquasec/trivy@sha256:"
    "62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"
)


class TrivyDBCacheTests(unittest.TestCase):
    def test_fresh_exact_cache_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cache, lock = self._fixture(Path(temporary), next_hours=24)
            result = self._run(cache, lock)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("schema=2|db_bytes=", result.stdout)
            self.assertNotIn(hashlib.sha256(b"fixture-db").hexdigest(), result.stdout)

    def test_stale_cache_and_wrong_digest_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            stale_cache, stale_lock = self._fixture(
                base / "stale", next_hours=-1, updated_hours=-25
            )
            stale = self._run(stale_cache, stale_lock)
            self.assertEqual(stale.returncode, 2)

            cache, lock = self._fixture(base / "digest", next_hours=24)
            value = json.loads(lock.read_text(encoding="utf-8"))
            value["db_sha256"] = "0" * 64
            lock.write_text(
                json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
                encoding="utf-8",
            )
            lock.chmod(0o600)
            mismatch = self._run(cache, lock)
            self.assertEqual(mismatch.returncode, 2)

    def test_duplicate_lock_key_and_symlink_db_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            cache, lock = self._fixture(base / "duplicate", next_hours=24)
            original = lock.read_text(encoding="utf-8").strip()
            lock.write_text(
                '{"schema":"sms-platform.trivy-db-lock.v1","schema":'
                f'"sms-platform.trivy-db-lock.v1","unused":{json.dumps(original)}}}\n',
                encoding="utf-8",
            )
            lock.chmod(0o600)
            duplicate = self._run(cache, lock)
            self.assertEqual(duplicate.returncode, 2)

            cache, lock = self._fixture(base / "symlink", next_hours=24)
            db_dir = cache / "db"
            db_dir.chmod(0o700)
            (db_dir / "trivy.db").unlink()
            (db_dir / "trivy.db").symlink_to(db_dir / "metadata.json")
            db_dir.chmod(0o500)
            linked = self._run(cache, lock)
            self.assertEqual(linked.returncode, 2)

    def _fixture(
        self,
        base: Path,
        *,
        next_hours: int,
        updated_hours: int = -1,
    ) -> tuple[Path, Path]:
        base.mkdir(parents=True, exist_ok=True)
        cache = base / "cache"
        db_dir = cache / "db"
        db_dir.mkdir(parents=True, mode=0o700)
        cache.chmod(0o700)
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=123456)
        updated = now + dt.timedelta(hours=updated_hours)
        downloaded = updated + dt.timedelta(minutes=5)
        next_update = now + dt.timedelta(hours=next_hours)

        def timestamp(value: dt.datetime) -> str:
            return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        metadata = {
            "Version": 2,
            "NextUpdate": timestamp(next_update),
            "UpdatedAt": timestamp(updated),
            "DownloadedAt": timestamp(downloaded),
        }
        metadata_raw = (
            json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
        db_raw = b"fixture-db"
        (db_dir / "metadata.json").write_bytes(metadata_raw)
        (db_dir / "trivy.db").write_bytes(db_raw)
        (db_dir / "metadata.json").chmod(0o400)
        (db_dir / "trivy.db").chmod(0o400)
        db_dir.chmod(0o500)

        lock_value = {
            "schema": "sms-platform.trivy-db-lock.v1",
            "trivy_image": TRIVY_IMAGE,
            "db_schema": 2,
            "db_bytes": len(db_raw),
            "db_sha256": hashlib.sha256(db_raw).hexdigest(),
            "metadata_bytes": len(metadata_raw),
            "metadata_sha256": hashlib.sha256(metadata_raw).hexdigest(),
            "updated_at": metadata["UpdatedAt"],
            "next_update": metadata["NextUpdate"],
            "downloaded_at": metadata["DownloadedAt"],
        }
        lock = base / "lock.json"
        lock.write_text(
            json.dumps(lock_value, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        lock.chmod(0o600)
        return cache.resolve(), lock.resolve()

    def _run(self, cache: Path, lock: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(VALIDATOR),
                "--cache-dir",
                str(cache),
                "--lock-file",
                str(lock),
                "--expected-uid",
                str(os.geteuid()),
                "--expected-gid",
                str(os.getegid()),
                "--expected-trivy-image",
                TRIVY_IMAGE,
                "--minimum-valid-seconds",
                "60",
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )


if __name__ == "__main__":
    unittest.main()
