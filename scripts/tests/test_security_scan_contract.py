from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT_BUILDER = ROOT / "scripts" / "security-source-snapshot.py"


class SecurityScanContractTests(unittest.TestCase):
    def test_scanners_use_one_private_source_snapshot_and_fail_late(self) -> None:
        script = (ROOT / "scripts" / "security-scan.sh").read_text(encoding="utf-8")
        root_policy = (ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
        edge_policy = (ROOT / ".gitleaks-edge.toml").read_text(encoding="utf-8")

        self.assertIn('source_snapshot_builder="$root/scripts/security-source-snapshot.py"', script)
        self.assertIn('source_summary=$(python3 "$source_snapshot_builder" build', script)
        self.assertIn('python3 "$source_snapshot_builder" verify', script)
        self.assertIn('--expected-files "$source_files"', script)
        self.assertIn('--expected-bytes "$source_bytes"', script)
        self.assertIn('--expected-sha256 "$source_sha256"', script)
        self.assertIn(
            'docker_local_guard="$root/deploy/compose/bin/guard-docker-local.sh"',
            script,
        )
        guard_call = '\n"$docker_local_guard"\n'
        self.assertIn(guard_call, script)
        self.assertLess(
            script.index(guard_call),
            script.index('docker image inspect "$image"'),
        )
        self.assertIn('--volume "$source_snapshot:/workspace:ro"', script)
        self.assertNotIn('--volume "$root:/workspace:ro"', script)
        self.assertIn(
            'edge_functions_source="$source_snapshot/deploy/compose/supabase/volumes/functions/main"',
            script,
        )
        self.assertEqual(script.count('"$gitleaks_image" dir'), 2)
        self.assertIn(
            'gitleaks_image_pin="zricethezav/gitleaks@sha256:',
            script,
        )
        self.assertIn(
            '[ "$GITLEAKS_IMAGE" != "$gitleaks_image_pin" ]',
            script,
        )
        self.assertIn('gitleaks_image="$gitleaks_image_pin"', script)
        self.assertEqual(script.count("--network none --read-only --cap-drop ALL"), 3)
        self.assertEqual(script.count('--user "$run_uid:$run_gid"'), 3)
        self.assertEqual(script.count("--pull never"), 3)
        self.assertNotIn("--verbose", script)
        self.assertLess(script.index("root_gitleaks_status=$?"), script.index("edge_gitleaks_status=$?"))
        self.assertLess(script.index("edge_gitleaks_status=$?"), script.index("trivy_status=$?"))
        self.assertEqual(script.count("trivy_db_summary=$(validate_trivy_cache)"), 1)
        self.assertLess(
            script.index("edge_gitleaks_status=$?"),
            script.index("trivy_db_summary=$(validate_trivy_cache)"),
        )
        self.assertIn("security_findings=1", script)
        self.assertIn("security_operational_failure=1", script)
        self.assertLess(
            script.index('if [ "$security_operational_failure" -ne 0 ]'),
            script.index('if [ "$security_findings" -ne 0 ]'),
        )
        self.assertIn("coverage_warning", script)
        self.assertEqual(script.count("--report-path -"), 2)
        self.assertNotIn(':/results:rw"', script)
        self.assertIn('--volume "$trivy_cache:/trivy-cache:ro"', script)
        self.assertNotIn('--volume "$trivy_cache:/trivy-cache:rw"', script)
        self.assertIn("--cache-backend memory", script)
        self.assertIn("--offline-scan", script)
        self.assertIn("find \"$source_snapshot\" -xdev -depth -delete", script)
        self.assertNotIn("rm -rf", script)
        self.assertNotIn("deploy/compose/\\.local", root_policy)
        self.assertNotIn("deploy/compose/supabase", root_policy)
        self.assertIn("useDefault = true", edge_policy)
        self.assertNotIn("allowlist", edge_policy.lower())

    def test_snapshot_includes_source_like_ignored_and_forced_tracked_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repository = base / "repository"
            output = base / "snapshot"
            self._initialize_repository(repository)
            output.mkdir(mode=0o700)

            result = self._run_builder("build", "--root", repository, "--output", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            fields = result.stdout.strip().split("|")
            self.assertEqual(len(fields), 8)
            self.assertEqual(fields[3], "1")
            self.assertEqual(fields[7], "0")
            self.assertTrue((output / "source.py").is_file())
            self.assertTrue((output / "ignored-source.py").is_file())
            self.assertTrue((output / "tracked.orig").is_file())
            self.assertFalse((output / "backup.orig").exists())
            self.assertFalse((output / ".local").exists())
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o500)
            self.assertEqual(stat.S_IMODE((output / "source.py").stat().st_mode), 0o400)

            verified = self._run_builder(
                "verify",
                "--output",
                output,
                "--expected-files",
                fields[0],
                "--expected-bytes",
                fields[1],
                "--expected-sha256",
                fields[2],
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(verified.stdout.strip(), "|".join(fields[:3]))
            invalid_pins = (
                (str(int(fields[0]) + 1), fields[1], fields[2]),
                (fields[0], str(int(fields[1]) + 1), fields[2]),
                (fields[0], fields[1], "0" * 64),
            )
            for expected_files, expected_bytes, expected_sha256 in invalid_pins:
                with self.subTest(
                    expected_files=expected_files,
                    expected_bytes=expected_bytes,
                    expected_sha256=expected_sha256,
                ):
                    rejected = self._run_builder(
                        "verify",
                        "--output",
                        output,
                        "--expected-files",
                        expected_files,
                        "--expected-bytes",
                        expected_bytes,
                        "--expected-sha256",
                        expected_sha256,
                    )
                    self.assertEqual(rejected.returncode, 2)

    def test_snapshot_rejects_symlink_and_detects_byte_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repository = base / "repository"
            self._initialize_repository(repository)
            (repository / "link.py").symlink_to("source.py")
            rejected_output = base / "rejected"
            rejected_output.mkdir(mode=0o700)
            rejected = self._run_builder(
                "build", "--root", repository, "--output", rejected_output
            )
            self.assertEqual(rejected.returncode, 2)

            (repository / "link.py").unlink()
            output = base / "snapshot"
            output.mkdir(mode=0o700)
            built = self._run_builder("build", "--root", repository, "--output", output)
            self.assertEqual(built.returncode, 0, built.stderr)
            copied = output / "source.py"
            copied.chmod(0o600)
            copied.write_text("changed\n", encoding="utf-8")
            copied.chmod(0o400)
            fields = built.stdout.strip().split("|")
            verified = self._run_builder(
                "verify",
                "--output",
                output,
                "--expected-files",
                fields[0],
                "--expected-bytes",
                fields[1],
                "--expected-sha256",
                fields[2],
            )
            self.assertEqual(verified.returncode, 2)

    def test_build_rechecks_a_source_file_after_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repository = base / "repository"
            output = base / "snapshot"
            self._initialize_repository(repository)
            output.mkdir(mode=0o700)
            module = self._load_snapshot_builder()
            original_copy_one = module.copy_one

            def copy_one_and_mutate(
                root_fd: int, snapshot: Path, relative: str
            ) -> object:
                pin = original_copy_one(root_fd, snapshot, relative)
                if relative == "source.py":
                    (repository / "source.py").write_text(
                        "print('changed after copy')\n", encoding="utf-8"
                    )
                return pin

            module.copy_one = copy_one_and_mutate
            with self.assertRaises(module.SnapshotError):
                module.build(repository.resolve(), output.resolve())

    def test_snapshot_rejects_active_git_info_excludes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repository = base / "repository"
            self._initialize_repository(repository)
            (repository / ".git" / "info" / "exclude").write_text(
                "hidden-source.py\n", encoding="utf-8"
            )
            output = base / "snapshot"
            output.mkdir(mode=0o700)
            result = self._run_builder("build", "--root", repository, "--output", output)
            self.assertEqual(result.returncode, 2)

    def test_snapshot_rejects_git_environment_and_broken_info_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            repository = base / "repository"
            self._initialize_repository(repository)
            output = base / "snapshot"
            output.mkdir(mode=0o700)
            injected = self._run_builder_with_environment(
                {"GIT_INDEX_FILE": str(base / "attacker-index")},
                "build",
                "--root",
                repository,
                "--output",
                output,
            )
            self.assertEqual(injected.returncode, 2)

            info_exclude = repository / ".git" / "info" / "exclude"
            info_exclude.unlink()
            info_exclude.symlink_to(repository / "source.py")
            rejected = self._run_builder(
                "build", "--root", repository, "--output", output
            )
            self.assertEqual(rejected.returncode, 2)

    def _run_builder(self, *arguments: object) -> subprocess.CompletedProcess[str]:
        return self._run_builder_with_environment({}, *arguments)

    def _run_builder_with_environment(
        self, updates: dict[str, str], *arguments: object
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SNAPSHOT_BUILDER), *(str(value) for value in arguments)],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                **updates,
            },
        )

    def _load_snapshot_builder(self) -> object:
        name = "security_source_snapshot_contract_fixture"
        spec = importlib.util.spec_from_file_location(name, SNAPSHOT_BUILDER)
        if spec is None or spec.loader is None:
            self.fail("snapshot builder module could not be loaded")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    def _initialize_repository(self, repository: Path) -> None:
        repository.mkdir()
        subprocess.run(
            ["git", "init", "--quiet", str(repository)],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        (repository / "scripts").mkdir()
        (repository / "security").mkdir()
        (repository / ".local").mkdir(mode=0o700)
        (repository / ".gitignore").write_text(
            ".local/\n*.orig\nignored-source.py\n", encoding="utf-8"
        )
        (repository / ".gitleaks.toml").write_text(
            "[extend]\nuseDefault = true\n", encoding="utf-8"
        )
        (repository / ".gitleaks-edge.toml").write_text(
            "[extend]\nuseDefault = true\n", encoding="utf-8"
        )
        (repository / "scripts" / "security-scan.sh").write_text(
            "#!/usr/bin/env bash\n", encoding="utf-8"
        )
        (repository / "scripts" / "security-source-snapshot.py").write_text(
            "# fixture\n", encoding="utf-8"
        )
        (repository / "scripts" / "validate-security-scan-output.py").write_text(
            "# fixture\n", encoding="utf-8"
        )
        (repository / "scripts" / "validate-trivy-db-cache.py").write_text(
            "# fixture\n", encoding="utf-8"
        )
        (repository / "security" / "trivy-db-lock.json").write_text(
            "{}\n", encoding="utf-8"
        )
        (repository / "source.py").write_text("print('source')\n", encoding="utf-8")
        (repository / "ignored-source.py").write_text(
            "print('must still scan')\n", encoding="utf-8"
        )
        (repository / "backup.orig").write_text("user backup\n", encoding="utf-8")
        (repository / "tracked.orig").write_text("forced tracked\n", encoding="utf-8")
        (repository / ".local" / "runtime.env").write_text(
            "EXPECTED_RUNTIME_SECRET=present\n", encoding="utf-8"
        )
        subprocess.run(
            ["git", "-C", str(repository), "add", "--force", "tracked.orig"],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


if __name__ == "__main__":
    unittest.main()
