from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = ROOT / "scripts" / "validate-security-scan-output.py"


class SecurityScanOutputTests(unittest.TestCase):
    def test_gitleaks_and_trivy_counts_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result_directory = Path(temporary)
            result_directory.chmod(0o700)
            report, log = self._files(
                result_directory,
                [
                    {
                        "RuleID": "fixture-rule",
                        "File": "source.py",
                        "StartLine": 7,
                    }
                ],
                b"",
            )
            gitleaks = self._run(
                "gitleaks", report, log, result_directory
            )
            self.assertEqual(gitleaks.returncode, 0, gitleaks.stderr)
            self.assertEqual(gitleaks.stdout.strip(), "1|0")

            report.write_text(
                json.dumps(
                    {
                        "SchemaVersion": 2,
                        "Results": [
                            {
                                "Vulnerabilities": [
                                    {"Severity": "HIGH"},
                                    {"Severity": "LOW"},
                                    {"Severity": "CRITICAL"},
                                ]
                            },
                            {"Vulnerabilities": None},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report.chmod(0o600)
            trivy = self._run("trivy", report, log, result_directory)
            self.assertEqual(trivy.returncode, 0, trivy.stderr)
            self.assertEqual(trivy.stdout.strip(), "2|0")

    def test_coverage_warning_is_reported_without_echoing_log(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result_directory = Path(temporary)
            result_directory.chmod(0o700)
            sentinel = b"permission denied SECRET_CANARY"
            report, log = self._files(result_directory, [], sentinel)
            result = self._run("gitleaks", report, log, result_directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "0|1")
            self.assertNotIn(sentinel, result.stdout.encode() + result.stderr.encode())

    def test_duplicate_json_symlink_and_oversized_log_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result_directory = Path(temporary)
            result_directory.chmod(0o700)
            report, log = self._files(
                result_directory,
                '{"RuleID":"a","RuleID":"b"}',
                b"",
                raw_report=True,
            )
            duplicate = self._run("gitleaks", report, log, result_directory)
            self.assertEqual(duplicate.returncode, 2)

            report.unlink()
            report.symlink_to(log)
            linked = self._run("gitleaks", report, log, result_directory)
            self.assertEqual(linked.returncode, 2)

            report.unlink()
            report.write_text("[]", encoding="utf-8")
            report.chmod(0o600)
            log.write_bytes(b"x" * (1024 * 1024 + 1))
            log.chmod(0o600)
            oversized = self._run("gitleaks", report, log, result_directory)
            self.assertEqual(oversized.returncode, 2)

    def _files(
        self,
        result_directory: Path,
        report_value: object,
        log_value: bytes,
        *,
        raw_report: bool = False,
    ) -> tuple[Path, Path]:
        report = result_directory / "report.json"
        log = result_directory / "scanner.log"
        if raw_report:
            report.write_text(str(report_value), encoding="utf-8")
        else:
            report.write_text(json.dumps(report_value), encoding="utf-8")
        log.write_bytes(log_value)
        report.chmod(0o600)
        log.chmod(0o600)
        return report.resolve(), log.resolve()

    def _run(
        self,
        scanner: str,
        report: Path,
        log: Path,
        result_directory: Path,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(VALIDATOR),
                "--scanner",
                scanner,
                "--report",
                str(report),
                "--log",
                str(log),
                "--result-directory",
                str(result_directory.resolve()),
                "--expected-uid",
                str(os.geteuid()),
                "--expected-gid",
                str(os.getegid()),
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
