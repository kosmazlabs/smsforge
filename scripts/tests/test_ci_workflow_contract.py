from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
COMPOSE = ROOT / "docker-compose.yml"
LEAK_CHECK = ROOT / "scripts" / "oss-leak-check.sh"


def job_block(workflow: str, job_name: str) -> str:
    match = re.search(
        rf"(?ms)^  {re.escape(job_name)}:\n(?P<body>.*?)(?=^  [a-z0-9][a-z0-9-]*:\n|\Z)",
        workflow,
    )
    if match is None:
        raise AssertionError(f"workflow job is missing: {job_name}")
    return match.group(0)


class CIWorkflowContractTests(unittest.TestCase):
    def test_public_ci_uses_standard_ubuntu_latest_runners(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        expected_jobs = (
            "security-and-lint",
            "backend-go",
            "frontend-web",
            "postgres-rls-and-auth",
            "docker-build",
        )
        for job_name in expected_jobs:
            with self.subTest(job=job_name):
                block = job_block(workflow, job_name)
                self.assertEqual(block.count("runs-on: ubuntu-latest"), 1)
                self.assertNotIn("self-hosted", block)
                self.assertNotIn("sms-platform-ci-large", block)
        self.assertNotIn("dmd-playback", workflow)

    def test_security_and_lint_runs_zero_leak_gate_and_contracts(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        block = job_block(workflow, "security-and-lint")
        self.assertIn("bash scripts/oss-leak-check.sh", block)
        self.assertIn("make lint", block)
        self.assertIn("python3 scripts/validate-contracts.py", block)
        self.assertTrue(LEAK_CHECK.is_file())

    def test_postgres_and_docker_jobs_cover_rls_auth_and_quickstart(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        pg_block = job_block(workflow, "postgres-rls-and-auth")
        self.assertIn("bash scripts/test-rls.sh", pg_block)
        self.assertIn("RLS_AUTH_E2E=only bash scripts/test-rls.sh", pg_block)

        docker_block = job_block(workflow, "docker-build")
        self.assertIn("docker compose --env-file .env.example config --quiet", docker_block)
        self.assertTrue(COMPOSE.is_file())


if __name__ == "__main__":
    unittest.main()
