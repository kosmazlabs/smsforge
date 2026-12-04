from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
GUARD = ROOT / "deploy" / "compose" / "bin" / "guard-docker-local.sh"


class DockerLocalGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="docker-local-guard-test-")
        fake_docker = Path(self.temporary.name) / "docker"
        fake_docker.write_text(
            textwrap.dedent(
                """\
                #!/bin/sh
                case "$1:$2" in
                  context:show)
                    printf '%s\\n' "${FAKE_DOCKER_CONTEXT:-default}"
                    ;;
                  context:inspect)
                    printf '%s\\n' "${FAKE_DOCKER_ENDPOINT:-unix:///var/run/docker.sock}"
                    ;;
                  version:--format)
                    [ "${FAKE_DOCKER_VERSION_FAIL:-false}" = false ] || exit 1
                    printf '%s\\n' "${FAKE_DOCKER_VERSION:-29.2.1}"
                    ;;
                  *) exit 64 ;;
                esac
                """
            ),
            encoding="utf-8",
        )
        fake_docker.chmod(0o700)
        self.environment = os.environ.copy()
        self.environment["PATH"] = self.temporary.name + os.pathsep + self.environment["PATH"]
        self.environment.pop("DOCKER_HOST", None)
        self.environment.pop("DOCKER_CONTEXT", None)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_guard(self, **updates: str) -> subprocess.CompletedProcess[bytes]:
        environment = self.environment.copy()
        environment.update(updates)
        return subprocess.run(
            ["sh", str(GUARD)],
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_local_unix_context_and_engine_28_or_newer_pass(self) -> None:
        for version in ("28.0.0", "29.2.1", "28.3.2+vendor.1"):
            with self.subTest(version=version):
                self.assertEqual(self.run_guard(FAKE_DOCKER_VERSION=version).returncode, 0)

    def test_engine_27_prerelease_or_unreachable_server_fails_closed(self) -> None:
        fixtures = (
            {"FAKE_DOCKER_VERSION": "27.5.1"},
            {"FAKE_DOCKER_VERSION": "28.0.0-rc.1"},
            {"FAKE_DOCKER_VERSION": "29.2.1\n27.0.0"},
            {"FAKE_DOCKER_VERSION_FAIL": "true"},
        )
        for fixture in fixtures:
            with self.subTest(fixture=fixture):
                self.assertNotEqual(self.run_guard(**fixture).returncode, 0)

    def test_remote_docker_host_is_rejected_without_echoing_endpoint(self) -> None:
        sentinel = "tcp://operator:secret@remote.example:2376"
        result = self.run_guard(DOCKER_HOST=sentinel)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(sentinel.encode(), result.stdout + result.stderr)

    def test_remote_context_endpoints_are_rejected(self) -> None:
        for endpoint in ("tcp://remote.example:2376", "ssh://operator@remote.example"):
            with self.subTest(endpoint=endpoint):
                result = self.run_guard(FAKE_DOCKER_ENDPOINT=endpoint)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(endpoint.encode(), result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
