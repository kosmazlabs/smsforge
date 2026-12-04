from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
VALIDATOR_PATH = ROOT / "deploy" / "compose" / "bin" / "validate-image-contract.py"
SPEC = importlib.util.spec_from_file_location("compose_image_contract_validator", VALIDATOR_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load Compose image contract validator")
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)


def fixture_sources() -> dict[str, str]:
    return {
        "versions.lock": (
            "schema_version: 1\n"
            "local_compose:\n"
            "  development_services:\n"
            f'    clamav: "{validator.EXPECTED_CLAMAV_IMAGE}"\n'
        ),
        "deploy/compose/compose.yaml": (
            "x-full-profiles: &full-profiles\n"
            "  - full\n"
            "  - test\n"
            "  - observability\n"
            "  - offline\n"
            "services:\n"
            "  clamav:\n"
            f"    image: {validator.EXPECTED_CLAMAV_IMAGE}\n"
            "    profiles: *full-profiles\n"
        ),
        "deploy/compose/compose.test.yaml": "services:\n  clamav:\n    tmpfs: [/var/lib/clamav]\n",
        "deploy/compose/compose.offline.yaml": (
            "services:\n  clamav: {pull_policy: never}\n"
        ),
        "deploy/compose/IMAGE_SOURCES.md": (
            "# Local Compose image provenance\n\n"
            + validator.EXPECTED_CLAMAV_ROW
            + "\n"
        ),
    }


class ImageContractValidatorTests(unittest.TestCase):
    def validate_sources(self, sources: dict[str, str]) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative, contents in sources.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(contents, encoding="utf-8")
            validator.validate_contract(root)

    def assert_invalid(self, sources: dict[str, str]) -> None:
        with self.assertRaises(validator.ImageContractError):
            self.validate_sources(sources)

    def test_repository_contract_is_valid_without_registry_access(self) -> None:
        validator.validate_contract(ROOT)

        verify_source = (ROOT / "deploy" / "compose" / "bin" / "verify-config.sh").read_text(
            encoding="utf-8"
        )
        self.assertEqual(verify_source.count('python3 "$SCRIPT_DIR/validate-image-contract.py"'), 1)
        validator_source = VALIDATOR_PATH.read_text(encoding="utf-8")
        for forbidden_import in ("import subprocess", "import socket", "import urllib", "import requests"):
            with self.subTest(forbidden_import=forbidden_import):
                self.assertNotIn(forbidden_import, validator_source)

    def test_minimal_exact_contract_is_valid(self) -> None:
        self.validate_sources(fixture_sources())

    def test_legacy_amd64_only_name_and_version_drift_are_rejected(self) -> None:
        mutations = (
            ("versions.lock", validator.EXPECTED_CLAMAV_IMAGE, "clamav/clamav:1.5.4"),
            (
                "deploy/compose/compose.yaml",
                validator.EXPECTED_CLAMAV_IMAGE,
                "clamav/clamav:1.5.4",
            ),
            ("versions.lock", validator.EXPECTED_CLAMAV_IMAGE, "clamav/clamav-debian:1.5.3"),
            (
                "deploy/compose/compose.yaml",
                validator.EXPECTED_CLAMAV_IMAGE,
                "clamav/clamav-debian:1.5.5",
            ),
        )
        for path, old, new in mutations:
            with self.subTest(path=path, replacement=new):
                sources = fixture_sources()
                sources[path] = sources[path].replace(old, new)
                self.assert_invalid(sources)

    def test_platform_pin_and_override_image_cannot_force_amd64(self) -> None:
        main_platform = fixture_sources()
        main_platform["deploy/compose/compose.yaml"] += "    platform: linux/amd64\n"
        self.assert_invalid(main_platform)

        override_platform = fixture_sources()
        override_platform["deploy/compose/compose.test.yaml"] += (
            "    platform: linux/amd64\n"
        )
        self.assert_invalid(override_platform)

        override_image = fixture_sources()
        override_image["deploy/compose/compose.offline.yaml"] = (
            "services:\n"
            "  clamav:\n"
            "    pull_policy: never\n"
            "    image: clamav/clamav:1.5.4\n"
        )
        self.assert_invalid(override_image)

    def test_provenance_requires_exact_multiarch_index_evidence(self) -> None:
        for replacement in (
            "linux/amd64",
            "sha256:" + "0" * 64,
            "clamav/clamav:1.5.4",
        ):
            with self.subTest(replacement=replacement):
                sources = fixture_sources()
                if replacement == "linux/amd64":
                    sources["deploy/compose/IMAGE_SOURCES.md"] = sources[
                        "deploy/compose/IMAGE_SOURCES.md"
                    ].replace("linux/arm64", replacement)
                elif replacement.startswith("sha256:"):
                    sources["deploy/compose/IMAGE_SOURCES.md"] = sources[
                        "deploy/compose/IMAGE_SOURCES.md"
                    ].replace(validator.EXPECTED_CLAMAV_INDEX, replacement)
                else:
                    sources["deploy/compose/IMAGE_SOURCES.md"] = sources[
                        "deploy/compose/IMAGE_SOURCES.md"
                    ].replace(validator.EXPECTED_CLAMAV_IMAGE, replacement)
                self.assert_invalid(sources)

    def test_duplicate_yaml_keys_and_multiple_documents_are_rejected(self) -> None:
        duplicate = fixture_sources()
        duplicate["versions.lock"] += (
            "local_compose:\n"
            "  development_services:\n"
            f'    clamav: "{validator.EXPECTED_CLAMAV_IMAGE}"\n'
        )
        self.assert_invalid(duplicate)

        multiple = fixture_sources()
        multiple["versions.lock"] += "---\nlocal_compose: {}\n"
        self.assert_invalid(multiple)

    def test_errors_do_not_echo_source_payloads(self) -> None:
        sentinel = "DO_NOT_ECHO_IMAGE_CONTRACT_SOURCE"
        sources = fixture_sources()
        sources["versions.lock"] += sentinel + ": true\n"
        sources["deploy/compose/compose.yaml"] = "services: []\n"
        try:
            self.validate_sources(sources)
        except validator.ImageContractError as error:
            self.assertNotIn(sentinel, str(error))
        else:
            self.fail("invalid source unexpectedly passed")


if __name__ == "__main__":
    unittest.main()
