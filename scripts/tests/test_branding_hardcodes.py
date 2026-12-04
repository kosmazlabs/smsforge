from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/check_branding_hardcodes.py"
SPEC = importlib.util.spec_from_file_location("check_branding_hardcodes", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
scanner = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = scanner
SPEC.loader.exec_module(scanner)

FIXTURES = ROOT / "scripts/tests/fixtures/branding-hardcodes"


def write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def write_policy(
    root: Path,
    *,
    protected: list[dict[str, object]] | None = None,
    allowed: list[dict[str, object]] | None = None,
) -> Path:
    path = root / "branding-hardcode-allowlist.json"
    path.write_text(
        json.dumps(
            {
                "format_version": 1,
                "protected_literals": protected or [],
                "allowed_occurrences": allowed or [],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


class BrandingHardcodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="branding-hardcode-test-")
        self.root = Path(self.temporary.name).resolve()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_clean_dynamic_fields_and_reserved_domain_pass(self) -> None:
        destination = self.root / "internal/runtime.go"
        destination.parent.mkdir(parents=True)
        shutil.copyfile(FIXTURES / "clean.fixture", destination)
        report = scanner.scan_repository(self.root, write_policy(self.root))
        self.assertEqual(report.violations, ())
        self.assertEqual(report.candidates, ())

    def test_rejects_company_tenant_domain_and_sender_header_literals(self) -> None:
        destination = self.root / "apps/web/src/runtime.ts"
        destination.parent.mkdir(parents=True)
        shutil.copyfile(FIXTURES / "violations.fixture", destination)
        report = scanner.scan_repository(self.root, write_policy(self.root))
        self.assertEqual(
            {finding.category for finding in report.violations},
            {"company", "tenant", "domain", "sender_header"},
        )
        self.assertTrue(all(finding.rule == "structured_assignment" for finding in report.violations))

    def test_prefixed_local_identity_keys_do_not_evade_detection(self) -> None:
        write(
            self.root / "internal/localfixture/policy.go",
            """package localfixture
const (
    LocalTenantID = "40000000-0000-4000-8000-00000000000a"
    LocalBrandID = "80000000-0000-4000-8000-000000000001"
    LocalApprovedHeaderID = "81000000-0000-4000-8000-000000000001"
    LocalRejectedHeaderID = "81000000-0000-4000-8000-000000000002"
    InsufficientTenantID = "40000000-0000-4000-8000-00000000000b"
)
""",
        )
        report = scanner.scan_repository(self.root, write_policy(self.root))
        self.assertEqual(len(report.violations), 5)
        self.assertEqual(
            {finding.category for finding in report.violations},
            {"company", "tenant", "sender_header"},
        )

    def test_protected_literal_is_allowed_only_at_exact_path_and_count(self) -> None:
        value = "Northwind Telekom A.Ş."
        write(
            self.root / "config/branding.json",
            json.dumps({"label": value}, ensure_ascii=False) + "\n",
        )
        write(self.root / "apps/web/src/banner.ts", f'export const banner = "{value}";\n')
        protected = [{"category": "company", "value": value}]
        allowed = [
            {
                "category": "company",
                "value": value,
                "path": "config/branding.json",
                "occurrences": 1,
                "reason": "The sole canonical deployment branding configuration source.",
            }
        ]
        report = scanner.scan_repository(
            self.root, write_policy(self.root, protected=protected, allowed=allowed)
        )
        self.assertEqual(len(report.allowed), 1)
        self.assertEqual(len(report.violations), 1)
        self.assertEqual(report.violations[0].path, "apps/web/src/banner.ts")

        (self.root / "apps/web/src/banner.ts").unlink()
        clean = scanner.scan_repository(
            self.root, write_policy(self.root, protected=protected, allowed=allowed)
        )
        self.assertEqual(clean.violations, ())

    def test_allowlist_glob_stale_entry_and_count_drift_fail_closed(self) -> None:
        value = "NORTHWIND"
        write(self.root / "config/branding.json", json.dumps({"sender_header": value}) + "\n")
        protected = [{"category": "sender_header", "value": value}]
        common = {
            "category": "sender_header",
            "value": value,
            "occurrences": 1,
            "reason": "Exact canonical sender configuration for this synthetic fixture.",
        }
        with self.assertRaisesRegex(scanner.PolicyError, "glob"):
            scanner.scan_repository(
                self.root,
                write_policy(self.root, protected=protected, allowed=[{**common, "path": "config/*.json"}]),
            )

        with self.assertRaisesRegex(scanner.PolicyError, "does not exist"):
            scanner.scan_repository(
                self.root,
                write_policy(self.root, protected=protected, allowed=[{**common, "path": "config/missing.json"}]),
            )

        with self.assertRaisesRegex(scanner.PolicyError, "occurrence drift"):
            scanner.scan_repository(
                self.root,
                write_policy(
                    self.root,
                    protected=protected,
                    allowed=[{**common, "path": "config/branding.json", "occurrences": 2}],
                ),
            )

    def test_secret_generated_cache_and_vendor_trees_are_not_scanned(self) -> None:
        violation = (FIXTURES / "violations.fixture").read_text(encoding="utf-8")
        write(self.root / ".env", "COMPANY_NAME=Northwind Telekom A.Ş.\n")
        for relative in (
            "vendor/bad.go",
            ".cache/bad.ts",
            "apps/web/src/generated/bad.ts",
            "node_modules/package/bad.js",
            "secrets/customer.env",
        ):
            write(self.root / relative, violation)
        write(self.root / "internal/runtime.go", "package runtime\n")
        report = scanner.scan_repository(self.root, write_policy(self.root))
        self.assertEqual(report.violations, ())
        self.assertGreaterEqual(report.excluded_files, 6)

    def test_symlinked_source_is_not_followed(self) -> None:
        outside = self.root.parent / f"{self.root.name}-outside.ts"
        outside.write_text((FIXTURES / "violations.fixture").read_text(encoding="utf-8"), encoding="utf-8")
        try:
            link = self.root / "internal/linked.ts"
            link.parent.mkdir(parents=True)
            link.symlink_to(outside)
            report = scanner.scan_repository(self.root, write_policy(self.root))
            self.assertEqual(report.violations, ())
        finally:
            outside.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
