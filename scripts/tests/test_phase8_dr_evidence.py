from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import phase8_validate_deployment as deployment_validator  # noqa: E402
import phase8_validate_dr_evidence as validator  # noqa: E402


INCIDENT = "INC-2026-0008"
DEPLOYMENT = "00000000-0000-4000-8000-000000000008"
SOURCE = "production-primary"
TARGET = "production-dr"
REQUESTER = "operator-a"
APPROVER = "operator-b"


def write_json(root: Path, name: str, value: object) -> bytes:
    payload = json.dumps(value, sort_keys=True, indent=2).encode() + b"\n"
    (root / name).write_bytes(payload)
    return payload


def build_evidence(root: Path) -> None:
    common = {
        "incident_id": INCIDENT,
        "deployment_id": DEPLOYMENT,
        "source_site": SOURCE,
        "target_site": TARGET,
    }
    write_json(
        root,
        "incident.json",
        {
            "format_version": 1,
            **common,
            "requester_id": REQUESTER,
            "approver_id": APPROVER,
            "current_epoch": 8,
            "requested_epoch": 9,
            "declared_at": "2026-08-24T08:00:00Z",
            "reason": "Primary site is isolated after an independently declared incident.",
        },
    )
    for filename, mechanism, domain, observer in (
        ("fence-1.json", "provider-route-disable", "provider-control-plane", "observer-a"),
        ("fence-2.json", "primary-network-isolation", "network-control-plane", "observer-b"),
    ):
        write_json(
            root,
            filename,
            {
                "format_version": 1,
                **common,
                "mechanism": mechanism,
                "control_domain": domain,
                "observer_id": observer,
                "evidence_ref": f"worm/{filename}/sha256",
                "observed_at": "2026-08-24T08:01:00Z",
                "verified": True,
            },
        )
    write_json(
        root,
        "lag.json",
        {
            "format_version": 1,
            **common,
            "lag_seconds": 12.5,
            "primary_lsn": "0/19B3C80",
            "standby_lsn": "0/19B3C70",
            "measured_at": "2026-08-24T08:02:00Z",
            "evidence_ref": "worm/lag/sha256",
        },
    )
    snapshot = write_json(
        root,
        "snapshot.json",
        {
            "format_version": 1,
            **common,
            "snapshot_id": "snapshot-20260824-0802",
            "data_checksum": hashlib.sha256(b"snapshot-data").hexdigest(),
            "object_lock_verified": True,
            "encryption_key_evidence_ref": "hsm/key-version/8",
            "created_at": "2026-08-24T08:02:30Z",
        },
    )
    (root / "snapshot.sha256").write_text(
        f"{hashlib.sha256(snapshot).hexdigest()}  snapshot.json\n", encoding="ascii"
    )
    dependencies = {}
    for name in validator.DEPENDENCIES:
        dependencies[name] = {
            "ready": True,
            "release": f"{name}-release-8",
            "artifact_digest": "sha256:" + hashlib.sha256(f"artifact-{name}".encode()).hexdigest(),
            "configuration_checksum": hashlib.sha256(f"config-{name}".encode()).hexdigest(),
            "evidence_ref": f"worm/dependency/{name}/8",
        }
    write_json(
        root,
        "dependency-readiness.json",
        {
            "format_version": 1,
            "incident_id": INCIDENT,
            "deployment_id": DEPLOYMENT,
            "target_site": TARGET,
            "observed_at": "2026-08-24T08:03:00Z",
            "dependencies": dependencies,
        },
    )
    write_json(
        root,
        "stage-readiness.json",
        {
            "format_version": 1,
            "incident_id": INCIDENT,
            "deployment_id": DEPLOYMENT,
            "target_site": TARGET,
            "previous_stage": "standby",
            "previous_stage_evidence_ref": "worm/stage/standby/8",
            "authorized_stage": "database",
            "observed_at": "2026-08-24T08:04:00Z",
            "checks": {name: True for name in validator.STAGE_GATES["database"]},
        },
    )


def args(root: Path) -> argparse.Namespace:
    return argparse.Namespace(
        evidence_dir=str(root),
        expected_deployment=DEPLOYMENT,
        expected_source_site=SOURCE,
        expected_target_site=TARGET,
        expected_requester=REQUESTER,
        expected_approver=APPROVER,
        expected_current_epoch=8,
        expected_requested_epoch=9,
        stage="database",
    )


class DREvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="phase8-dr-test-")
        self.root = Path(self.temporary.name)
        build_evidence(self.root)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def mutate_json(self, name: str, mutator) -> None:
        path = self.root / name
        value = json.loads(path.read_bytes())
        mutator(value)
        write_json(self.root, name, value)

    def test_complete_evidence_is_structurally_valid(self) -> None:
        validator.validate(args(self.root))

    def test_two_person_rule_is_fail_closed(self) -> None:
        self.mutate_json("incident.json", lambda value: value.__setitem__("approver_id", REQUESTER))
        with self.assertRaisesRegex(validator.EvidenceError, "distinct people"):
            validator.validate(args(self.root))

    def test_fences_must_have_independent_controls(self) -> None:
        self.mutate_json(
            "fence-2.json", lambda value: value.__setitem__("control_domain", "provider-control-plane")
        )
        with self.assertRaisesRegex(validator.EvidenceError, "independent domains"):
            validator.validate(args(self.root))

    def test_snapshot_checksum_tamper_is_rejected(self) -> None:
        self.mutate_json(
            "snapshot.json",
            lambda value: value.__setitem__("data_checksum", hashlib.sha256(b"tampered-data").hexdigest()),
        )
        with self.assertRaisesRegex(validator.EvidenceError, "snapshot.sha256"):
            validator.validate(args(self.root))

    def test_lag_over_sixty_seconds_is_rejected(self) -> None:
        self.mutate_json("lag.json", lambda value: value.__setitem__("lag_seconds", 60.001))
        with self.assertRaisesRegex(validator.EvidenceError, "between 0 and 60"):
            validator.validate(args(self.root))

    def test_stage_authorization_is_exact(self) -> None:
        requested = args(self.root)
        requested.stage = "api"
        with self.assertRaisesRegex(validator.EvidenceError, "exact requested stage"):
            validator.validate(requested)

    def test_stage_sequence_cannot_be_skipped(self) -> None:
        self.mutate_json("stage-readiness.json", lambda value: value.__setitem__("previous_stage", "api"))
        with self.assertRaisesRegex(validator.EvidenceError, "activation sequence"):
            validator.validate(args(self.root))

    def test_evidence_epoch_tuple_must_match_exact_operator_request(self) -> None:
        requested = args(self.root)
        requested.expected_current_epoch = 7
        requested.expected_requested_epoch = 8
        with self.assertRaisesRegex(validator.EvidenceError, "current_epoch"):
            validator.validate(requested)

        requested = args(self.root)
        requested.expected_requested_epoch = 10
        with self.assertRaisesRegex(
            validator.EvidenceError,
            "expected requested epoch must be exactly",
        ):
            validator.validate(requested)

    def test_site_values_epoch_must_match_requested_promotion_epoch(self) -> None:
        site_values_path = self.root / "wrong-epoch-primary-values.yaml"
        site_values = deployment_validator.production_fixture(
            deployment_validator.load_yaml(
                deployment_validator.CHART / "values.yaml"
            )
        )
        site_values_path.write_text(
            yaml.safe_dump(site_values, sort_keys=True),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            deployment_validator.DeploymentValidationError,
            "deploymentEpoch does not match",
        ):
            deployment_validator.validate_site_file(
                str(site_values_path), "primary", "9"
            )

    def test_evidence_directory_symlink_is_rejected(self) -> None:
        link = self.root.parent / f"{self.root.name}-link"
        link.symlink_to(self.root, target_is_directory=True)
        requested = args(link)
        try:
            with self.assertRaisesRegex(validator.EvidenceError, "symlink"):
                validator.validate(requested)
        finally:
            link.unlink()

    def test_plan_is_read_only_and_execute_needs_explicit_confirmation(self) -> None:
        environment = os.environ.copy()
        environment.update(
            {
                "PHASE8_EVIDENCE_DIR": str(self.root),
                "PHASE8_DEPLOYMENT_ID": DEPLOYMENT,
                "PHASE8_SOURCE_SITE": SOURCE,
                "PHASE8_TARGET_SITE": TARGET,
                "PHASE8_REQUESTER_ID": REQUESTER,
                "PHASE8_APPROVER_ID": APPROVER,
                "PHASE8_CURRENT_EPOCH": "8",
                "PHASE8_REQUESTED_EPOCH": "9",
            }
        )
        command = [str(ROOT / "deploy/dr/phase8-promote.sh")]
        planned = subprocess.run(
            [*command, "plan", "database"],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(planned.returncode, 0, planned.stderr)
        self.assertIn("No cluster or provider mutation", planned.stdout)
        executed = subprocess.run(
            [*command, "execute", "database"],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(executed.returncode, 2)
        self.assertIn("CONFIRM=promote-production-dr", executed.stderr)

    def test_execute_validates_exact_primary_site_file_before_cluster_access(self) -> None:
        invalid_site_values = self.root / "invalid-primary-values.yaml"
        site_values = deployment_validator.production_fixture(
            deployment_validator.load_yaml(
                deployment_validator.CHART / "values.yaml"
            )
        )
        site_values["global"]["externalSideEffectsEnabled"] = True
        invalid_site_values.write_text(
            yaml.safe_dump(site_values, sort_keys=True),
            encoding="utf-8",
        )
        environment = os.environ.copy()
        environment.update(
            {
                "PHASE8_EVIDENCE_DIR": str(self.root),
                "PHASE8_DEPLOYMENT_ID": DEPLOYMENT,
                "PHASE8_SOURCE_SITE": SOURCE,
                "PHASE8_TARGET_SITE": TARGET,
                "PHASE8_REQUESTER_ID": REQUESTER,
                "PHASE8_APPROVER_ID": APPROVER,
                "PHASE8_CURRENT_EPOCH": "8",
                "PHASE8_REQUESTED_EPOCH": "9",
                "PHASE8_KUBE_CONTEXT": "production-dr-admin",
                "PHASE8_SITE_VALUES_FILE": str(invalid_site_values),
                "PHASE8_RELEASE_NAME": "sms-platform",
                "PHASE8_NAMESPACE": "sms-platform",
                "CONFIRM": "promote-production-dr",
            }
        )
        script = ROOT / "deploy/dr/phase8-promote.sh"
        executed = subprocess.run(
            [str(script), "execute", "database"],
            cwd=ROOT,
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(executed.returncode, 2)
        self.assertIn("Phase 8 deployment validation failed", executed.stderr)
        self.assertIn(
            "authoritative primary field global.externalSideEffectsEnabled",
            executed.stderr,
        )
        self.assertNotIn("kubectl is required", executed.stderr)

        source = script.read_text(encoding="utf-8")
        validator_call = source.index('scripts/phase8_validate_deployment.py')
        snapshot_argument = source.index(
            '--snapshot-output "${site_values_snapshot}"'
        )
        site_values_argument = source.index('--values "${site_values_snapshot}"')
        primary_overlay_argument = source.index(
            '--values "${REPO_ROOT}/deploy/helm/sms-platform/values-primary.yaml"'
        )
        activation_override = source.index(
            '--set-string global.activationStage="${STAGE}"'
        )
        local_render = source.index('helm template "${PHASE8_RELEASE_NAME}"')
        self.assertLess(validator_call, source.index("command -v kubectl"))
        self.assertLess(validator_call, source.index('can_patch="$(kubectl'))
        self.assertLess(validator_call, source.index('helm upgrade "${PHASE8_RELEASE_NAME}"'))
        self.assertLess(site_values_argument, primary_overlay_argument)
        self.assertLess(primary_overlay_argument, activation_override)
        self.assertLess(snapshot_argument, site_values_argument)
        self.assertLess(local_render, source.index('can_patch="$(kubectl'))
        self.assertLess(local_render, source.index('helm upgrade "${PHASE8_RELEASE_NAME}"'))
        self.assertEqual(source.count('"${helm_value_args[@]}"'), 2)
        self.assertNotIn('${PHASE8_RELEASE_NAME}-preflight', source)
        live_epoch_check = source.index(
            '[[ "${current_epoch}" == "${expected_release_epoch}" ]]'
        )
        self.assertLess(live_epoch_check, source.index('helm upgrade "${PHASE8_RELEASE_NAME}"'))
        self.assertIn(
            '--set-string global.deploymentEpoch="${PHASE8_REQUESTED_EPOCH}"',
            source,
        )
        self.assertIn(
            '--expected-deployment-epoch "${PHASE8_REQUESTED_EPOCH}"',
            source,
        )
        self.assertIn('--site-role primary', source)

    def test_execute_binds_helm_to_snapshot_unchanged_after_source_path_swap(self) -> None:
        site_values_path = self.root / "primary-values.yaml"
        site_values = deployment_validator.production_fixture(
            deployment_validator.load_yaml(
                deployment_validator.CHART / "values.yaml"
            )
        )
        site_values_path.write_text(
            yaml.safe_dump(site_values, sort_keys=True),
            encoding="utf-8",
        )
        snapshot_path = self.root / "site-values.snapshot.yaml"
        expected_bytes = site_values_path.read_bytes()
        digest = deployment_validator.snapshot_site_values(
            str(site_values_path), str(snapshot_path)
        )
        self.assertEqual(digest, hashlib.sha256(expected_bytes).hexdigest())
        self.assertEqual(snapshot_path.stat().st_mode & 0o777, 0o400)
        with self.assertRaises(PermissionError):
            snapshot_path.write_text("attacker replacement", encoding="utf-8")

        site_values_path.write_text(
            "global:\n  externalSideEffectsEnabled: true\n",
            encoding="utf-8",
        )
        self.assertEqual(snapshot_path.read_bytes(), expected_bytes)
        deployment_validator.validate_site_file(str(snapshot_path), "primary")

        source = (ROOT / "deploy/dr/phase8-promote.sh").read_text(encoding="utf-8")
        self.assertIn(
            '--snapshot-output "${site_values_snapshot}"',
            source,
        )
        self.assertIn('--values "${site_values_snapshot}"', source)
        self.assertNotIn('--values "${PHASE8_SITE_VALUES_FILE}"', source)


if __name__ == "__main__":
    unittest.main()
