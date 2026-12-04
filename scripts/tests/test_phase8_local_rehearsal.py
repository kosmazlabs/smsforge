from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DR_ROOT = ROOT / "deploy" / "dr"
HARNESS = DR_ROOT / "phase8_local_rehearsal.py"
MAKEFILE = ROOT / "Makefile"
DEPLOY_README = ROOT / "deploy" / "README.md"
DR_README = DR_ROOT / "README.md"
sys.path.insert(0, str(DR_ROOT))
import phase8_local_rehearsal as rehearsal  # noqa: E402


class LocalDRRehearsalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="phase8-local-rehearsal-test-")
        self.work_dir = Path(self.temporary.name)
        self.model = rehearsal.LocalWarmStandbyRehearsal(self.work_dir)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def authorize(self) -> None:
        self.model.declare_incident(
            "INC-LOCAL-TEST-0008",
            "operator-a",
            "operator-b",
            rehearsal.INITIAL_EPOCH + 1,
        )

    def fence(self) -> None:
        self.model.record_fence("provider-egress-block", "network-control", "observer-a")
        self.model.record_fence("worker-namespace-stop", "cluster-control", "observer-b")

    def promote(self) -> None:
        self.authorize()
        self.fence()
        self.model.promote_database()

    def activate_async(self) -> None:
        self.promote()
        for stage in ("api", "provider-canary", "provider", "async"):
            self.model.activate_stage(stage, "operator-a", "operator-b")

    def test_cli_runs_in_local_only_mode_and_disclaims_acceptance(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, os.fspath(HARNESS)],
            cwd=ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        evidence = json.loads(result.stdout)
        self.assertEqual(evidence["result"], "passed")
        self.assertEqual(evidence["mode"], "local-only-model")
        self.assertFalse(evidence["production_mutation_attempted"])
        self.assertFalse(evidence["rpo_rto_measured"])
        self.assertFalse(evidence["site_acceptance_proven"])
        self.assertEqual(evidence["stage_history"], list(rehearsal.STAGES))
        self.assertTrue(evidence["checks"])
        self.assertTrue(all(evidence["checks"].values()))

    def test_cli_rejects_arguments_before_running(self) -> None:
        result = subprocess.run(
            [sys.executable, os.fspath(HARNESS), "execute"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("usage:", result.stderr)

    def test_harness_has_no_external_command_or_network_import(self) -> None:
        parsed = ast.parse(HARNESS.read_text(encoding="utf-8"), filename=os.fspath(HARNESS))
        imported: set[str] = set()
        calls: set[str] = set()
        for node in ast.walk(parsed):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    calls.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    calls.add(node.func.attr)
        self.assertTrue(imported.isdisjoint({"subprocess", "socket", "http", "urllib", "requests"}))
        self.assertTrue(calls.isdisjoint({"system", "popen", "spawnl", "spawnv", "execv", "urlopen"}))

    def test_make_and_deployment_docs_keep_claim_boundaries_separate(self) -> None:
        makefile = MAKEFILE.read_text(encoding="utf-8")
        deploy_readme = DEPLOY_README.read_text(encoding="utf-8")
        dr_readme = DR_README.read_text(encoding="utf-8")
        self.assertIn("drill-dr: ## Validate operator-supplied DR evidence only", makefile)
        self.assertIn('phase8-drill.sh validate "$(or $(STAGE),database)"', makefile)
        self.assertIn("drill-dr-local: ## Run the deterministic local-only", makefile)
        self.assertIn("deploy/dr/phase8_local_rehearsal.py", makefile)
        self.assertNotIn("fencing, promote, reconciliation, and failback automation", deploy_readme)
        for disclaimer in (
            "does not create evidence, fence a site, promote a",
            "no production mutation was attempted",
            "RPO/RTO was not measured",
            "site acceptance was not proven",
        ):
            self.assertIn(disclaimer, dr_readme)

    def test_state_is_file_backed_with_owner_only_permissions(self) -> None:
        self.assertTrue(self.model.state_path.is_file())
        self.assertEqual(self.model.state_path.stat().st_mode & 0o777, 0o600)
        persisted = json.loads(self.model.state_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted, self.model.state)

    def test_incident_requires_two_people_and_monotonic_epoch(self) -> None:
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "distinct people"):
            self.model.declare_incident(
                "INC-LOCAL-TEST-0008", "operator-a", "operator-a", rehearsal.INITIAL_EPOCH + 1
            )
        for invalid_epoch in (
            True,
            rehearsal.INITIAL_EPOCH,
            rehearsal.INITIAL_EPOCH + 2,
        ):
            with self.subTest(invalid_epoch=invalid_epoch):
                with self.assertRaisesRegex(rehearsal.RehearsalRejected, "current epoch plus one"):
                    self.model.declare_incident(
                        "INC-LOCAL-TEST-0008", "operator-a", "operator-b", invalid_epoch
                    )
        self.authorize()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "cannot be replaced"):
            self.authorize()

    def test_promotion_requires_incident_and_two_independent_fences(self) -> None:
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "incident evidence"):
            self.model.promote_database()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "authorized incident"):
            self.model.record_fence("provider-egress-block", "network-control", "observer-a")
        self.authorize()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "two independent fences"):
            self.model.promote_database()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "unverified"):
            self.model.record_fence(
                "provider-egress-block", "network-control", "observer-a", verified=False
            )
        self.model.record_fence("provider-egress-block", "network-control", "observer-a")
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "independent mechanisms"):
            self.model.record_fence("provider-egress-block", "cluster-control", "observer-b")
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "independent control domains"):
            self.model.record_fence("worker-namespace-stop", "network-control", "observer-b")
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "two independent fences"):
            self.model.promote_database()
        self.model.record_fence("worker-namespace-stop", "cluster-control", "observer-b")
        self.model.promote_database()
        self.assertEqual(self.model.state["deployment_epoch"], rehearsal.INITIAL_EPOCH + 1)
        self.assertEqual(self.model.state["active_site"], rehearsal.STANDBY_SITE)
        self.assertTrue(self.model.state["sites"][rehearsal.PRIMARY_SITE]["fenced"])

    def test_only_current_primary_can_emit_side_effects(self) -> None:
        self.model.emit_external_effect(rehearsal.PRIMARY_SITE, "initial-primary-effect")
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "active primary epoch"):
            self.model.emit_external_effect(rehearsal.STANDBY_SITE, "standby-effect")
        self.promote()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "active primary epoch"):
            self.model.emit_external_effect(rehearsal.STANDBY_SITE, "pre-canary-effect")
        self.model.activate_stage("api", "operator-a", "operator-b")
        self.model.activate_stage("provider-canary", "operator-a", "operator-b")
        self.model.emit_external_effect(rehearsal.STANDBY_SITE, "promoted-primary-effect")
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "active primary epoch"):
            self.model.emit_external_effect(rehearsal.PRIMARY_SITE, "old-primary-effect")
        self.assertEqual(
            self.model.state["external_effect_ids"],
            ["initial-primary-effect", "promoted-primary-effect"],
        )

    def test_activation_is_strictly_ordered_and_two_person(self) -> None:
        self.promote()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "exactly one"):
            self.model.activate_stage("provider", "operator-a", "operator-b")
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "distinct people"):
            self.model.activate_stage("api", "operator-a", "operator-a")
        for stage in ("api", "provider-canary", "provider", "async"):
            self.model.activate_stage(stage, "operator-a", "operator-b")
        self.assertEqual(self.model.state["stage_history"], list(rehearsal.STAGES))
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "exactly one"):
            self.model.activate_stage("async", "operator-a", "operator-b")

    def test_outbox_replay_is_reconciled_and_deduplicated(self) -> None:
        self.promote()
        with self.assertRaisesRegex(rehearsal.RehearsalRejected, "async primary"):
            self.model.reconcile_outbox()
        for stage in ("api", "provider-canary", "provider", "async"):
            self.model.activate_stage(stage, "operator-a", "operator-b")
        first = self.model.reconcile_outbox()
        second = self.model.reconcile_outbox()
        self.assertEqual(
            first,
            {"new_publications": 2, "new_applications": 2, "deduplicated": 1},
        )
        self.assertEqual(
            second,
            {"new_publications": 0, "new_applications": 0, "deduplicated": 3},
        )
        self.assertEqual(self.model.state["broker_event_ids"], ["event-001", "event-002", "event-003"])
        self.assertEqual(self.model.state["applied_effect_ids"], ["event-001", "event-002", "event-003"])
        self.assertTrue(all(item["reconciled"] for item in self.model.state["outbox"]))

    def test_old_primary_cannot_be_opened_as_direct_failback(self) -> None:
        self.activate_async()
        with self.assertRaisesRegex(
            rehearsal.RehearsalRejected,
            "rebuild, reverse replication, fresh fencing, incident authorization and staged activation",
        ):
            self.model.open_old_primary_directly()
        old_primary = self.model.state["sites"][rehearsal.PRIMARY_SITE]
        self.assertEqual(old_primary["role"], "warm_standby")
        self.assertTrue(old_primary["fenced"])
        self.assertFalse(old_primary["side_effects_enabled"])

    def test_integrated_rehearsal_proves_every_local_invariant(self) -> None:
        result = rehearsal.run_rehearsal(self.work_dir)
        self.assertEqual(result["final_epoch"], rehearsal.INITIAL_EPOCH + 1)
        self.assertTrue(all(result["checks"].values()))
        self.assertFalse(result["production_mutation_attempted"])


if __name__ == "__main__":
    unittest.main()
