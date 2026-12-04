from __future__ import annotations

import json
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
PROFILE_PATH = ROOT / "tests" / "phase8-load-profiles.json"
TEMPLATE_PATH = ROOT / "docs" / "evidence" / "phase-8-load-acceptance-template.md"


class Phase8LoadProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))

    def test_rate_contract_and_credential_boundary_are_locked(self) -> None:
        self.assertEqual(self.document["schema_version"], 2)
        self.assertEqual(
            self.document["rate_unit"], "accepted_segments_per_second"
        )
        contract = self.document["request_contract"]
        self.assertEqual(contract["endpoint"], "POST /v1/messages")
        self.assertEqual(contract["max_recipients_per_request"], 1000)
        self.assertIn("mode-0600 file", contract["credential_source"])
        self.assertIn("never a CLI argument", contract["credential_source"])
        self.assertIn("retries reuse the exact key and body", contract["idempotency"])

    def test_driver_is_fail_closed_for_remote_plan_and_missing_lanes(self) -> None:
        driver = self.document["driver_contract"]
        self.assertEqual(driver["default_profile"], "preflight")
        self.assertEqual(
            driver["default_endpoint"],
            "http://api.sms.localhost:8080/v1/messages",
        )
        self.assertEqual(
            driver["remote_authorization"],
            "I_AUTHORIZE_PHASE8_SYNTHETIC_LOAD_TO_THIS_REMOTE_HTTPS_ENDPOINT",
        )
        self.assertEqual(
            driver["plan_authorization"],
            "I_AUTHORIZE_THE_FULL_PHASE8_PLAN_FOR_THIS_IMMUTABLE_RELEASE",
        )
        self.assertEqual(
            set(driver["plan_identity_fields"]),
            {
                "source_revision",
                "migration_release_sha256",
                "image_set_sha256",
                "deployment_manifest_sha256",
                "environment_manifest_sha256",
                "driver_source_sha256",
            },
        )
        lanes = driver["authoritative_lanes"]
        self.assertEqual(lanes["commercial"]["server_workflow"], "general")
        self.assertEqual(lanes["commercial"]["authoritative_class"], "commercial")
        self.assertIs(lanes["commercial"]["implemented"], True)
        self.assertIs(lanes["transactional"]["implemented"], False)
        self.assertIs(lanes["otp"]["implemented"], False)
        self.assertEqual(
            self.document["profiles"]["preflight"]["required_lanes"],
            ["commercial"],
        )
        self.assertEqual(
            self.document["profiles"]["plan"]["required_lanes"],
            ["commercial", "transactional", "otp"],
        )
        self.assertIn("impossible", driver["full_pass_policy"])
        self.assertEqual(
            set(driver["retryable_conditions"]),
            {"network_error", "http_429", "http_503"},
        )
        self.assertEqual(
            set(driver["evidence_forbidden_fields"]),
            {"credential", "token", "password", "message_body", "msisdn", "provider_payload"},
        )

    def test_plan_uses_strict_section_19_5_durations_and_rates(self) -> None:
        phases = self.document["profiles"]["plan"]["phases"]
        self.assertTrue(self.document["profiles"]["plan"]["acceptance_evidence"])
        self.assertEqual([phase["name"] for phase in phases], ["warmup", "sustained", "peak"])
        self.assertEqual(
            [(phase["duration_seconds"], phase["target_segments_per_second"]) for phase in phases],
            [(900, 3000), (7200, 3000), (600, 8000)],
        )
        self.assertEqual(phases[0]["ramp_from_segments_per_second"], 300)
        self.assertIs(phases[1]["n_plus_one_required"], True)
        self.assertIs(phases[2]["controlled_backpressure_allowed"], True)
        self.assertIs(phases[2]["recovery_measurement_required"], True)

    def test_preflight_can_never_be_acceptance_evidence(self) -> None:
        preflight = self.document["profiles"]["preflight"]
        self.assertIs(preflight["acceptance_evidence"], False)
        self.assertLess(preflight["phases"][0]["duration_seconds"], 900)
        self.assertLess(
            preflight["phases"][0]["target_segments_per_second"], 3000
        )

    def test_traffic_and_companion_scenarios_match_plan(self) -> None:
        classes = self.document["traffic_mix"]["message_class_percent"]
        self.assertEqual(classes, {"commercial": 60, "transactional": 30, "otp": 10})
        self.assertEqual(sum(classes.values()), 100)
        self.assertEqual(
            set(self.document["traffic_mix"]["payload_variants"]),
            {"gsm7_single", "gsm7_multipart", "ucs2_single", "ucs2_multipart"},
        )
        companion = self.document["companion_scenarios"]
        self.assertEqual(companion["campaign_recipient_expansion_minimum"], 1_000_000)
        self.assertEqual(companion["webhook_timeout_percent"], 10)
        self.assertEqual(
            companion["dlr_burst_rate"], "at_least_current_submit_segment_rate"
        )
        self.assertEqual(
            set(companion["control_plane_load"]),
            {"report_query", "export_enqueue_and_poll", "platform_admin_query"},
        )
        self.assertEqual(
            set(companion["post_run_invariants"]),
            {
                "accepted_message_loss_equals_zero",
                "business_duplicate_count_equals_zero",
                "negative_wallet_count_equals_zero",
                "ledger_difference_count_equals_zero",
                "provider_pacing_within_route_limit",
                "peak_recovery_queue_drains_within_recorded_capacity_window",
                "no_disk_connection_or_partition_saturation",
            },
        )

    def test_evidence_template_cannot_look_like_a_completed_run(self) -> None:
        template = TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn("**Evidence state:** `NOT_RUN`", template)
        self.assertIn("not proof that T39–T41 passed", template)
        self.assertIn("HTTP response", template)
        self.assertIn("counts alone cannot prove these invariants", template)
        self.assertIn("always contains `acceptance_pass=false`", template)
        self.assertIn("60/30/10 mixed plan must", template)
        self.assertIn("remain `NOT_RUN`", template)
        self.assertGreaterEqual(template.count("`NOT_RUN`"), 20)
        self.assertNotIn("Overall result: `PASS`", template)


if __name__ == "__main__":
    unittest.main()
