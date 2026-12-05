from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

import jsonschema
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import phase8_validate_deployment as deployment  # noqa: E402


class DeploymentPackageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="phase8-site-values-test-")
        self.root = Path(self.temporary.name)
        defaults = deployment.load_yaml(deployment.CHART / "values.yaml")
        self.values = deployment.production_fixture(defaults)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_values(self, name: str = "site-values.yaml", values: dict | None = None) -> Path:
        path = self.root / name
        path.write_text(yaml.safe_dump(self.values if values is None else values, sort_keys=True), encoding="utf-8")
        return path

    def test_static_chart_security_and_runtime_contracts(self) -> None:
        deployment.validate_value_models()
        deployment.validate_templates()
        deployment.validate_baseline_and_contract()
        deployment.validate_observability_assets()

    def test_packaged_component_contract_has_exact_optional_field_parity(self) -> None:
        defaults = deployment.load_yaml(deployment.CHART / "values.yaml")
        deployment.validate_packaged_component_contract(defaults)

        missing_payload_capability = copy.deepcopy(defaults)
        missing_payload_capability["components"]["message-api"].pop(
            "providerPayloadKey"
        )
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "message-api.*differs",
        ):
            deployment.validate_packaged_component_contract(
                missing_payload_capability
            )

        invented_payload_capability = copy.deepcopy(defaults)
        invented_payload_capability["components"]["control-api"][
            "providerPayloadKey"
        ] = True
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "control-api.*differs",
        ):
            deployment.validate_packaged_component_contract(
                invented_payload_capability
            )

    def test_metric_inventory_rejects_go_source_mismatch(self) -> None:
        inventory = copy.deepcopy(deployment.load_yaml(deployment.METRIC_PRODUCER_INVENTORY))
        inventory["metrics"][0]["source"] = "internal/platform/telemetry/not-the-producer.go"
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "producer kind/source does not match",
        ):
            deployment.validate_metric_producer_inventory(inventory, ROOT)

    def test_active_alert_rejects_an_uninventoried_metric(self) -> None:
        alerts = [
            {
                "alert": "SMSPlatformUnsupportedTestSignal",
                "expr": "sms_unsupported_test_signal_total > 0",
                "labels": {"severity": "P2", "owner": "test"},
            }
        ]
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "missing-source inventory mismatch",
        ):
            deployment.validate_alert_metric_sources(
                alerts,
                {"sms_known_test_signal_total"},
                active=True,
                missing_source_by_rule={},
            )

    def test_source_less_assets_are_non_operational_and_block_production(self) -> None:
        planned_dashboard = {
            "panels": [
                {"targets": [{"expr": "sms_unsupported_test_signal_total > 0"}]},
                {"targets": [{"expr": "sms_another_unsupported_signal > 0"}]},
            ]
        }
        deployment.validate_dashboard_query_sources(
            "planned-test.json",
            planned_dashboard,
            {"sms_known_test_signal_total"},
            operational=False,
        )
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "without an inventoried Go producer",
        ):
            deployment.validate_dashboard_query_sources(
                "planned-test.json",
                planned_dashboard,
                {"sms_known_test_signal_total"},
                operational=True,
            )

        loaded_rule = {
            "alert": "SMSPlatformPlannedTestSignal",
            "expr": "sms_unsupported_test_signal_total > 0",
            "labels": {
                "severity": "P2",
                "owner": "test",
                "status": deployment.PLANNED_NON_OPERATIONAL_TAG,
            },
        }
        classified = deployment.validate_alert_metric_sources(
            [loaded_rule],
            {"sms_known_test_signal_total"},
            active=True,
            missing_source_by_rule={
                "SMSPlatformPlannedTestSignal": {"sms_unsupported_test_signal_total"}
            },
        )
        self.assertEqual(classified, {"SMSPlatformPlannedTestSignal"})
        deployment.validate_production_observability(classified, production_ready=False)
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "production readiness is blocked",
        ):
            deployment.validate_production_observability(classified, production_ready=True)

    def test_production_preflight_rejects_loaded_non_operational_alerts(self) -> None:
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "production readiness is blocked by loaded non-operational alerts",
        ):
            deployment.validate_observability_assets(production_ready=True)

    def test_exact_primary_site_values_are_validated(self) -> None:
        deployment.validate_site_file(str(self.write_values()), "primary")
        mutated = copy.deepcopy(self.values)
        mutated["global"]["externalSideEffectsEnabled"] = True
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "authoritative primary field global.externalSideEffectsEnabled",
        ):
            deployment.validate_site_file(
                str(self.write_values(values=mutated)),
                "primary",
            )

    def test_helm_images_match_the_exact_release_inventory(self) -> None:
        release_schema = json.loads(
            (ROOT / "deploy/release/release-evidence-input.schema.json").read_text(encoding="utf-8")
        )
        release_images = set(
            release_schema["properties"]["images"]["items"]["properties"]["name"]["enum"]
        )
        self.assertEqual(
            deployment.PRODUCTION_IMAGES,
            {
                "control-api",
                "integration-gateway",
                "media-gateway",
                "message-api",
                "pipeline-worker",
                "provider-gateway",
                "smpp-server",
                "web",
            },
        )
        self.assertEqual(set(self.values["images"]), deployment.PRODUCTION_IMAGES)
        self.assertEqual(release_images, deployment.PRODUCTION_IMAGES)
        self.assertEqual(
            release_schema["properties"]["images"]["minItems"],
            len(deployment.PRODUCTION_IMAGES),
        )
        self.assertEqual(
            release_schema["properties"]["images"]["maxItems"],
            len(deployment.PRODUCTION_IMAGES),
        )

    def test_site_values_reject_cross_image_repository_and_digest_aliases(self) -> None:
        for field in ("repository", "digest"):
            with self.subTest(field=field):
                mutated = copy.deepcopy(self.values)
                mutated["images"]["media-gateway"][field] = mutated["images"]["control-api"][field]
                with self.assertRaisesRegex(
                    deployment.DeploymentValidationError,
                    "exact logical image name|reused across production images",
                ):
                    deployment.validate_site_file(
                        str(self.write_values(values=mutated)),
                        "primary",
                    )

    def test_fixture_uses_exact_unique_per_workload_runtime_secrets(self) -> None:
        refs = {
            name: self.values["components"][name]["runtimeSecretRef"]["name"]
            for name in deployment.COMPONENT_RUNTIME_SECRET_NAMES
        }
        self.assertEqual(refs, deployment.COMPONENT_RUNTIME_SECRET_NAMES)
        self.assertEqual(len(set(refs.values())), len(refs))
        self.assertFalse(self.values["components"]["web"]["runtimeSecretRef"]["name"])
        webhook_signing_secret = self.values["webhookSigningSecretRef"]["name"]
        self.assertEqual(webhook_signing_secret, "external-webhook-signing-keys")
        self.assertNotIn(webhook_signing_secret, refs.values())
        self.assertNotEqual(
            webhook_signing_secret,
            self.values["providerCredentialsSecretRef"]["name"],
        )

    def test_database_roles_are_independent_and_grounded_in_runtime(self) -> None:
        expected = {
            "control-api": "svc_control_api",
            "message-api": "svc_ingest",
            "web": None,
            "provider-canary": "svc_routing",
            "provider-gateway": "svc_routing",
            "smpp-server": "svc_ingest",
            "integration-gateway": None,
            "media-gateway": "svc_media_gateway",
            "pipeline-outbox": "svc_routing",
            "pipeline-compliance": "svc_compliance",
            "pipeline-quote": "svc_routing",
            "pipeline-routing": "svc_routing",
            "pipeline-archive": "svc_archive",
            "pipeline-scheduler": "svc_scheduler",
            "pipeline-webhook": "svc_routing",
            "pipeline-finance": "svc_billing",
            "pipeline-reporting": "svc_archive",
        }
        self.assertEqual(deployment.COMPONENT_DATABASE_ROLES, expected)
        self.assertEqual(deployment.expected_runtime_secret_name("pipeline-scheduler"), "runtime-svc-scheduler-pipeline-scheduler")
        self.assertEqual(deployment.expected_runtime_secret_name("integration-gateway"), "runtime-integration-gateway")
        self.assertEqual(
            deployment.expected_runtime_secret_name("media-gateway"),
            "runtime-svc-media-gateway-media-gateway",
        )
        deployment.validate_application_database_role_contract()

    def test_media_gateway_primary_inventory_is_secret_unique_and_zero_replica(self) -> None:
        component = self.values["components"]["media-gateway"]
        self.assertEqual(component["image"], "media-gateway")
        self.assertEqual(component["port"], 8087)
        self.assertEqual(component["replicas"], 0)
        self.assertEqual(
            component["dependencies"],
            ["database", "redpanda", "otel", "epochAuthority", "allowedGateway"],
        )
        self.assertEqual(
            component["runtimeSecretRef"]["name"],
            "runtime-svc-media-gateway-media-gateway",
        )

        scaled = copy.deepcopy(self.values)
        scaled["components"]["media-gateway"]["replicas"] = 1
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "media-gateway replicas must remain zero",
        ):
            deployment.validate_site_file(
                str(self.write_values(values=scaled)),
                "primary",
            )


    def test_schema_rejects_removed_shared_runtime_secret_field(self) -> None:
        schema = json.loads((deployment.CHART / "values.schema.json").read_text(encoding="utf-8"))
        self.values["runtimeSecretsSecretRef"] = {"name": "legacy-shared-runtime"}
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(schema).validate(self.values)

    def test_primary_rejects_missing_enabled_backend_runtime_secret(self) -> None:
        self.values["components"]["message-api"]["runtimeSecretRef"]["name"] = ""
        with self.assertRaisesRegex(deployment.DeploymentValidationError, "message-api"):
            deployment.validate_site_file(str(self.write_values()), "primary")

    def test_primary_rejects_reused_backend_runtime_secret(self) -> None:
        self.values["components"]["message-api"]["runtimeSecretRef"]["name"] = (
            self.values["components"]["control-api"]["runtimeSecretRef"]["name"]
        )
        with self.assertRaisesRegex(deployment.DeploymentValidationError, "unique"):
            deployment.validate_site_file(str(self.write_values()), "primary")

    def test_primary_rejects_reused_webhook_signing_secret(self) -> None:
        self.values["webhookSigningSecretRef"]["name"] = self.values["components"][
            "pipeline-webhook"
        ]["runtimeSecretRef"]["name"]
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "distinct from workload runtime",
        ):
            deployment.validate_site_file(str(self.write_values()), "primary")

        self.values["webhookSigningSecretRef"]["name"] = self.values[
            "providerCredentialsSecretRef"
        ]["name"]
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "distinct from provider",
        ):
            deployment.validate_site_file(str(self.write_values()), "primary")

    def test_schema_rejects_an_executable_absent_from_the_service_image(self) -> None:
        schema = json.loads((deployment.CHART / "values.schema.json").read_text(encoding="utf-8"))
        self.values["components"]["control-api"]["command"] = ["/app/not-in-image"]
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(schema).validate(self.values)


    def test_dr_overlay_keeps_only_the_bounded_passive_application_plane(self) -> None:
        self.values["global"]["environment"] = "production-dr"
        self.values["global"]["siteRole"] = "warm_standby"
        self.values["global"]["siteID"] = "production-dr"
        self.values["standbyDatabaseSecretRef"]["name"] = (
            deployment.WARM_STANDBY_DATABASE_SECRET_NAME
        )
        deployment.validate_site_file(str(self.write_values()), "dr")

        merged = deployment.recursive_merge(
            self.values,
            deployment.load_yaml(deployment.CHART / "values-dr.yaml"),
        )
        self.assertEqual(merged["warmStandby"], deployment.WARM_STANDBY_REPLICAS)
        self.assertTrue(merged["webRuntimeConfigMapRef"]["name"])
        self.assertEqual(
            merged["standbyDatabaseSecretRef"],
            {
                "name": deployment.WARM_STANDBY_DATABASE_SECRET_NAME,
                "key": deployment.WARM_STANDBY_DATABASE_SECRET_KEY,
            },
        )
        self.assertTrue(all(component["replicas"] == 0 for component in merged["components"].values()))
        self.assertTrue(all(not component["runtimeSecretRef"]["name"] for component in merged["components"].values()))
        self.assertTrue(merged["global"]["globalKillSwitch"])
        self.assertTrue(merged["global"]["providerKillSwitch"])

    def test_dr_rejects_missing_reused_or_wrong_key_standby_database_secret(self) -> None:
        self.values["global"]["environment"] = "production-dr"
        self.values["global"]["siteRole"] = "warm_standby"
        self.values["global"]["siteID"] = "production-dr"

        with self.assertRaises((jsonschema.ValidationError, deployment.DeploymentValidationError)):
            deployment.validate_site_file(str(self.write_values()), "dr")

        for reused_name in (
            self.values["network"]["externalDependencies"]["database"]["secretRef"]["name"],
            self.values["network"]["externalDependencies"]["otel"]["secretRef"]["name"],
        ):
            with self.subTest(reused_name=reused_name):
                self.values["standbyDatabaseSecretRef"]["name"] = reused_name
                with self.assertRaisesRegex(
                    deployment.DeploymentValidationError,
                    "distinct from dependency Secrets",
                ):
                    deployment.validate_site_file(str(self.write_values()), "dr")

        self.values["standbyDatabaseSecretRef"]["name"] = (
            deployment.WARM_STANDBY_DATABASE_SECRET_NAME
        )
        self.values["standbyDatabaseSecretRef"]["key"] = "DATABASE_URL"
        with self.assertRaises(jsonschema.ValidationError):
            deployment.validate_site_file(str(self.write_values()), "dr")

    def test_schema_rejects_warm_standby_replica_allowlist_drift(self) -> None:
        schema = json.loads((deployment.CHART / "values.schema.json").read_text(encoding="utf-8"))
        merged = deployment.recursive_merge(
            self.values,
            deployment.load_yaml(deployment.CHART / "values-dr.yaml"),
        )
        merged["warmStandby"]["providerGatewayReplicas"] = 0
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(schema).validate(merged)

    def test_dr_rejects_every_immutable_warm_component_contract_mutation(self) -> None:
        schema = json.loads((deployment.CHART / "values.schema.json").read_text(encoding="utf-8"))
        dr_overlay = deployment.load_yaml(deployment.CHART / "values-dr.yaml")
        mutations = {
            "web": {
                "enabled": False,
                "image": "provider-gateway",
                "command": ["/app/service"],
                "args": [],
                "mode": "report",
                "activationStage": "provider",
                "port": 8084,
                "publicIngress": False,
                "sideEffect": True,
                "providerCredentials": True,
                "providerPayloadKey": True,
                "dependencies": ["database", "otel"],
            },
            "provider-gateway": {
                "enabled": False,
                "image": "web",
                "command": ["/usr/sbin/nginx"],
                "args": ["--unsafe"],
                "mode": "outbox",
                "activationStage": "api",
                "port": 8080,
                "publicIngress": True,
                "sideEffect": False,
                "providerCredentials": False,
                "providerPayloadKey": True,
                "dependencies": ["database", "otel"],
            },
        }
        for component_name, component_mutations in mutations.items():
            for field, value in component_mutations.items():
                with self.subTest(component=component_name, field=field):
                    site_values = copy.deepcopy(self.values)
                    site_values["components"][component_name][field] = value
                    with self.assertRaisesRegex(
                        deployment.DeploymentValidationError,
                        rf"{component_name}.*{field}",
                    ):
                        deployment.validate_site_file(
                            str(self.write_values(values=site_values)),
                            "dr",
                        )

                    merged = deployment.recursive_merge(site_values, dr_overlay)
                    with self.assertRaises(jsonschema.ValidationError):
                        jsonschema.Draft202012Validator(schema).validate(merged)

        primary_remap = copy.deepcopy(self.values)
        primary_remap["components"]["provider-gateway"]["image"] = "web"
        with self.assertRaisesRegex(
            deployment.DeploymentValidationError,
            "provider-gateway.*image",
        ):
            deployment.validate_site_file(
                str(self.write_values(values=primary_remap)),
                "primary",
            )
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(schema).validate(primary_remap)

    def test_dr_rejects_reused_database_and_otel_secret(self) -> None:
        self.values["global"]["environment"] = "production-dr"
        self.values["global"]["siteRole"] = "warm_standby"
        self.values["global"]["siteID"] = "production-dr"
        self.values["standbyDatabaseSecretRef"]["name"] = (
            deployment.WARM_STANDBY_DATABASE_SECRET_NAME
        )
        self.values["network"]["externalDependencies"]["otel"]["secretRef"]["name"] = self.values[
            "network"
        ]["externalDependencies"]["database"]["secretRef"]["name"]
        with self.assertRaisesRegex(deployment.DeploymentValidationError, "must be distinct"):
            deployment.validate_site_file(str(self.write_values()), "dr")

    def test_dr_dependency_contract_is_exact_narrow_and_private(self) -> None:
        self.values["global"]["environment"] = "production-dr"
        self.values["global"]["siteRole"] = "warm_standby"
        self.values["global"]["siteID"] = "production-dr"
        self.values["standbyDatabaseSecretRef"]["name"] = (
            deployment.WARM_STANDBY_DATABASE_SECRET_NAME
        )
        schema = json.loads((deployment.CHART / "values.schema.json").read_text(encoding="utf-8"))
        dr_overlay = deployment.load_yaml(deployment.CHART / "values-dr.yaml")
        attacks = (
            ("database", "cidrs", ["203.0.113.0/28"], "narrow private"),
            ("database", "cidrs", ["10.0.0.0/8"], "narrow private"),
            ("otel", "cidrs", ["fc00::/7"], "narrow private"),
            ("database", "ports", [443], "ports must be exactly"),
            ("otel", "ports", [2775], "ports must be exactly"),
            ("database", "secretKey", "REDPANDA_BROKERS", "Secret key must be"),
            ("otel", "secretKey", "PROVIDER_CREDENTIAL_REF", "Secret key must be"),
            (
                "database",
                "cidrs",
                [f"10.250.0.{offset}/28" for offset in range(0, 256, 16)],
                "at most 4",
            ),
        )
        for dependency_name, field, value, expected_error in attacks:
            with self.subTest(dependency=dependency_name, field=field):
                mutated = copy.deepcopy(self.values)
                dependency = mutated["network"]["externalDependencies"][dependency_name]
                if field == "secretKey":
                    dependency["secretRef"]["key"] = value
                else:
                    dependency[field] = value
                merged = deployment.recursive_merge(mutated, dr_overlay)
                with self.assertRaisesRegex(
                    deployment.DeploymentValidationError,
                    expected_error,
                ):
                    deployment.validate_warm_standby_dependency_contracts(merged)
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.Draft202012Validator(schema).validate(merged)

        accepted = copy.deepcopy(self.values)
        accepted["network"]["externalDependencies"]["database"]["cidrs"] = ["10.208.1.0/28"]
        accepted["network"]["externalDependencies"]["otel"]["cidrs"] = ["fc00::/120"]
        deployment.validate_site_file(
            str(self.write_values(values=accepted)),
            "dr",
        )

    def test_broad_dependency_cidr_is_rejected(self) -> None:
        self.values["network"]["externalDependencies"]["database"]["cidrs"] = ["0.0.0.0/0"]
        with self.assertRaisesRegex(deployment.DeploymentValidationError, "allow-all CIDR"):
            deployment.validate_site_file(str(self.write_values()), "primary")

    def test_noncanonical_dependency_cidr_is_rejected(self) -> None:
        self.values["network"]["externalDependencies"]["database"]["cidrs"] = ["10.10.10.3/24"]
        with self.assertRaisesRegex(deployment.DeploymentValidationError, "invalid canonical CIDR"):
            deployment.validate_site_file(str(self.write_values()), "primary")

    def test_site_values_symlink_is_rejected(self) -> None:
        real = self.write_values("real.yaml")
        link = self.root / "link.yaml"
        link.symlink_to(real.name)
        with self.assertRaisesRegex(deployment.DeploymentValidationError, "symlink"):
            deployment.validate_site_file(str(link), "primary")


if __name__ == "__main__":
    unittest.main()
