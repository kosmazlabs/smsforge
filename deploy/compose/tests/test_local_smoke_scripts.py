from __future__ import annotations

import os
import re
import stat
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
IDENTITIES = ROOT / "deploy/compose/bin/smoke-local-identities.sh"
WEBHOOK = ROOT / "deploy/compose/bin/smoke-local-webhook.sh"
MESSAGE = ROOT / "deploy/compose/bin/smoke-local-message-flow.sh"
RECONCILIATION = ROOT / "deploy/compose/bin/smoke-local-provider-reconciliation.sh"
RECONCILIATION_FIXTURE = ROOT / "deploy/compose/fixtures/provider-reconciliation-smoke.sql"
IMPORT_SECURITY = ROOT / "deploy/compose/bin/smoke-local-import-security.sh"
IMPORT_SECURITY_DOCKERFILE = ROOT / "deploy/compose/Dockerfile.import-security-smoke"
IMPORT_SECURITY_GO_TEST = (
    ROOT / "internal/controlapi/runtime/import_security_smoke_test.go"
)
COMPOSE = ROOT / "deploy/compose/compose.yaml"
ENV_EXAMPLE = ROOT / "deploy/compose/.env.example"
BOOTSTRAP = ROOT / "deploy/compose/bin/bootstrap.sh"
SECRET_SCANNER = ROOT / "deploy/compose/bin/scan-default-secrets.sh"
RUNTIME_ROLE_PROVISIONER = ROOT / "deploy/compose/bin/provision-runtime-roles.sh"
VERIFY_CONFIG = ROOT / "deploy/compose/bin/verify-config.sh"
COMPOSE_TEST = ROOT / "deploy/compose/compose.test.yaml"
AUTH_PROVISIONER = ROOT / "deploy/compose/bin/provision-local-auth-users.js"
POSTGRES_TEST_DOCKERFILE = ROOT / "deploy/compose/Dockerfile.postgres-test"
POSTGRES_TEST_ENTRYPOINT = ROOT / "deploy/compose/bin/postgres-test-entrypoint.sh"
REPORT = ROOT / "deploy/compose/bin/smoke-local-report.sh"
ARCHIVE = ROOT / "deploy/compose/bin/smoke-local-archive.sh"
CAMPAIGN = ROOT / "deploy/compose/bin/smoke-local-campaign-flow.sh"
TENANT = "40000000-0000-4000-8000-00000000000a"

INGEST_AUTH_VERIFY_SIGNATURES = {
    "iam.control_auth_session_state_v1(uuid,uuid,timestamptz)",
    "iam.control_bff_session_find_v2(bytea)",
    "iam.control_api_key_find_v2(text)",
    "iam.control_api_key_mark_last_used_v2(uuid,timestamptz,inet)",
    "iam.control_resolve_active_membership_v2(uuid,uuid,timestamptz)",
}


def source(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class LocalSmokeScriptTests(unittest.TestCase):
    def test_scripts_are_executable_and_parse_as_bash(self) -> None:
        for script in (
            IDENTITIES,
            WEBHOOK,
            MESSAGE,
            RECONCILIATION,
            IMPORT_SECURITY,
            REPORT,
            ARCHIVE,
            CAMPAIGN,
        ):
            with self.subTest(script=script.name):
                mode = script.stat().st_mode
                self.assertTrue(mode & 0o100, f"{script.name} is not owner-executable")
                self.assertFalse(mode & 0o022, f"{script.name} is group/world writable")
                result = subprocess.run(
                    ["bash", "-n", os.fspath(script)],
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_runtime_login_secret_and_role_inventory_is_exact(self) -> None:
        inventory = (
            (
                "RUNTIME_CONTROL_API_PASSWORD",
                "runtime_control_api_password",
                "sms_local_control_api",
                "svc_control_api",
            ),
            (
                "RUNTIME_INGEST_PASSWORD",
                "runtime_ingest_password",
                "sms_local_ingest",
                "svc_ingest",
            ),
            (
                "RUNTIME_COMPLIANCE_PASSWORD",
                "runtime_compliance_password",
                "sms_local_compliance",
                "svc_compliance",
            ),
            (
                "RUNTIME_BILLING_PASSWORD",
                "runtime_billing_password",
                "sms_local_billing",
                "svc_billing",
            ),
            (
                "RUNTIME_ROUTING_PASSWORD",
                "runtime_routing_password",
                "sms_local_routing",
                "svc_routing",
            ),
            (
                "RUNTIME_SCHEDULER_PASSWORD",
                "runtime_scheduler_password",
                "sms_local_scheduler",
                "svc_scheduler",
            ),
            (
                "RUNTIME_DLR_PASSWORD",
                "runtime_dlr_password",
                "sms_local_dlr",
                "svc_dlr",
            ),
            (
                "RUNTIME_ARCHIVE_PASSWORD",
                "runtime_archive_password",
                "sms_local_archive",
                "svc_archive",
            ),
            (
                "RUNTIME_AUDIT_WRITER_PASSWORD",
                "runtime_audit_writer_password",
                "sms_local_audit_writer",
                "svc_audit_writer",
            ),
            (
                "RUNTIME_MEDIA_GATEWAY_PASSWORD",
                "runtime_media_gateway_password",
                "sms_local_media_gateway",
                "svc_media_gateway",
            ),
            (
                "RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD",
                "runtime_media_object_gateway_password",
                "sms_local_media_object_gateway",
                "svc_media_object_gateway",
            ),
            (
                "RUNTIME_STANDBY_READINESS_PASSWORD",
                "runtime_standby_readiness_password",
                "sms_local_standby_readiness",
                "svc_standby_readiness",
            ),
        )
        env_example = source(ENV_EXAMPLE)
        bootstrap = source(BOOTSTRAP)
        scanner = source(SECRET_SCANNER)
        compose = source(COMPOSE)
        provisioner = source(RUNTIME_ROLE_PROVISIONER)
        verifier = source(VERIFY_CONFIG)

        for secret_name, local_name, login_name, group_name in inventory:
            with self.subTest(secret=secret_name):
                self.assertIn(f"{secret_name}=<generated-by-bootstrap>", env_example)
                self.assertIn(f"{local_name}=$(random_hex 24)", bootstrap)
                self.assertIn(f"{secret_name}=${local_name}", bootstrap)
                self.assertIn(f"ensure_runtime_secret {secret_name}", bootstrap)
                self.assertGreaterEqual(scanner.count(secret_name), 2)
                self.assertIn(f"{secret_name}: ${{{secret_name}}}", compose)
                self.assertIn(
                    f': "${{{secret_name}:?{secret_name} is required}}"',
                    provisioner,
                )
                self.assertIn(
                    f'validate_secret {secret_name} "${secret_name}"', provisioner
                )

        insert_rows = set(
            re.findall(
                r"\('([^']+)', '\$(RUNTIME_[A-Z_]+)', '(svc_[^']+)'\)",
                provisioner,
            )
        )
        self.assertEqual(
            insert_rows,
            {(login, secret, group) for secret, _, login, group in inventory},
        )
        verification_rows = set(
            re.findall(r"\('([^']+)', '(svc_[^']+)'\)", provisioner)
        )
        self.assertEqual(
            verification_rows,
            {(login, group) for _, _, login, group in inventory},
        )
        self.assertIn(
            "'GRANT %I TO %I WITH ADMIN FALSE, INHERIT TRUE, SET TRUE'",
            provisioner,
        )
        self.assertIn("AND NOT membership.admin_option", provisioner)
        self.assertIn("AND membership.inherit_option", provisioner)
        self.assertIn("AND membership.set_option", provisioner)
        self.assertIn(
            "SELECT count(*)\n       FROM pg_auth_members AS membership\n"
            "       WHERE membership.member = member.oid",
            provisioner,
        )
        self.assertIn(
            "RUNTIME_MEDIA_GATEWAY_PASSWORD: ${RUNTIME_MEDIA_GATEWAY_PASSWORD}",
            verifier,
        )
        self.assertIn(
            r"('sms_local_media_gateway', '\$RUNTIME_MEDIA_GATEWAY_PASSWORD', "
            "'svc_media_gateway')",
            verifier,
        )
        self.assertIn("('sms_local_media_gateway', 'svc_media_gateway')", verifier)
        self.assertIn(
            "RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD: "
            "${RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD}",
            verifier,
        )
        self.assertIn(
            r"('sms_local_media_object_gateway', "
            r"'\$RUNTIME_MEDIA_OBJECT_GATEWAY_PASSWORD', "
            "'svc_media_object_gateway')",
            verifier,
        )
        self.assertIn(
            "('sms_local_media_object_gateway', 'svc_media_object_gateway')",
            verifier,
        )
        self.assertIn(
            "RUNTIME_STANDBY_READINESS_PASSWORD: "
            "${RUNTIME_STANDBY_READINESS_PASSWORD}",
            verifier,
        )
        self.assertIn(
            r"('sms_local_standby_readiness', "
            r"'\$RUNTIME_STANDBY_READINESS_PASSWORD', "
            "'svc_standby_readiness')",
            verifier,
        )
        self.assertIn(
            "('sms_local_standby_readiness', 'svc_standby_readiness')",
            verifier,
        )
        self.assertIn("SET default_transaction_read_only = on;", provisioner)
        media_gateway = re.search(
            r"(?ms)^  media-gateway:\n(?P<body>.*?)(?=^  web:\n)",
            compose,
        )
        self.assertIsNotNone(media_gateway)
        media_body = media_gateway.group("body") if media_gateway is not None else ""
        self.assertIn("SERVICE: media-gateway", media_body)
        self.assertIn("HTTP_ADDR: :8087", media_body)
        self.assertIn("DMD_MODE: disabled", media_body)
        self.assertIn("sms.platform.capability: dmd_disabled_inert_runtime", media_body)
        self.assertNotIn("DATABASE_URL:", media_body)
        self.assertNotIn("DMD_MEDIA_SCOPE:", media_body)
        self.assertNotIn("ports:", media_body)

    def test_non_full_profile_fails_before_environment_or_secret_access(self) -> None:
        for script in (WEBHOOK, MESSAGE, REPORT, ARCHIVE):
            with self.subTest(script=script.name):
                result = subprocess.run(
                    [os.fspath(script), "core"],
                    cwd=ROOT,
                    env={"PATH": os.environ.get("PATH", "")},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                error = result.stderr.decode("utf-8", "replace")
                self.assertIn("requires the full profile", error)
                self.assertNotIn("PASSWORD", error.upper())
                self.assertNotIn("secret://", error.lower())

    def test_provider_reconciliation_rejects_non_test_profiles_before_environment_access(self) -> None:
        for profile in ("core", "full"):
            with self.subTest(profile=profile):
                result = subprocess.run(
                    [os.fspath(RECONCILIATION), profile],
                    cwd=ROOT,
                    env={"PATH": os.environ.get("PATH", "")},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                error = result.stderr.decode("utf-8", "replace")
                self.assertIn("requires the isolated test profile", error)
                self.assertNotIn("PASSWORD", error.upper())
                self.assertNotIn("secret://", error.lower())

    def test_import_security_rejects_non_test_profiles_before_environment_access(self) -> None:
        for profile in ("core", "full"):
            with self.subTest(profile=profile):
                result = subprocess.run(
                    [os.fspath(IMPORT_SECURITY), profile],
                    cwd=ROOT,
                    env={"PATH": os.environ.get("PATH", "")},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                error = result.stderr.decode("utf-8", "replace")
                self.assertIn("requires the isolated test profile", error)
                self.assertNotIn("PASSWORD", error.upper())
                self.assertNotIn("secret://", error.lower())

    def test_provider_reconciliation_invalid_timeout_fails_before_environment_access(self) -> None:
        for timeout_seconds in ("010", "099", "179", "301"):
            with self.subTest(timeout_seconds=timeout_seconds):
                result = subprocess.run(
                    [os.fspath(RECONCILIATION), "test"],
                    cwd=ROOT,
                    env={
                        "PATH": os.environ.get("PATH", ""),
                        "SMOKE_TIMEOUT_SECONDS": timeout_seconds,
                    },
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                error = result.stderr.decode("utf-8", "replace")
                self.assertIn("must be an integer between 180 and 300", error)
                self.assertNotIn("PASSWORD", error.upper())
                self.assertNotIn("secret://", error.lower())

    def test_report_leading_zero_timeout_fails_before_environment_or_secret_access(self) -> None:
        for timeout_seconds in ("010", "099"):
            with self.subTest(timeout_seconds=timeout_seconds):
                result = subprocess.run(
                    [os.fspath(REPORT), "full"],
                    cwd=ROOT,
                    env={"PATH": os.environ.get("PATH", ""), "SMOKE_TIMEOUT_SECONDS": timeout_seconds},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=5,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                error = result.stderr.decode("utf-8", "replace")
                self.assertIn("SMOKE_TIMEOUT_SECONDS must be an integer between 10 and 300", error)
                self.assertNotIn("PASSWORD", error.upper())
                self.assertNotIn("secret://", error.lower())

    def test_identity_smoke_exercises_real_jwt_postgrest_tenant_scope(self) -> None:
        text = source(IDENTITIES)
        self.assertIsNone(
            re.search(r"(?im)^\\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\\s+", text),
            "identity smoke must not mutate tables directly",
        )
        for required in (
            "/auth/v1/token?grant_type=password",
            "deterministic password session is not signed with ES256",
            "/rest/v1/my_profile?select=id",
            "/rest/v1/rpc/my_memberships",
            "/rest/v1/rpc/my_permissions",
            'permission_code == "contacts.read"',
            "IFS= read -r token",
            "never placed in host or container process argv",
            "PostgREST permissions crossed into tenant B",
            "postgrest_identity_scope=profile:1 memberships:tenant_a_only permissions:tenant_b_empty",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("/rest/v1/rpc/my_permissions"), 2)
        self.assertNotIn("service_role", text)
        self.assertNotIn("set -x", text)
        self.assertNotIn('-H "Authorization: Bearer $access_token"', text)

    def test_fixture_tenant_has_one_source_and_only_bound_sql_parameters(self) -> None:
        for script in (WEBHOOK, MESSAGE, REPORT, ARCHIVE):
            text = source(script)
            with self.subTest(script=script.name):
                self.assertEqual(text.count(TENANT), 1)
                self.assertIn(f"readonly tenant_id={TENANT}", text)
                self.assertIn('-v tenant_id="$tenant_id"', text)
                self.assertIn(":'tenant_id'::uuid", text)

    def test_webhook_smoke_uses_authenticated_inbound_and_bounded_replay(self) -> None:
        text = source(WEBHOOK)
        self.assertIsNone(
            re.search(r"(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\s+", text),
            "webhook smoke must not mutate tables directly",
        )
        for required in (
            "PGOPTIONS='-c default_transaction_read_only=on'",
            "PROVIDER_CALLBACK_FIXTURE_KEY",
            "openssl rand -hex 16",
            "/internal/v1/provider/callbacks/inbound",
            '.outcome == "applied"',
            '.outcome == "replay"',
            "messaging.provider_ingest_receipts",
            "messaging.inbound_messages",
            "inbound.received.v1",
            "customer_event_type = 'inbound.received'",
            "91800000-0000-4000-8000-000000000002",
            "91820000-0000-4000-8000-000000000001",
            "2026-01-01T07:31:00Z",
            "api_version', '2026-08-23'",
            "/app/receiver probe",
            ".delivery_count == 1",
            ".body_sha256 == $expected_hash",
            "rpk topic produce webhooks.pending.v1",
            "--format '%v'",
            "--compression none",
            "rpk group describe \"$webhook_group\" --format json",
            "--output-format '%p|%o\\n'",
            ".current_offset > $offset",
            "local webhook replay changed durable exactly-once state",
            "SMOKE_TIMEOUT_SECONDS",
            "{{.HostConfig.NetworkMode}}",
            '"container:$webhook_runtime_id"',
            "local webhook receiver is not attached to the current worker network namespace; recreate both services",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("\ninvoke_callback\n"), 2)
        for forbidden in (
            "messaging.schedule_customer_webhooks_v1(",
            "RUNTIME_ROUTING_PASSWORD",
            "sms_local_routing",
            "extensions.gen_random_uuid()",
        ):
            self.assertNotIn(forbidden, text)
        self.assertNotIn("docker logs", text)
        self.assertNotIn("set -x", text)

    def test_message_preflight_verifies_least_privilege_ingest_and_compliance_writer(self) -> None:
        text = source(MESSAGE)
        signatures = set(re.findall(r"\('([^']+)'\)", text)) & INGEST_AUTH_VERIFY_SIGNATURES
        self.assertEqual(signatures, INGEST_AUTH_VERIFY_SIGNATURES)
        self.assertIn("pg_catalog.has_function_privilege('sms_local_ingest'", text)
        self.assertIn("compliance.pipeline_evaluate_message_decision_v1(uuid,uuid)", text)
        self.assertIn("pg_catalog.has_function_privilege('sms_local_compliance'", text)
        self.assertIn("ledger_balance_minor - held_minor", text)
        self.assertIn('environment_has_exact "$quote_container" "PIPELINE_PROVIDER_ID=$provider_id"', text)
        self.assertIn('environment_has_exact "$routing_container" "PIPELINE_PROVIDER_ID=$provider_id"', text)
        self.assertIn('environment_has_exact "$provider_container" "PROVIDER_ID=$provider_id"', text)
        self.assertIn("environment_has_exact \"$provider_container\" 'PROVIDER_MODE=mock'", text)
        self.assertNotIn("INSERT INTO compliance.dispatch_decisions", text)
        self.assertNotIn("compliance.record_", text)

    def test_message_flow_uses_mock_delivery_broker_replay_and_exact_evidence(self) -> None:
        text = source(MESSAGE)
        self.assertIsNone(
            re.search(r"(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\s+", text),
            "message smoke must not bypass HTTP or the provider bridge with table mutation",
        )
        for required in (
            "require_command base64",
            "require_command wc",
            "PGOPTIONS='-c default_transaction_read_only=on'",
            "/auth/v1/token?grant_type=password",
            'url = "http://127.0.0.1:8080/v1/messages"',
            "Idempotent-Replayed",
            "messaging.idempotency_records",
            "messaging.submit_attempts",
            "provider_message_id_normalized",
            "local synchronous mock provider delivery",
            "message.state = 'DELIVERED'",
            "ingest.provider_event_key = 'dlr_' || substring(",
            "evidence://mock/[0-9a-f]{24}",
            "messaging.provider_ingest_receipts",
            "messaging.delivery_receipts",
            "deliveries.received.v1",
            "delivery.received",
            "correlation_id",
            "causation_id",
            "messaging.message_wallet_holds",
            "billing.wallet_holds",
            "billing.ledger_transactions",
            "billing.ledger_postings",
            "hold.closed_request_id = :'request_id'::uuid",
            "transaction.request_id = :'request_id'::uuid",
            "messaging.webhook_deliveries",
            "api_version",
            "webhooks.pending.v1",
            "webhook.pending",
            "db://webhook-deliveries/",
            "messaging.webhook_delivery_attempts",
            ".delivery_count == 1",
            ".body_sha256 == $expected_hash",
            "provider-gateway-dispatch-v1",
            "redpanda_container=$(container_for_optional redpanda)",
            'rpk group describe "$provider_group" --format json',
            "messages.dispatch.v1",
            "attempt.dispatch_event_id = event.id",
            "pg_catalog.encode(event.payload, 'base64')",
            "base64 -d",
            "wc -c",
            "rpk topic produce messages.dispatch.v1",
            '--key "$dispatch_replay_key"',
            "--format '%v'",
            "--compression none",
            "--output-format '%p|%o\\n'",
            ".current_offset > $offset",
            ".lag == 0",
            "local provider dispatch replay consumption",
            "local broker replay changed durable exactly-once state",
            "broker_replay=true",
            "synchronous_mock_dlr=true",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("rpk topic produce messages.dispatch.v1"), 1)
        for forbidden in (
            "/internal/v1/provider/callbacks/delivery",
            "PROVIDER_CALLBACK_FIXTURE_KEY",
            "post_dlr",
            "dlr-request.json",
            "message.state = 'ACCEPTED_BY_PROVIDER'",
            'select(.outcome == "applied")',
            'select(.outcome == "replay")',
            "dlr_replay=true",
        ):
            self.assertNotIn(forbidden, text)
        self.assertNotIn("docker logs", text)
        self.assertNotIn("set -x", text)

    def test_report_smoke_reconciles_authoritative_data_plane_and_replay(self) -> None:
        text = source(REPORT)
        self.assertIsNone(
            re.search(r"(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\s+", text),
            "report smoke must not mutate tables directly",
        )
        for required in (
            "RUNTIME_CONTROL_API_PASSWORD",
            "''|*[!0-9]*|0[0-9]*)",
            "require_command timeout",
            "readonly deadline=$((SECONDS + timeout_seconds))",
            'timeout --foreground --kill-after=5s "${remaining}s" "$@"',
            'run_bounded "$SCRIPT_DIR/guard-local.sh"',
            'run_bounded "$SCRIPT_DIR/scan-default-secrets.sh"',
            'run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh"',
            'value=$(run_bounded "$SCRIPT_DIR/compose.sh" full ps',
            "state=$(run_bounded docker inspect",
            "raw=$(run_bounded openssl rand -hex 16)",
            'run_bounded docker exec -i -e PGPASSWORD "$db_container"',
            "run_bounded docker exec -i -e PGOPTIONS=",
            "-U sms_local_control_api",
            "reporting.control_enqueue_export(",
            '.status == "completed" and .replayed == true',
            "local report post-completion replay returned an invalid contract",
            "enqueue_requested_at=$(printf",
            ".requested_at == $requested_at",
            "replay_request_id=$(new_uuid)",
            "worker_request_id=$(derived_uuid",
            "PGOPTIONS='-c default_transaction_read_only=on'",
            "reporting.export_jobs",
            "reporting.export_snapshots",
            "reporting.export_projection_receipts",
            "objectstore.objects",
            "messaging.outbox",
            ".completion_outbox_count == 1",
            "source_transaction_count",
            "ledger_reconciled",
            "sms.reporting_projections_v1 WHERE tenant_id=",
            '.projection_name == "export_cost"',
            "length == 3",
            "occurred_at_unix_nano",
            'mc cat "local/exports/$SMOKE_OBJECT_KEY"',
            'if ! run_bounded docker exec -i -e SMOKE_CLICKHOUSE_QUERY=',
            'exec clickhouse-client --user sms --query "$SMOKE_CLICKHOUSE_QUERY"',
            'if ! run_bounded "$SCRIPT_DIR/compose.sh" full run',
            "MC_HOST_local=",
            "unset OBJECT_STORE_ACCESS_KEY OBJECT_STORE_SECRET_KEY",
            "sha256sum",
            "local report MinIO artifact hash did not reconcile",
            'cmp -s - "$artifact_file"',
            "local report MinIO CSV content did not reconcile",
            "scope=report_worker_data_plane",
            "http_auth=not_tested",
            "postgres_snapshot=true",
            "clickhouse_projection=true",
            "minio_artifact=true",
            "post_completion_replay=true",
            "single_durable_artifact_references=true",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("reporting.control_enqueue_export("), 2)
        self.assertEqual(text.count("deadline=$((SECONDS + timeout_seconds))"), 1)
        self.assertEqual(text.count("run_bounded docker exec -i -e PGPASSWORD"), 2)
        for forbidden in (
            "raw=$(openssl rand",
            'value=$("$SCRIPT_DIR/compose.sh" full ps',
            "state=$(docker inspect",
            'PGPASSWORD="$runtime_password" docker exec',
            "  docker exec -i -e PGOPTIONS",
            "if ! docker exec -i -e SMOKE_CLICKHOUSE_QUERY=",
            'if ! "$SCRIPT_DIR/compose.sh" full run',
            "--password",
            "mc alias set",
            "no_duplicate_artifacts=true",
        ):
            self.assertNotIn(forbidden, text)
        self.assertNotIn('-e PGPASSWORD=\"$runtime_password\"', text)
        self.assertNotIn("docker logs", text)
        self.assertNotIn("set -x", text)


    def test_import_security_smoke_is_isolated_real_data_plane_evidence(self) -> None:
        script = source(IMPORT_SECURITY)
        compose_test = source(COMPOSE_TEST)
        dockerfile = source(IMPORT_SECURITY_DOCKERFILE)
        go_test = source(IMPORT_SECURITY_GO_TEST)

        for required in (
            "requires the isolated test profile",
            "SMOKE_TIMEOUT_SECONDS must be an integer between 180 and 900",
            "COMPOSE_TEST_RUN_ID",
            'export COMPOSE_PROJECT_NAME="$expected_project"',
            "LOCAL_DEMO_SEED_MATERIAL_DIR",
            'label=com.docker.compose.project=$expected_project',
            "cleanup_authorized=false",
            "project_started=false",
            "smoke_completed=false",
            "smoke_completed=true",
            "docker rm -f",
            "docker network rm",
            "docker volume rm",
            "docker image rm",
            "sms.platform.import_security_smoke_run",
            '"$SCRIPT_DIR/compose.sh" test up -d --build --wait',
            "db auth object-store clamav",
            "migration-runner runtime-role-runner local-auth-user-runner seed-runner object-store-init",
            '"$SCRIPT_DIR/compose.sh" test build import-security-smoke',
            '"$SCRIPT_DIR/compose.sh" test run --rm --no-deps -T import-security-smoke',
            "scope=worker_repository_data_plane",
            "compose_project=$expected_project",
            "clean_runner_transaction=true",
            "eicar_scan_rejected=true",
            "tamper_source_sha256_rejected=true",
            "tamper_runner_reached=false",
            "tamper_runner_transaction=not_tested",
            "http_auth=not_tested",
            "iam=not_tested",
            "browser_upload=not_tested",
            "production_s3_tls=not_tested",
            "scan_engine_provenance=fixture_label_not_measured",
            "scan_signature_provenance=fixture_label_not_measured",
            "signature_freshness=not_tested",
            "failover=not_tested",
        ):
            self.assertIn(required, script)
        for forbidden in (
            " down -v",
            " down --volumes",
            "docker logs",
            "set -x",
        ):
            self.assertNotIn(forbidden, script)

        for required in (
            "import-security-smoke:",
            "profiles: [import-security-smoke]",
            "Dockerfile.import-security-smoke",
            "clamav-data:/var/lib/clamav",
            "COMPOSE_TEST_RUN_ID:-default",
            "IMPORT_SECURITY_SMOKE_SCOPE: isolated_local_fixture",
            "IMPORT_SECURITY_CONTROL_DATABASE_URL:",
            "IMPORT_SECURITY_COMPLIANCE_DATABASE_URL:",
            "IMPORT_SECURITY_S3_ENDPOINT: http://object-store:9000",
            "IMPORT_SECURITY_CLAMAV_ADDRESS: clamav:3310",
            "read_only: true",
            "sms.platform.manifest_scope: isolated_local_test_only",
        ):
            self.assertIn(required, compose_test)
        self.assertNotIn(
            "- /var/lib/clamav:rw,nosuid,size=512m",
            compose_test,
        )

        for required in (
            "ARG GO_IMAGE=golang:1.26.7-bookworm",
            "ARG IMPORT_SECURITY_SMOKE_RUN=default",
            "sms.platform.import_security_smoke_run=",
            "RUN --network=none",
            "-mod=vendor",
            "-tags=importsecuritysmoke",
            "./internal/controlapi/runtime",
            "USER 65532:65532",
            "^TestLocalImportSecuritySmoke$",
        ):
            self.assertIn(required, dockerfile)

        for required in (
            "//go:build importsecuritysmoke",
            "objectstore.NewVerifiedImportSource",
            "contactspostgres.NewRunner",
            "objectstore.NewScanWorker",
            "clamav.New",
            "s3.UploadObject",
            '"imports-quarantine"',
            '"imports"',
            "objectstore.BuildKey",
            "svc_control_api",
            "svc_compliance",
            "CreateImportJob",
            "ErrImportSourceNotReady",
            "ErrImportSourceIntegrity",
            "clean_contacts_runner_transaction=true",
            "runner_reached=false",
            "runner_transaction=not_tested",
            "negative_contact_writes=zero",
            "scan_engine_provenance=fixture_label_not_measured",
            "scan_signature_provenance=fixture_label_not_measured",
            "exact text/plain artifact",
            "must never become an importable CSV source",
            "content := []byte(eicar)",
        ):
            self.assertIn(required, go_test)
        self.assertNotIn(
            't.Fatalf("execute signed fixture upload: %v", err)',
            go_test,
        )
        self.assertNotIn(
            "X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$"
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            go_test,
        )


    def test_provider_reconciliation_smoke_proves_atomic_replay_and_passive_standby(self) -> None:
        text = source(RECONCILIATION)
        fixture = source(RECONCILIATION_FIXTURE)
        compose = source(COMPOSE)
        compose_test = source(COMPOSE_TEST)
        provisioner = source(AUTH_PROVISIONER)
        self.assertIsNone(
            re.search(r"(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\s+", text),
            "provider reconciliation smoke must keep privileged fixture DML outside the shell source",
        )
        for required in (
            "readonly profile=${1:-test}",
            "requires the isolated test profile",
            "''|*[!0-9]*|0[0-9]*)",
            "require_command install",
            "require_command realpath",
            "require_command stat",
            "require_command timeout",
            "readonly deadline=$((SECONDS + timeout_seconds))",
            "readonly lifecycle_budget_seconds=90",
            "insufficient provider-reconciliation lifecycle budget before publication",
            'timeout --foreground --kill-after=5s "${remaining}s" "$@"',
            'run_bounded "$SCRIPT_DIR/guard-local.sh"',
            'run_bounded "$SCRIPT_DIR/scan-default-secrets.sh"',
            'run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh"',
            "COMPOSE_TEST_RUN_ID",
            'export COMPOSE_PROJECT_NAME="$expected_project"',
            "PROVIDER_MOCK_SCENARIO=timeout_after_commit",
            "warm_standby_invalid_if_constructed",
            '"$SCRIPT_DIR/compose.sh" test up -d --build --wait provider-gateway',
            '"$SCRIPT_DIR/compose.sh" test run -d --no-deps',
            '--name "$standby_name"',
            "com.docker.compose.oneoff",
            '"$SCRIPT_DIR/compose.sh" test down --remove-orphans',
            "docker ps -aq",
            "docker network ls -q",
            "docker volume ls -q",
            'label=com.docker.compose.project=$expected_project',
            "cleanup_authorized=false",
            "project_started=false",
            "smoke_completed=false",
            "smoke_completed=true",
            'install -d -m 700 -- "$seed_material_dir"',
            'install -m 600 -- /dev/null "$seed_material_file"',
            'export LOCAL_DEMO_SEED_MATERIAL_DIR="$seed_material_dir"',
            'realpath -e -- "$fixture_sql"',
            "fixture_mode_octal & 0022",
            "fixture_mode_octal & 07111",
            'exec {fixture_fd}<"$fixture_sql"',
            "fixture_fd_metadata",
            '<&"$fixture_fd"',
            "-U supabase_admin",
            "PGOPTIONS='-c default_transaction_read_only=on'",
            "PROVIDER_MAINTENANCE_TENANT_ID=$tenant_id",
            "DEPLOYMENT_ID=$deployment_id",
            "PROVIDER_MOCK_DEPLOYMENT_EPOCH=1",
            "SITE_ROLE=primary",
            "SITE_ROLE=warm_standby",
            "REAL_SEND_ENABLED=false",
            "REDPANDA_BROKERS=127.0.0.1:1",
            "PROVIDER_CALLBACK_FIXTURE_KEY=",
            "PROVIDER_CALLBACK_TENANT_ID=",
            "PROVIDER_MAINTENANCE_TENANT_ID=",
            "/internal/v1/provider/callbacks/delivery",
            "HTTP/1.1 404 Not Found",
            "405 Method Not Allowed",
            "pg_terminate_backend",
            "provider-gateway-dispatch-v1",
            '$group.state == "Stable" and $group.members == 1',
            'client_id == "sms-provider-gateway"',
            "rpk topic produce messages.dispatch.v1",
            "--format '%v'",
            "--compression none",
            "--output-format '%p|%o\\n'",
            ".current_offset > $offset",
            ".current_offset <= $offset",
            "$group.members == 0",
            "record_unconsumed",
            "attempt.state = 'AMBIGUOUS'",
            "attempt.canonical_error = 'INTEGRATION_OUTCOME_UNKNOWN'",
            "settled_before_observation",
            "durable ambiguous-submit observation was missed before settlement",
            "candidate.check_count = 1",
            "provider_query_outcome=true",
            "message.xmin = attempt.xmin",
            "message.xmin = candidate.xmin",
            "message.xmin = binding.xmin",
            "message.xmin = resolution_history.xmin",
            "cmp -s",
            "local broker replay changed the durable reconciliation effect",
            "scope=reconciliation_worker_data_plane",
            "fixture_setup=privileged_ephemeral_ci",
            "ephemeral_test_project=true",
            "tmpfs_system_of_record=true",
            "http_auth=not_tested",
            "iam=not_tested",
            "compliance=not_tested",
            "worker_site_role_observed=primary",
            "single_submit_attempt_row=true",
            "observed_reconciliation_snapshot_unchanged=true",
            '"$SCRIPT_DIR/compose.sh" test stop -t 10 provider-gateway',
            "standby_result=$(produce_event)",
            "standby_site_role_observed=warm_standby",
            "standby_provider_graph_constructed=false",
            "standby_consumer_joined=false",
            "standby_callback_routes_mounted=false",
            "automatic_promotion_observed=false",
            "post_primary_stop_replay_consumed=false",
            "standby_observation_snapshot_unchanged=true",
            "production_failover=not_tested",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("rpk topic produce messages.dispatch.v1"), 1)
        self.assertEqual(text.count("produced=$(produce_event)"), 1)
        self.assertEqual(text.count("replayed=$(produce_event)"), 1)
        self.assertEqual(text.count("standby_result=$(produce_event)"), 1)
        self.assertEqual(text.count('wait_for "local provider dispatch consumption"'), 1)
        self.assertEqual(text.count("scope=reconciliation_worker_data_plane"), 1)
        self.assertLess(
            text.index('wait_for "durable ambiguous-submit state"'),
            text.index('wait_for "local provider dispatch consumption"'),
        )
        self.assertLess(
            text.index('wait_for "local provider dispatch consumption"'),
            text.index('wait_for "primary maintenance-worker reconciliation settlement"'),
        )
        self.assertLess(
            text.index("replayed=$(produce_event)"),
            text.index('wait_for "local provider dispatch replay consumption"'),
        )
        self.assertLess(
            text.index('wait_for "local provider dispatch replay consumption"'),
            text.index('settled_snapshot >"$work_dir/settled.after"'),
        )
        self.assertLess(
            text.index('settled_snapshot >"$work_dir/settled.after"'),
            text.index('cmp -s "$work_dir/settled.before" "$work_dir/settled.after"'),
        )
        self.assertLess(
            text.index('cmp -s "$work_dir/settled.before" "$work_dir/settled.after"'),
            text.index('"$SCRIPT_DIR/compose.sh" test stop -t 10 provider-gateway'),
        )
        self.assertLess(
            text.index('"$SCRIPT_DIR/compose.sh" test stop -t 10 provider-gateway'),
            text.index("standby_result=$(produce_event)"),
        )
        self.assertLess(
            text.index("standby_result=$(produce_event)"),
            text.index('record_unconsumed "$standby_partition" "$standby_offset"'),
        )
        self.assertLess(
            text.index('record_unconsumed "$standby_partition" "$standby_offset"'),
            text.index('settled_snapshot >"$work_dir/settled.standby"'),
        )
        self.assertLess(
            text.index('export LOCAL_DEMO_SEED_MATERIAL_DIR="$seed_material_dir"'),
            text.index('"$SCRIPT_DIR/compose.sh" test up -d --build --wait provider-gateway'),
        )

        cleanup_start = text.index("cleanup() {")
        cleanup_end = text.index("\n}\ntrap cleanup EXIT", cleanup_start)
        cleanup = text[cleanup_start:cleanup_end]
        self.assertIn("docker ps -aq", cleanup)
        self.assertIn("docker network ls -q", cleanup)
        self.assertIn("docker volume ls -q", cleanup)
        self.assertIn('rmdir -- "$seed_material_dir"', cleanup)
        self.assertIn('rmdir -- "$work_dir"', cleanup)
        self.assertLess(
            cleanup.index('"$SCRIPT_DIR/compose.sh" test down --remove-orphans'),
            cleanup.index("scope=reconciliation_worker_data_plane"),
        )
        self.assertTrue(text.rstrip().endswith("smoke_completed=true"))

        for forbidden in (
            "docker logs",
            "set -x",
            '"$SCRIPT_DIR/compose.sh" full',
            "PROVIDER_MOCK_SCENARIO=immediate_delivered",
            "--force-recreate",
            "--volumes",
            "service_role",
            'fixture_setup=privileged_local_ci',
            "primary_only_maintenance=true",
            "no_second_durable_effect=true",
            "automatic_promotion=true",
            "production_failover=true",
            '\n    <"$fixture_sql"',
        ):
            self.assertNotIn(forbidden, text)

        fixture_stat = RECONCILIATION_FIXTURE.stat()
        self.assertFalse(RECONCILIATION_FIXTURE.is_symlink())
        self.assertEqual(RECONCILIATION_FIXTURE.resolve(), RECONCILIATION_FIXTURE)
        self.assertEqual(fixture_stat.st_uid, os.geteuid())
        self.assertEqual(stat.S_IMODE(fixture_stat.st_mode) & 0o022, 0)
        self.assertEqual(stat.S_IMODE(fixture_stat.st_mode) & 0o111, 0)
        self.assertEqual(
            re.findall(r"(?im)^\s*INSERT INTO\s+([a-z_.]+)", fixture),
            ["messaging.messages"],
        )
        self.assertIsNone(
            re.search(r"(?im)^\s*(UPDATE|DELETE|MERGE|TRUNCATE)\s+", fixture),
            "isolated fixture may create only its synthetic message root",
        )
        for required in (
            "fixture_environment",
            "real_send_enabled",
            "fixture_scope_valid",
            "pg_try_advisory_lock",
            "sms-local-provider-reconciliation-smoke-v1",
            "Privileged LOCAL/CI fixture setup only",
            "fixture_backend=",
            "fixture_ready",
            "pg_sleep",
        ):
            self.assertIn(required, fixture)
        self.assertNotIn("DO $fixture$", fixture)

        self.assertIn(
            "PROVIDER_MOCK_SCENARIO: ${PROVIDER_MOCK_SCENARIO:-immediate_delivered}",
            compose,
        )
        self.assertIn("name: sms-platform-test-${COMPOSE_TEST_RUN_ID:-default}", compose_test)
        self.assertIn("/etc/postgresql-custom:rw,nosuid,nodev,noexec,uid=100,gid=101,mode=0755,size=16m", compose_test)
        self.assertIn("provider-gateway:\n    ports: !override []", compose_test)
        self.assertNotIn("db-config:/etc/postgresql-custom", compose_test)

        for required in (
            "(stat.mode & 0o077) !== 0",
            'path.join(directory, `.seed-material.env.tmp.${process.pid}`)',
            '{ encoding: "utf8", mode: 0o600, flag: "wx" }',
            "fs.renameSync(temporary, destination)",
            "fs.chmodSync(destination, 0o600)",
        ):
            self.assertIn(required, provisioner)


    def test_test_postgres_wrapper_is_pinned_offline_and_test_only(self) -> None:
        dockerfile = source(POSTGRES_TEST_DOCKERFILE)
        entrypoint = source(POSTGRES_TEST_ENTRYPOINT)
        compose = source(COMPOSE)
        compose_test = source(COMPOSE_TEST)

        self.assertEqual(
            re.findall(r"(?m)^FROM\s+([^\s]+)$", dockerfile),
            [
                "supabase/postgres:17.6.1.136@"
                "sha256:f371b5f3f2ac0a05703f33d6e6134515fb2498cab708fb948a0aeb7481467c00"
            ],
        )
        for required in (
            "RUN --network=none",
            "source=/etc/postgresql-custom",
            "template=/usr/local/share/sms-postgresql-custom-template",
            'test ! -e "$source/pgsodium_root.key"',
            'test ! -e "$template/pgsodium_root.key"',
            'find "$source" -mindepth 1 ! -type d ! -type f',
            'chown -R 0:0 "$template"',
            'find "$template" -type d -exec chmod 0555 {} +',
            'find "$template" -type f -exec chmod 0444 {} +',
            '-eq 12',
            '-eq 19',
            "COPY --chown=0:0 --chmod=0755",
            'ENTRYPOINT ["/usr/local/bin/sms-test-postgres-entrypoint.sh"]',
        ):
            self.assertIn(required, dockerfile)
        for forbidden in ("curl ", "wget ", "apt-get ", "apk ", "git clone", "ADD http"):
            self.assertNotIn(forbidden, dockerfile)

        entrypoint_mode = stat.S_IMODE(POSTGRES_TEST_ENTRYPOINT.stat().st_mode)
        self.assertTrue(entrypoint_mode & stat.S_IXUSR)
        self.assertEqual(entrypoint_mode & 0o022, 0)
        result = subprocess.run(
            ["sh", "-n", os.fspath(POSTGRES_TEST_ENTRYPOINT)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        for required in (
            '[ "$(id -u)" = 0 ]',
            '"$(id -u postgres):$(id -g postgres)" = \'100:101\'',
            '/proc/mounts || fail "test PostgreSQL config target is not a tmpfs mount"',
            'target_first_entry=$(find "$target"',
            '[ -z "$target_first_entry" ]',
            '"$template/pgsodium_root.key"',
            '"$target/pgsodium_root.key"',
            '"$template_directory_count:$template_file_count" = \'12:19\'',
            '"$target_directory_count:$target_file_count" = \'12:19\'',
            'find "$target" -type d -exec chown 100:101 {} +',
            'find "$target" -type d -exec chmod 0755 {} +',
            'find "$target" -type f -exec chmod 0644 {} +',
            'exec /usr/local/bin/docker-entrypoint.sh "$@"',
        ):
            self.assertIn(required, entrypoint)
        self.assertNotIn("rm -rf", entrypoint)
        self.assertNotIn("curl ", entrypoint)
        self.assertNotIn("wget ", entrypoint)

        for required in (
            "image: sms-platform-local/postgres-test:17.6.1.136",
            'restart: "no"',
            "context: ../../..",
            "dockerfile: deploy/compose/Dockerfile.postgres-test",
            'entrypoint: ["/usr/local/bin/sms-test-postgres-entrypoint.sh"]',
            "/etc/postgresql-custom:rw,nosuid,nodev,noexec,uid=100,gid=101,mode=0755,size=16m",
        ):
            self.assertIn(required, compose_test)
        self.assertNotIn("db-config:/etc/postgresql-custom", compose_test)
        self.assertNotIn("Dockerfile.postgres-test", compose)
        self.assertNotIn("sms-test-postgres-entrypoint.sh", compose)

    def test_archive_smoke_uses_authorized_rpc_and_reconciles_worm_evidence(self) -> None:
        text = source(ARCHIVE)
        self.assertIsNone(
            re.search(r"(?im)^\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\s+", text),
            "archive smoke must not mutate tables directly",
        )
        for required in (
            "RUNTIME_CONTROL_API_PASSWORD",
            "''|*[!0-9]*|0[0-9]*)",
            "require_command timeout",
            "readonly deadline=$((SECONDS + timeout_seconds))",
            'timeout --foreground --kill-after=5s "${remaining}s" "$@"',
            'run_bounded "$SCRIPT_DIR/guard-local.sh"',
            'run_bounded "$SCRIPT_DIR/scan-default-secrets.sh"',
            'run_bounded "$SCRIPT_DIR/scan-demo-credentials.sh"',
            "PGOPTIONS='-c default_transaction_read_only=on'",
            "permission.code = 'compliance.consent.manage'",
            "-U sms_local_control_api",
            "compliance.control_apply_ret(",
            ".replayed == false",
            ".replayed == true",
            "compliance.consent_ret_recorded",
            "audit.archive_jobs",
            "audit.evidence_manifests",
            "objectstore.objects",
            "audit.evidence.archived.v1",
            "chain_valid",
            "previous_link_valid",
            '.object_bucket == "audit-evidence"',
            '.object_category == "audit-manifest"',
            '.object_state == "available"',
            '.object_scan_status == "clean"',
            "manifest.object_version_token",
            'exec mc stat --json "local/audit-evidence/$SMOKE_OBJECT_KEY"',
            'exec mc cat "local/audit-evidence/$SMOKE_OBJECT_KEY"',
            "MC_HOST_local=",
            "unset OBJECT_STORE_ACCESS_KEY OBJECT_STORE_SECRET_KEY",
            '.metadata["X-Amz-Object-Lock-Mode"] == "COMPLIANCE"',
            '.metadata["X-Amz-Object-Lock-Legal-Hold"] == "ON"',
            '.metadata["X-Amz-Object-Lock-Retain-Until-Date"] == $retention',
            ".checksum.SHA256",
            "object_retention_wire",
            "SMS-LOCAL-WORM-V1",
            "scope=archive_worker_data_plane",
            "http_auth=not_tested",
            "production_worm=not_tested",
            "single_durable_artifact_references=true",
            "local_fixture_sealer=true",
        ):
            self.assertIn(required, text)
        self.assertEqual(text.count("compliance.control_apply_ret("), 1)
        self.assertEqual(text.count("deadline=$((SECONDS + timeout_seconds))"), 1)
        for forbidden in (
            "sms_local_archive",
            "svc_archive",
            "app_authz_definer",
            "service_role",
            "docker logs",
            "--password",
            "mc alias set",
            '-e PGPASSWORD="$runtime_password"',
            "set -x",
        ):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
