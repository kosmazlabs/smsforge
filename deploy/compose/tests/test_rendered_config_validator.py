from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
VALIDATOR_PATH = ROOT / "deploy" / "compose" / "bin" / "validate-rendered-config.py"
VERIFY_PATH = ROOT / "deploy" / "compose" / "bin" / "verify-config.sh"
SPEC = importlib.util.spec_from_file_location("compose_rendered_validator", VALIDATOR_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load rendered Compose validator")
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)


def run_validator_producer(source: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_PATH),
            "--profile",
            "core",
            "--producer",
            sys.executable,
            "-c",
            source,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=20,
    )


def rendered_fixture(profile: str) -> dict[str, object]:
    expected_ports = validator.TEST_PORTS if profile == "test" else validator.FIXED_PORTS
    services: dict[str, dict[str, object]] = {}
    for service_name, host_ip, target, published, protocol, mode in expected_ports:
        service = services.setdefault(service_name, {"networks": {"default": None}, "ports": []})
        port: dict[str, object] = {
            "host_ip": host_ip,
            "target": target,
            "protocol": protocol,
            "mode": mode,
        }
        if published is not None:
            port["published"] = published
        service["ports"].append(port)  # type: ignore[union-attr]
    for service_name in validator.REQUIRED_SERVICES:
        services.setdefault(service_name, {"networks": {"default": None}})
    for service_name in validator.EXPECTED_SERVICES_BY_PROFILE[profile]:
        services.setdefault(service_name, {"networks": {"default": None}})

    for service_name in validator.LOCAL_INGRESS_SERVICES:
        services[service_name]["networks"]["local_ingress"] = None  # type: ignore[index]

    telemetry_endpoint = (
        "http://otel-collector:4318" if profile in {"observability", "offline"} else ""
    )
    services["provider-gateway"]["environment"] = {
        "PROVIDER_MODE": "mock",
        "PROVIDER_ID": validator.CANONICAL_LOCAL_PROVIDER_ID,
        "PROVIDER_MAINTENANCE_TENANT_ID": validator.CANONICAL_LOCAL_MAINTENANCE_TENANT_ID,
        "PROVIDER_CALLBACK_FIXTURE_KEY": "fixture-callback-key",
    }
    services["message-api"]["environment"] = {
        "OTEL_TRACES_SAMPLER_ARG": "1",
        "OTEL_METRIC_EXPORT_INTERVAL": "5000",
        "OTEL_EXPORTER_OTLP_ENDPOINT": telemetry_endpoint,
        "S3_BUCKETS": validator.APPLICATION_BUCKETS,
    }
    services["integration-gateway"]["environment"] = {}
    services["media-gateway"].update(
        {
            "profiles": list(validator.EXPECTED_MEDIA_GATEWAY_PROFILES),
            "read_only": True,
            "init": True,
            "pull_policy": "never" if profile == "offline" else "build",
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "build": {"args": {"SERVICE": "media-gateway"}},
            "environment": {
                "APP_ENV": "ci" if profile == "test" else "local",
                "APP_VERSION": "dev",
                "HTTP_ADDR": ":8087",
                "DEPLOYMENT_ID": "30000000-0000-4000-8000-000000000001",
                "SITE_ID": "30000000-0000-4000-8000-000000000002",
                "SITE_ROLE": "primary",
                "JURISDICTION_PROFILE": "TR",
                "OTEL_EXPORTER_OTLP_ENDPOINT": telemetry_endpoint,
                "OTEL_TRACES_SAMPLER_ARG": "1",
                "OTEL_METRIC_EXPORT_INTERVAL": "5000",
                "SHUTDOWN_TIMEOUT": "15s",
                "DMD_MODE": "disabled",
            },
            "labels": {
                "sms.platform.capability": "dmd_disabled_inert_runtime",
                "sms.platform.dmd_mode": "disabled",
                "sms.platform.real_send": "forbidden",
            },
        }
    )
    services["control-api"]["tmpfs"] = ["/tmp:rw,noexec,nosuid,size=256m"]
    services["object-store-init"]["command"] = [
        "for bucket in tenant-documents imports-quarantine exports kep-evidence branding media-assets; do :; done\n"
        "mc mb --ignore-existing --with-lock local/audit-evidence"
    ]

    if profile != "core":
        for service_name in (
            "storage-scan-worker",
            "report-worker",
            "archive-worker",
            "clickhouse",
            "clickhouse-schema-init",
            "quote-worker",
            "routing-worker",
            "clamav",
        ):
            services.setdefault(service_name, {"networks": {"default": None}})
        for service_name in validator.PIPELINE_PROVIDER_SERVICES:
            services[service_name]["environment"] = {
                "PIPELINE_PROVIDER_ID": validator.CANONICAL_LOCAL_PROVIDER_ID
            }
        services["storage-scan-worker"]["environment"] = {
            "WORKER_MODE": "compliance",
            "DATABASE_URL": "postgres://sms_local_compliance:fixture@db:5432/postgres",
        }
        services["clickhouse"]["environment"] = {
            "CLICKHOUSE_DB": "sms",
            "CLICKHOUSE_USER": "sms",
            "CLICKHOUSE_PASSWORD": "fixture-clickhouse-password",
        }
        services["clickhouse-schema-init"].update(
            {
                "environment": {
                    "CLICKHOUSE_PASSWORD": "fixture-clickhouse-password",
                },
                "read_only": True,
                "depends_on": {"clickhouse": {"condition": "service_healthy"}},
                "command": [
                    'clickhouse-client --host clickhouse --user sms --password '
                    '"$$CLICKHOUSE_PASSWORD" --multiquery < /schema/001-reporting.sql\n'
                    'test "$$(clickhouse-client --host clickhouse --user sms --password '
                    '"$$CLICKHOUSE_PASSWORD" --query \'EXISTS TABLE '
                    'sms.reporting_projections_v1\')" = 1\n'
                ],
                "volumes": [
                    {
                        "type": "bind",
                        "source": validator.EXPECTED_CLICKHOUSE_SCHEMA_SOURCE,
                        "target": "/schema/001-reporting.sql",
                        "read_only": True,
                        "bind": {},
                    }
                ],
            }
        )
        services["report-worker"].update(
            {
                "environment": {
                    "CLICKHOUSE_DSN": (
                        "http://sms:fixture-clickhouse-password@clickhouse:8123/sms"
                    )
                },
                "depends_on": {
                    "clickhouse-schema-init": {
                        "condition": "service_completed_successfully"
                    }
                },
            }
        )

    if profile == "full":
        webhook_volume = {
            "type": "bind",
            "source": validator.EXPECTED_WEBHOOK_SECRET_SOURCE,
            "target": validator.WEBHOOK_SECRET_TARGET,
            "read_only": True,
            "bind": {},
        }
        services["pipeline-webhook"] = {
            "profiles": ["full"],
            "user": "1000:1000",
            "read_only": True,
            "init": True,
            "restart": "unless-stopped",
            "pull_policy": "build",
            "tmpfs": ["/tmp:rw,noexec,nosuid,size=32m"],
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "networks": {"default": None},
            "depends_on": {"seed-runner": {"condition": "service_completed_successfully"}},
            "volumes": [copy.deepcopy(webhook_volume)],
            "healthcheck": {
                "test": validator.EXPECTED_WEBHOOK_WORKER_HEALTH,
                "interval": "5s",
                "timeout": "3s",
                "retries": 12,
            },
            "environment": {
                "HTTP_ADDR": ":8083",
                "WORKER_MODE": "webhook",
                "WEBHOOK_WORKER_ACTOR_ID": "f3000000-0000-4000-8000-000000000001",
                "WEBHOOK_HTTP_TIMEOUT": "10s",
                "WEBHOOK_SECRET_DIRECTORY": validator.WEBHOOK_SECRET_TARGET,
                "WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE": "true",
                "WEBHOOK_LOCAL_DEPLOYMENT_EPOCH": "1",
                "EGRESS_ALLOWED_HOSTS": "127.0.0.1",
                "DATABASE_URL": (
                    "postgres://sms_local_routing:"
                    + "a" * 48
                    + "@db:5432/postgres?sslmode=disable"
                ),
            },
        }
        services["local-webhook-receiver"] = {
            "profiles": ["full"],
            "user": "1000:1000",
            "read_only": True,
            "init": True,
            "restart": "unless-stopped",
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "pull_policy": "build",
            "network_mode": "service:pipeline-webhook",
            "depends_on": {"pipeline-webhook": {"condition": "service_started"}},
            "volumes": [copy.deepcopy(webhook_volume)],
            "healthcheck": {
                "test": validator.EXPECTED_WEBHOOK_RECEIVER_HEALTH,
                "interval": "5s",
                "timeout": "3s",
                "retries": 12,
            },
            "build": {"dockerfile": "deploy/compose/Dockerfile.webhook-receiver"},
        }

    if profile in {"observability", "offline"}:
        for service_name in validator.OBSERVABILITY_SERVICES:
            services.setdefault(service_name, {"networks": {"default": None}})
        services["otel-collector"].update(
            {
                "read_only": True,
                "tmpfs": ["/tmp:rw,noexec,nosuid,size=32m"],
                "volumes": [
                    {
                        "type": "bind",
                        "target": "/etc/otelcol-contrib/config.yaml",
                        "read_only": True,
                    }
                ],
            }
        )

    for service_name, service in services.items():
        service["image"] = f"registry.invalid/{service_name}:1.0.0"
    for service_name, image_name in validator.APPLICATION_SERVICE_IMAGES.items():
        if service_name not in services:
            continue
        services[service_name]["image"] = f"registry.invalid/{image_name}:1.0.0"
        if image_name == "web":
            services[service_name]["build"] = {"dockerfile": "deploy/compose/Dockerfile.web"}
        else:
            services[service_name]["build"] = {
                "dockerfile": "deploy/compose/Dockerfile.backend",
                "args": {"SERVICE": image_name},
            }
    if profile != "core":
        services["clamav"]["image"] = validator.EXPECTED_CLAMAV_IMAGE
        services["clamav"]["profiles"] = validator.EXPECTED_CLAMAV_PROFILES
    if profile == "test":
        services["db"].update(
            {
                "image": validator.EXPECTED_TEST_DB_IMAGE,
                "pull_policy": "build",
                "restart": "no",
                "build": {
                    "context": validator.EXPECTED_TEST_DB_BUILD_CONTEXT,
                    "dockerfile": validator.EXPECTED_TEST_DB_DOCKERFILE,
                },
                "entrypoint": copy.deepcopy(validator.EXPECTED_TEST_DB_ENTRYPOINT),
                "command": copy.deepcopy(validator.EXPECTED_TEST_DB_COMMAND),
                "tmpfs": copy.deepcopy(validator.EXPECTED_TEST_DB_TMPFS),
                "volumes": [
                    {
                        "type": "bind",
                        "source": f"/fixture{target}",
                        "target": target,
                        "read_only": True,
                        "bind": {},
                    }
                    for target in sorted(validator.EXPECTED_TEST_DB_INIT_TARGETS)
                ],
            }
        )
    if profile == "offline":
        for service in services.values():
            service["pull_policy"] = "never"

    return {
        "services": services,
        "networks": {
            "default": {"internal": True},
            "local_ingress": {
                "driver": "bridge",
                "driver_opts": {
                    "com.docker.network.bridge.enable_ip_masquerade": "false"
                },
                # Compose omits internal=false from normalized JSON.
                "labels": {"spoofed.internal": "true"},
            },
        },
    }


class RenderedComposeTopologyTests(unittest.TestCase):
    def assert_invalid(self, document: dict[str, object], profile: str = "core") -> None:
        with self.assertRaises(validator.TopologyValidationError):
            validator.validate_document(document, profile)

    def test_all_reviewed_profiles_accept_their_exact_topology(self) -> None:
        for profile in sorted(validator.ALL_PROFILES):
            with self.subTest(profile=profile):
                validator.validate_document(rendered_fixture(profile), profile)

    def test_offline_requires_exact_never_pull_policy_for_every_service(self) -> None:
        accepted = rendered_fixture("offline")
        services = accepted["services"]
        self.assertIsInstance(services, dict)
        self.assertTrue(services)
        self.assertTrue(all(service.get("pull_policy") == "never" for service in services.values()))
        validator.validate_document(accepted, "offline")

        for service_name in sorted(services):
            for mutation in ("build", None):
                with self.subTest(service=service_name, mutation=mutation):
                    document = rendered_fixture("offline")
                    service = document["services"][service_name]  # type: ignore[index]
                    if mutation is None:
                        del service["pull_policy"]  # type: ignore[index]
                    else:
                        service["pull_policy"] = mutation  # type: ignore[index]
                    self.assert_invalid(document, "offline")

    def test_non_offline_profiles_do_not_inherit_the_global_never_policy(self) -> None:
        for profile in ("core", "full", "test", "observability"):
            with self.subTest(profile=profile):
                document = rendered_fixture(profile)
                document["services"]["seed-runner"]["pull_policy"] = "build"  # type: ignore[index]
                validator.validate_document(document, profile)

    def test_unknown_and_shadow_media_services_are_rejected(self) -> None:
        for service_name in ("unknown-helper", "media-gateway-shadow"):
            with self.subTest(service=service_name):
                document = rendered_fixture("core")
                document["services"][service_name] = {  # type: ignore[index]
                    "image": "registry.invalid/media-gateway:1.0.0",
                    "build": {"args": {"SERVICE": "media-gateway"}},
                    "environment": {
                        "DMD_MODE": "dialogic_multimedia_demo",
                        "API_SECRET": "unexpected",
                    },
                    "networks": {"default": None},
                }
                self.assert_invalid(document)

    def test_application_service_image_and_build_aliases_are_rejected(self) -> None:
        for service_name, field in (
            ("media-gateway", "image"),
            ("media-gateway", "build"),
            ("media-gateway", "dockerfile"),
            ("archive-worker", "image"),
            ("archive-worker", "build"),
            ("archive-worker", "dockerfile"),
        ):
            profile = "full" if service_name == "archive-worker" else "core"
            with self.subTest(service=service_name, field=field):
                document = rendered_fixture(profile)
                service = document["services"][service_name]  # type: ignore[index]
                if field == "image":
                    service["image"] = "registry.invalid/control-api:1.0.0"  # type: ignore[index]
                elif field == "build":
                    service["build"]["args"]["SERVICE"] = "control-api"  # type: ignore[index]
                else:
                    service["build"]["dockerfile"] = "deploy/compose/Dockerfile.web"  # type: ignore[index]
                self.assert_invalid(document, profile)

    def test_integration_gateway_rejects_database_credentials(self) -> None:
        document = rendered_fixture("core")
        services = document["services"]
        self.assertIsInstance(services, dict)
        integration = services["integration-gateway"]  # type: ignore[index]
        self.assertIsInstance(integration, dict)
        integration["environment"] = {"DATABASE_URL": "postgres://unused"}  # type: ignore[index]
        self.assert_invalid(document)

    def test_media_gateway_is_required_and_exactly_inert(self) -> None:
        mutations: list[dict[str, object]] = []

        missing = rendered_fixture("core")
        del missing["services"]["media-gateway"]  # type: ignore[index]
        mutations.append(missing)

        for key, value in (
            ("DMD_MODE", "dialogic_multimedia_demo"),
            ("DMD_MEDIA_SCOPE", "audio_video"),
            ("DATABASE_URL", "postgres://unexpected"),
            ("PROVIDER_CREDENTIAL_REF", "unexpected"),
            ("REAL_SEND_ENABLED", "false"),
            ("API_SECRET", "unexpected"),
            ("S3_SECRET_ACCESS_KEY", "unexpected"),
        ):
            document = rendered_fixture("core")
            document["services"]["media-gateway"]["environment"][key] = value  # type: ignore[index]
            mutations.append(document)

        published = rendered_fixture("core")
        published["services"]["media-gateway"]["ports"] = [  # type: ignore[index]
            {
                "host_ip": "127.0.0.1",
                "target": 8087,
                "published": "58087",
                "protocol": "tcp",
                "mode": "ingress",
            }
        ]
        mutations.append(published)

        wrong_binary = rendered_fixture("core")
        wrong_binary["services"]["media-gateway"]["build"]["args"]["SERVICE"] = "provider-gateway"  # type: ignore[index]
        mutations.append(wrong_binary)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                self.assert_invalid(document)

        offline_build = rendered_fixture("offline")
        offline_build["services"]["media-gateway"]["pull_policy"] = "build"  # type: ignore[index]
        self.assert_invalid(offline_build, "offline")

        normal_never = rendered_fixture("core")
        normal_never["services"]["media-gateway"]["pull_policy"] = "never"  # type: ignore[index]
        self.assert_invalid(normal_never)


    def test_webhook_secret_projection_filename_matches_exact_reference(self) -> None:
        reference = "secret://local/webhooks/tenant-a/message-flow-v1"
        expected_name = hashlib.sha256(reference.encode("utf-8")).hexdigest() + ".secret"
        receiver_source = (
            ROOT / "deploy" / "compose" / "webhook-receiver" / "main.go"
        ).read_text(encoding="utf-8")
        self.assertRegex(
            receiver_source,
            rf'\bsecretReference\s*=\s*"{re.escape(reference)}"',
        )
        for relative_path in (
            "deploy/compose/bin/bootstrap.sh",
            "deploy/compose/bin/scan-default-secrets.sh",
            "deploy/compose/bin/rotate-local-secrets.sh",
        ):
            with self.subTest(path=relative_path):
                source = (ROOT / relative_path).read_text(encoding="utf-8")
                self.assertIn(f"local_webhook_secret_name={expected_name}", source)

    def test_functions_typescript_tree_is_offline_and_rejects_remote_or_dynamic_imports(self) -> None:
        validator._validate_functions_source_tree()
        invalid_sources = (
            "import 'jsr:package@1'",
            'import value from "https://packages.invalid/value.ts"',
            "export { value } from 'npm:package@1'",
            "const module = import('./dynamic.ts')",
            "import value from 'bare-package'",
            "import value from '/absolute/module.ts'",
            "import value from 'data:text/javascript,export default 1'",
            "import/* hidden */'jsr:package@1'",
            "export { value } from/* hidden */'https://packages.invalid/value.ts'",
            "const value = require('bare-package')",
        )
        for source in invalid_sources:
            with self.subTest(source=source.split(" ", 1)[0]):
                with self.assertRaises(validator.TopologyValidationError):
                    validator._validate_function_source(source)
        index_path = ROOT / "deploy" / "compose" / "supabase" / "volumes" / "functions" / "main" / "index.ts"
        validator._validate_function_source(
            "import { verifyJwt } from './jwt.ts'\nvoid verifyJwt\n",
            str(index_path),
        )
        for specifier in (
            "../../../../../../apps/web/src/config/runtime-config.ts",
            "../missing.ts",
            ".\\jwt.ts",
            "./jwt%2ets",
        ):
            with self.subTest(specifier=specifier):
                with self.assertRaises(validator.TopologyValidationError):
                    validator._validate_function_source(
                        f"import value from {specifier!r}\nvoid value\n",
                        str(index_path),
                    )

        with tempfile.TemporaryDirectory(prefix="functions-import-guard-") as directory:
            temporary = Path(directory)
            root = temporary / "functions"
            module = root / "main"
            module.mkdir(parents=True)
            source_path = module / "index.ts"
            source_path.write_text("", encoding="utf-8")
            outside = temporary / "outside.ts"
            outside.write_text("export const value = 1\n", encoding="utf-8")
            (module / "linked.ts").symlink_to(outside)
            with self.assertRaises(validator.TopologyValidationError):
                validator._validate_function_source(
                    "import { value } from './linked.ts'\nvoid value\n",
                    str(source_path),
                    str(root),
                )

    def test_required_functions_sources_are_exact_git_visible_and_committed_with_head(self) -> None:
        expected_relative = tuple(validator.EXPECTED_FUNCTIONS_SOURCE_FILES)
        self.assertEqual(expected_relative, (
            "main/index.ts",
            "main/jwt.ts",
            "main/routing.ts",
            "main/jwt-test/index.ts",
        ))
        source_root = Path(validator.EXPECTED_FUNCTIONS_SOURCE_ROOT)
        actual_relative = tuple(sorted(
            path.relative_to(source_root).as_posix()
            for path in (source_root / "main").rglob("*.ts")
        ))
        self.assertEqual(actual_relative, tuple(sorted(expected_relative)))

        repository_paths = tuple(
            (source_root / relative_path).relative_to(ROOT).as_posix()
            for relative_path in expected_relative
        )
        visible = subprocess.run(
            [
                "git", "-C", str(ROOT), "ls-files", "--cached", "--others",
                "--exclude-standard", "--", *repository_paths,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
            timeout=10,
        )
        self.assertEqual(visible.returncode, 0, visible.stderr)
        self.assertEqual(
            tuple(sorted(line for line in visible.stdout.splitlines() if line)),
            tuple(sorted(repository_paths)),
            "required Edge sources must be tracked or visible to Git, never ignored",
        )
        head = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
        if head.returncode == 0:
            tracked = subprocess.run(
                ["git", "-C", str(ROOT), "ls-files", "--cached", "--", *repository_paths],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                text=True,
                timeout=10,
            )
            self.assertEqual(tracked.returncode, 0, tracked.stderr)
            self.assertEqual(
                tuple(sorted(line for line in tracked.stdout.splitlines() if line)),
                tuple(sorted(repository_paths)),
                "a repository with HEAD must track every required Edge source for clean checkout",
            )

    def test_functions_dispatch_errors_are_generic_and_do_not_log_paths_or_exceptions(self) -> None:
        source = (
            ROOT / "deploy" / "compose" / "supabase" / "volumes" /
            "functions" / "main" / "index.ts"
        ).read_text(encoding="utf-8")
        self.assertIn("JSON.stringify({ msg: 'Function unavailable' })", source)
        self.assertIn("console.error('function worker unavailable')", source)
        self.assertNotIn("e.toString()", source)
        self.assertNotIn("error.toString()", source)
        self.assertNotRegex(source, r"console\.(?:error|log)\([^\n]*(?:servicePath|req\.url|url\.pathname)")

    def test_projection_reserved_identifier_is_backtick_quoted_in_schema_and_go_sql(self) -> None:
        schema_source = Path(validator.EXPECTED_CLICKHOUSE_SCHEMA_SOURCE).read_text(encoding="utf-8")
        reporting_source = Path(validator.EXPECTED_REPORTING_GO_SOURCE).read_text(encoding="utf-8")
        validator._validate_projection_identifier_sources(schema_source, reporting_source)
        mutations = (
            (schema_source.replace("`projection` LowCardinality", "projection LowCardinality"), reporting_source),
            (schema_source.replace("    `projection`,", "    projection,"), reporting_source),
            (schema_source, reporting_source.replace(
                " (tenant_id,`projection`,projection_version,insert_id,",
                " (tenant_id,projection,projection_version,insert_id,",
            )),
            (schema_source, reporting_source.replace(
                " AND `projection`={projection:String} AND row_kind='data'",
                " AND projection={projection:String} AND row_kind='data'",
            )),
        )
        for index, (mutated_schema, mutated_reporting) in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(validator.TopologyValidationError):
                    validator._validate_projection_identifier_sources(mutated_schema, mutated_reporting)

    def test_missing_or_wildcard_host_ip_is_rejected_despite_label_spoof(self) -> None:
        for replacement in (None, "0.0.0.0"):
            with self.subTest(replacement=replacement):
                document = rendered_fixture("core")
                port = document["services"]["api-gw"]["ports"][0]  # type: ignore[index]
                if replacement is None:
                    del port["host_ip"]
                else:
                    port["host_ip"] = replacement
                document["services"]["api-gw"]["labels"] = {  # type: ignore[index]
                    "spoofed.port": "host_ip: 127.0.0.1; published: 54321"
                }
                self.assert_invalid(document)

    def test_extra_duplicate_and_udp_ports_are_rejected(self) -> None:
        fixtures = []
        duplicate = rendered_fixture("core")
        duplicate["services"]["api-gw"]["ports"].append(  # type: ignore[index]
            copy.deepcopy(duplicate["services"]["api-gw"]["ports"][0])  # type: ignore[index]
        )
        fixtures.append(duplicate)

        extra = rendered_fixture("core")
        extra["services"]["seed-runner"]["ports"] = [  # type: ignore[index]
            {
                "host_ip": "127.0.0.1",
                "target": 9999,
                "published": "9999",
                "protocol": "tcp",
                "mode": "ingress",
            }
        ]
        fixtures.append(extra)

        udp = rendered_fixture("core")
        udp["services"]["smpp-server"]["ports"][0]["protocol"] = "udp"  # type: ignore[index]
        fixtures.append(udp)

        for index, document in enumerate(fixtures):
            with self.subTest(index=index):
                self.assert_invalid(document)

    def test_target_published_mode_and_extra_port_fields_are_rejected(self) -> None:
        mutations = (
            ("target", 8001),
            ("published", "154321"),
            ("mode", "host"),
            ("name", "spoofed-label"),
        )
        for field, value in mutations:
            with self.subTest(field=field):
                document = rendered_fixture("core")
                document["services"]["api-gw"]["ports"][0][field] = value  # type: ignore[index]
                self.assert_invalid(document)

    def test_test_profile_requires_exact_ephemeral_published_fields(self) -> None:
        document = rendered_fixture("test")
        document["services"]["api-gw"]["ports"][0]["published"] = "54321"  # type: ignore[index]
        self.assert_invalid(document, "test")

        document = rendered_fixture("test")
        self.assertNotIn("ports", document["services"]["provider-gateway"])  # type: ignore[index]
        document["services"]["provider-gateway"]["ports"] = [  # type: ignore[index]
            {
                "host_ip": "127.0.0.1",
                "target": 8084,
                "published": "58084",
                "protocol": "tcp",
                "mode": "ingress",
            }
        ]
        self.assert_invalid(document, "test")

    def test_test_profile_postgres_wrapper_and_tmpfs_are_exact(self) -> None:
        field_mutations = (
            ("image", "supabase/postgres:17.6.1.136"),
            ("pull_policy", "missing"),
            ("restart", "unless-stopped"),
            ("entrypoint", ["docker-entrypoint.sh"]),
            ("command", ["postgres"]),
            (
                "tmpfs",
                [
                    "/var/lib/postgresql/data:rw,nosuid,size=1g",
                    "/etc/postgresql-custom:rw,nosuid,nodev,noexec,size=16m",
                ],
            ),
            ("user", "100:101"),
        )
        for field, value in field_mutations:
            with self.subTest(field=field):
                document = rendered_fixture("test")
                document["services"]["db"][field] = value  # type: ignore[index]
                self.assert_invalid(document, "test")

        for field, value in (
            ("context", "/tmp/not-current-source"),
            ("dockerfile", "deploy/compose/Dockerfile.backend"),
        ):
            with self.subTest(build_field=field):
                document = rendered_fixture("test")
                document["services"]["db"]["build"][field] = value  # type: ignore[index]
                self.assert_invalid(document, "test")

        document = rendered_fixture("test")
        document["services"]["db"]["volumes"][0] = {  # type: ignore[index]
            "type": "volume",
            "source": "db-config",
            "target": "/etc/postgresql-custom",
            "volume": {},
        }
        self.assert_invalid(document, "test")

        document = rendered_fixture("test")
        document["services"]["db"]["volumes"].pop()  # type: ignore[index]
        self.assert_invalid(document, "test")

        document = rendered_fixture("core")
        document["services"]["db"]["image"] = validator.EXPECTED_TEST_DB_IMAGE  # type: ignore[index]
        self.assert_invalid(document, "core")

    def test_host_network_mode_cannot_bypass_the_port_allowlist(self) -> None:
        document = rendered_fixture("core")
        document["services"]["seed-runner"]["network_mode"] = "host"  # type: ignore[index]
        document["services"]["seed-runner"]["labels"] = {  # type: ignore[index]
            "spoofed.port": "127.0.0.1:54321:8000"
        }
        self.assert_invalid(document)

    def test_only_exact_full_profile_webhook_sidecar_network_mode_is_allowed(self) -> None:
        mutations: list[dict[str, object]] = []

        wrong_target = rendered_fixture("full")
        wrong_target["services"]["local-webhook-receiver"][  # type: ignore[index]
            "network_mode"
        ] = "service:unknown-helper"
        mutations.append(wrong_target)

        host_mode = rendered_fixture("full")
        host_mode["services"]["local-webhook-receiver"]["network_mode"] = "host"  # type: ignore[index]
        mutations.append(host_mode)

        attached_network = rendered_fixture("full")
        attached_network["services"]["local-webhook-receiver"]["networks"] = {  # type: ignore[index]
            "default": None
        }
        mutations.append(attached_network)

        spoofed_name = rendered_fixture("full")
        spoofed_name["services"]["seed-runner"][  # type: ignore[index]
            "network_mode"
        ] = "service:pipeline-webhook"
        mutations.append(spoofed_name)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                self.assert_invalid(document, "full")

        full = rendered_fixture("full")
        for profile in ("core", "test", "observability", "offline"):
            with self.subTest(profile=profile):
                document = rendered_fixture(profile)
                for service_name in validator.LOCAL_WEBHOOK_SERVICES:
                    document["services"][service_name] = copy.deepcopy(  # type: ignore[index]
                        full["services"][service_name]  # type: ignore[index]
                    )
                self.assert_invalid(document, profile)

    def test_local_ingress_driver_options_and_internal_are_exact(self) -> None:
        documents = []
        wrong_driver = rendered_fixture("core")
        wrong_driver["networks"]["local_ingress"]["driver"] = "overlay"  # type: ignore[index]
        documents.append(wrong_driver)

        masquerading = rendered_fixture("core")
        masquerading["networks"]["local_ingress"]["driver_opts"] = {  # type: ignore[index]
            "com.docker.network.bridge.enable_ip_masquerade": "true"
        }
        documents.append(masquerading)

        extra_option = rendered_fixture("core")
        extra_option["networks"]["local_ingress"]["driver_opts"][  # type: ignore[index]
            "com.docker.network.bridge.host_binding_ipv4"
        ] = "127.0.0.1"
        documents.append(extra_option)

        internal = rendered_fixture("core")
        internal["networks"]["local_ingress"]["internal"] = True  # type: ignore[index]
        documents.append(internal)

        for index, document in enumerate(documents):
            with self.subTest(index=index):
                self.assert_invalid(document)

    def test_local_ingress_attachment_set_is_exact_despite_label_spoof(self) -> None:
        missing = rendered_fixture("core")
        del missing["services"]["api-gw"]["networks"]["local_ingress"]  # type: ignore[index]
        missing["services"]["api-gw"]["labels"] = {"spoofed.network": "local_ingress:"}  # type: ignore[index]
        self.assert_invalid(missing)

        extra = rendered_fixture("core")
        extra["services"]["seed-runner"]["networks"]["local_ingress"] = None  # type: ignore[index]
        self.assert_invalid(extra)

    def test_network_inventory_is_exact_internal_and_non_attachable(self) -> None:
        mutations: list[dict[str, object]] = []

        public_default = rendered_fixture("core")
        public_default["networks"]["default"]["internal"] = False  # type: ignore[index]
        mutations.append(public_default)

        external = rendered_fixture("core")
        external["networks"]["external_escape"] = {"external": True}  # type: ignore[index]
        external["services"]["seed-runner"]["networks"]["external_escape"] = None  # type: ignore[index]
        mutations.append(external)

        arbitrary = rendered_fixture("core")
        arbitrary["networks"]["arbitrary_bridge"] = {"driver": "bridge", "internal": True}  # type: ignore[index]
        arbitrary["services"]["seed-runner"]["networks"]["arbitrary_bridge"] = None  # type: ignore[index]
        mutations.append(arbitrary)

        attachable = rendered_fixture("core")
        attachable["networks"]["default"]["attachable"] = True  # type: ignore[index]
        mutations.append(attachable)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                self.assert_invalid(document)

    def test_runtime_privilege_capability_device_and_socket_escapes_are_rejected(self) -> None:
        mutations: list[dict[str, object]] = []
        for field, value in (
            ("privileged", True),
            ("privileged", "false"),
            ("use_api_socket", True),
            ("pid", "host"),
            ("ipc", "host"),
            ("uts", "host"),
            ("userns_mode", "host"),
            ("cgroup", "host"),
            ("cgroup_parent", "/"),
            ("devices", ["/dev/kvm:/dev/kvm"]),
            ("device_cgroup_rules", ["c 10:232 rwm"]),
            ("group_add", ["docker"]),
        ):
            document = rendered_fixture("core")
            document["services"]["seed-runner"][field] = value  # type: ignore[index]
            mutations.append(document)

        for capabilities in (["NET_ADMIN"], ["SYS_ADMIN"], ["NET_BIND_SERVICE"]):
            document = rendered_fixture("core")
            document["services"]["seed-runner"]["cap_add"] = capabilities  # type: ignore[index]
            mutations.append(document)

        wrong_gateway_capability = rendered_fixture("core")
        wrong_gateway_capability["services"]["local-gateway"]["cap_add"] = ["NET_ADMIN"]  # type: ignore[index]
        mutations.append(wrong_gateway_capability)

        for source in ("/var/run/docker.sock", "/run/docker.sock", "/var/run", "/run", "/"):
            document = rendered_fixture("core")
            document["services"]["seed-runner"]["volumes"] = [  # type: ignore[index]
                {
                    "type": "bind",
                    "source": source,
                    "target": "/fixture/socket",
                    "read_only": True,
                    "bind": {},
                }
            ]
            mutations.append(document)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                self.assert_invalid(document)

        allowed = rendered_fixture("core")
        allowed["services"]["local-gateway"]["cap_add"] = ["NET_BIND_SERVICE"]  # type: ignore[index]
        validator.validate_document(allowed, "core")

    def test_required_service_image_and_rendered_policy_drift_are_rejected(self) -> None:
        documents = []

        missing_service = rendered_fixture("core")
        del missing_service["services"]["campaign-scheduler"]  # type: ignore[index]
        documents.append(missing_service)

        floating_image = rendered_fixture("core")
        floating_image["services"]["seed-runner"]["image"] = (  # type: ignore[index]
            "registry.invalid/decoy:latest@sha256:" + "0" * 64
        )
        documents.append(floating_image)

        wrong_buckets = rendered_fixture("core")
        wrong_buckets["services"]["message-api"]["environment"]["S3_BUCKETS"] = (  # type: ignore[index]
            "tenant-documents,spoofed"
        )
        documents.append(wrong_buckets)

        missing_object_lock = rendered_fixture("core")
        missing_object_lock["services"]["object-store-init"]["command"] = [  # type: ignore[index]
            "for bucket in tenant-documents imports-quarantine exports kep-evidence branding media-assets; do :; done"
        ]
        documents.append(missing_object_lock)

        wrong_spool = rendered_fixture("core")
        wrong_spool["services"]["control-api"]["tmpfs"] = [  # type: ignore[index]
            "/tmp:rw,noexec,nosuid,size=1g"
        ]
        documents.append(wrong_spool)

        legacy_clamav = rendered_fixture("full")
        legacy_clamav["services"]["clamav"]["image"] = "clamav/clamav:1.5.4"  # type: ignore[index]
        documents.append(legacy_clamav)

        amd64_clamav = rendered_fixture("full")
        amd64_clamav["services"]["clamav"]["platform"] = "linux/amd64"  # type: ignore[index]
        documents.append(amd64_clamav)

        for index, document in enumerate(documents):
            with self.subTest(index=index):
                profile = "full" if "clamav" in document["services"] else "core"  # type: ignore[operator]
                self.assert_invalid(document, profile)

    def test_profile_specific_telemetry_and_worker_policy_is_structural(self) -> None:
        collector_writable = rendered_fixture("observability")
        collector_writable["services"]["otel-collector"]["volumes"][0][  # type: ignore[index]
            "read_only"
        ] = False
        self.assert_invalid(collector_writable, "observability")

        storage_superuser = rendered_fixture("full")
        storage_superuser["services"]["storage-scan-worker"]["environment"][  # type: ignore[index]
            "DATABASE_URL"
        ] = "postgres://postgres:fixture@db:5432/postgres"
        self.assert_invalid(storage_superuser, "full")

        missing_storage = rendered_fixture("test")
        del missing_storage["services"]["storage-scan-worker"]  # type: ignore[index]
        self.assert_invalid(missing_storage, "test")

    def test_mock_provider_type_and_canonical_id_cannot_drift(self) -> None:
        mutations: list[dict[str, object]] = []
        wrong_gateway_id = rendered_fixture("full")
        wrong_gateway_id["services"]["provider-gateway"]["environment"][  # type: ignore[index]
            "PROVIDER_ID"
        ] = "mock"
        mutations.append(wrong_gateway_id)

        conflated_mode = rendered_fixture("full")
        conflated_mode["services"]["provider-gateway"]["environment"][  # type: ignore[index]
            "PROVIDER_MODE"
        ] = validator.CANONICAL_LOCAL_PROVIDER_ID
        mutations.append(conflated_mode)

        missing_maintenance_tenant = rendered_fixture("full")
        del missing_maintenance_tenant["services"]["provider-gateway"]["environment"][  # type: ignore[index]
            "PROVIDER_MAINTENANCE_TENANT_ID"
        ]
        mutations.append(missing_maintenance_tenant)

        wrong_maintenance_tenant = rendered_fixture("full")
        wrong_maintenance_tenant["services"]["provider-gateway"]["environment"][  # type: ignore[index]
            "PROVIDER_MAINTENANCE_TENANT_ID"
        ] = "40000000-0000-4000-8000-00000000000b"
        mutations.append(wrong_maintenance_tenant)

        for service_name in validator.PIPELINE_PROVIDER_SERVICES:
            changed_stage = rendered_fixture("full")
            changed_stage["services"][service_name]["environment"][  # type: ignore[index]
                "PIPELINE_PROVIDER_ID"
            ] = "f2000000-0000-4000-8000-000000000099"
            mutations.append(changed_stage)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                self.assert_invalid(document, "full")

    def test_webhook_worker_and_receiver_fail_closed_on_security_drift(self) -> None:
        mutations: list[dict[str, object]] = []

        missing_receiver = rendered_fixture("full")
        del missing_receiver["services"]["local-webhook-receiver"]  # type: ignore[index]
        mutations.append(missing_receiver)

        root_user = rendered_fixture("full")
        root_user["services"]["pipeline-webhook"]["user"] = "0:0"  # type: ignore[index]
        mutations.append(root_user)

        writable_receiver = rendered_fixture("full")
        writable_receiver["services"]["local-webhook-receiver"][  # type: ignore[index]
            "read_only"
        ] = False
        mutations.append(writable_receiver)

        privileged_receiver = rendered_fixture("full")
        privileged_receiver["services"]["local-webhook-receiver"][  # type: ignore[index]
            "cap_add"
        ] = ["NET_ADMIN"]
        mutations.append(privileged_receiver)

        published_receiver = rendered_fixture("full")
        published_receiver["services"]["local-webhook-receiver"]["ports"] = [  # type: ignore[index]
            {
                "host_ip": "127.0.0.1",
                "target": 18088,
                "published": "18088",
                "protocol": "tcp",
                "mode": "ingress",
            }
        ]
        mutations.append(published_receiver)

        environment_secret = rendered_fixture("full")
        environment_secret["services"]["local-webhook-receiver"][  # type: ignore[index]
            "environment"
        ] = {"WEBHOOK_SIGNING_KEY": "must-not-be-an-environment-value"}
        mutations.append(environment_secret)

        worker_secret = rendered_fixture("full")
        worker_secret["services"]["pipeline-webhook"]["environment"][  # type: ignore[index]
            "WEBHOOK_SECRET_KEY"
        ] = "must-not-be-an-environment-value"
        mutations.append(worker_secret)

        superuser = rendered_fixture("full")
        superuser["services"]["pipeline-webhook"]["environment"][  # type: ignore[index]
            "DATABASE_URL"
        ] = "postgres://postgres:unsafe@db:5432/postgres?sslmode=disable"
        mutations.append(superuser)

        broad_egress = rendered_fixture("full")
        broad_egress["services"]["pipeline-webhook"]["environment"][  # type: ignore[index]
            "EGRESS_ALLOWED_HOSTS"
        ] = "127.0.0.1,receiver.internal"
        mutations.append(broad_egress)

        writable_secret = rendered_fixture("full")
        writable_secret["services"]["pipeline-webhook"]["volumes"][0][  # type: ignore[index]
            "read_only"
        ] = False
        mutations.append(writable_secret)

        cycle = rendered_fixture("full")
        cycle["services"]["pipeline-webhook"]["depends_on"][  # type: ignore[index]
            "local-webhook-receiver"
        ] = {"condition": "service_healthy"}
        mutations.append(cycle)

        changed_health = rendered_fixture("full")
        changed_health["services"]["local-webhook-receiver"]["healthcheck"][  # type: ignore[index]
            "test"
        ] = ["CMD-SHELL", "true"]
        mutations.append(changed_health)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(validator.TopologyValidationError) as captured:
                    validator.validate_document(document, "full")
                self.assertNotIn("must-not-be-an-environment-value", str(captured.exception))

    def test_core_rejects_every_full_profile_clickhouse_surface(self) -> None:
        full = rendered_fixture("full")
        for service_name in (
            "storage-scan-worker",
            "report-worker",
            "archive-worker",
            "clickhouse",
            "clickhouse-schema-init",
        ):
            with self.subTest(service=service_name):
                document = rendered_fixture("core")
                document["services"][service_name] = copy.deepcopy(  # type: ignore[index]
                    full["services"][service_name]  # type: ignore[index]
                )
                self.assert_invalid(document)

    def test_report_worker_requires_real_bounded_clickhouse_topology(self) -> None:
        mutations = []

        native_dsn = rendered_fixture("full")
        native_dsn["services"]["report-worker"]["environment"][  # type: ignore[index]
            "CLICKHOUSE_DSN"
        ] = "clickhouse://sms:fixture-clickhouse-password@clickhouse:9000/sms"
        mutations.append(native_dsn)

        query_dsn = rendered_fixture("full")
        query_dsn["services"]["report-worker"]["environment"][  # type: ignore[index]
            "CLICKHOUSE_DSN"
        ] += "?allow_experimental=1"
        mutations.append(query_dsn)

        noncanonical_dsn = rendered_fixture("full")
        noncanonical_dsn["services"]["report-worker"]["environment"][  # type: ignore[index]
            "CLICKHOUSE_DSN"
        ] = "http://sms:fixture-clickhouse-password@clickhouse:08123/sms"
        mutations.append(noncanonical_dsn)

        control_dsn = rendered_fixture("full")
        control_dsn["services"]["report-worker"]["environment"][  # type: ignore[index]
            "CLICKHOUSE_DSN"
        ] += "\n"
        mutations.append(control_dsn)

        wrong_password = rendered_fixture("full")
        wrong_password["services"]["report-worker"]["environment"][  # type: ignore[index]
            "CLICKHOUSE_DSN"
        ] = "http://sms:different@clickhouse:8123/sms"
        mutations.append(wrong_password)

        missing_schema_dependency = rendered_fixture("full")
        del missing_schema_dependency["services"]["report-worker"]["depends_on"][  # type: ignore[index]
            "clickhouse-schema-init"
        ]
        mutations.append(missing_schema_dependency)

        wrong_schema_condition = rendered_fixture("full")
        wrong_schema_condition["services"]["report-worker"]["depends_on"][  # type: ignore[index]
            "clickhouse-schema-init"
        ]["condition"] = "service_started"
        mutations.append(wrong_schema_condition)

        writable_schema = rendered_fixture("full")
        writable_schema["services"]["clickhouse-schema-init"]["read_only"] = False  # type: ignore[index]
        mutations.append(writable_schema)

        writable_mount = rendered_fixture("full")
        writable_mount["services"]["clickhouse-schema-init"]["volumes"][0][  # type: ignore[index]
            "read_only"
        ] = False
        mutations.append(writable_mount)

        changed_command = rendered_fixture("full")
        changed_command["services"]["clickhouse-schema-init"]["command"][0] += (  # type: ignore[index]
            "\nSELECT 1"
        )
        mutations.append(changed_command)

        for index, document in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(validator.TopologyValidationError) as captured:
                    validator.validate_document(document, "full")
                self.assertNotIn("fixture-clickhouse-password", str(captured.exception))

    def test_verify_script_has_only_the_bounded_full_render_path(self) -> None:
        source = VERIFY_PATH.read_text(encoding="utf-8")
        self.assertEqual(source.count("config --format json"), 1)
        self.assertEqual(source.count('"$SCRIPT_DIR/compose.sh"'), 1)
        self.assertIn("--producer", source)
        self.assertNotIn('=$("$SCRIPT_DIR/compose.sh"', source)
        self.assertNotRegex(
            source,
            r"\b[A-Za-z_][A-Za-z0-9_]*=\$\([^)]*compose\.sh",
        )
        self.assertNotIn("config --quiet", source)
        self.assertNotIn("config --images", source)
        self.assertNotIn("config --services", source)

    def test_cli_never_echoes_malformed_json_or_secret_sentinel(self) -> None:
        sentinel = "DO_NOT_ECHO_CONFIG_OR_SECRET_BODY"
        result = subprocess.run(
            [sys.executable, str(VALIDATOR_PATH), "--profile", "core"],
            input=("{\"services\":{\"secret\":\"" + sentinel).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertNotIn(sentinel.encode(), combined)
        self.assertNotIn(b'"services"', combined)

    def test_producer_output_is_retained_only_through_max_plus_one(self) -> None:
        sentinel = "DO_NOT_ECHO_OVERSIZED_RENDERED_CONFIG"
        source = (
            "import sys\n"
            f"sys.stdout.buffer.write({sentinel.encode()!r})\n"
            f"sys.stdout.buffer.write(b'x' * ({validator.MAX_RENDERED_BYTES} + 1))\n"
            "sys.stdout.buffer.flush()\n"
        )
        result = run_validator_producer(source)
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn(b"exceeds the size limit", combined)
        self.assertNotIn(sentinel.encode(), combined)

    def test_nonzero_producer_status_wins_over_complete_valid_json(self) -> None:
        payload = json.dumps(rendered_fixture("core"), separators=(",", ":"))
        source = (
            "import sys\n"
            f"sys.stdout.write({payload!r})\n"
            "sys.stdout.flush()\n"
            "raise SystemExit(23)\n"
        )
        result = run_validator_producer(source)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"producer exited non-zero", result.stderr)
        self.assertNotIn(payload.encode(), result.stdout + result.stderr)

    def test_nonzero_producer_status_wins_over_partial_json(self) -> None:
        partial = '{"services":{"partial":'
        source = (
            "import sys\n"
            f"sys.stdout.write({partial!r})\n"
            "sys.stdout.flush()\n"
            "raise SystemExit(24)\n"
        )
        result = run_validator_producer(source)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"producer exited non-zero", result.stderr)
        self.assertNotIn(partial.encode(), result.stdout + result.stderr)

    def test_producer_stderr_and_rendered_secret_bodies_are_never_echoed(self) -> None:
        sentinel = "DO_NOT_ECHO_PRODUCER_STDERR_OR_JSON_SECRET"
        payload = json.dumps(rendered_fixture("core"), separators=(",", ":"))
        source = (
            "import sys\n"
            f"sys.stdout.write({payload!r})\n"
            f"sys.stderr.write({sentinel!r})\n"
        )
        result = run_validator_producer(source)
        self.assertEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertNotIn(sentinel.encode(), combined)
        self.assertNotIn(payload.encode(), combined)


if __name__ == "__main__":
    unittest.main()
