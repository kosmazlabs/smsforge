#!/usr/bin/env python3
"""Validate security-relevant policy in one bounded rendered Compose JSON."""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import selectors
import signal
import subprocess
import sys
from typing import Any
from urllib.parse import urlsplit


MAX_RENDERED_BYTES = 32 * 1024 * 1024
FIXED_PROFILES = frozenset({"core", "full", "observability", "offline"})
ALL_PROFILES = FIXED_PROFILES | {"test"}
EXPECTED_SERVICES_BY_PROFILE = {
    "core": frozenset("api-gw auth campaign-scheduler control-api db imgproxy integration-gateway local-auth-user-runner local-gateway media-gateway message-api migration-runner object-store object-store-init pipeline-worker provider-gateway redis redpanda redpanda-topic-init rest runtime-role-runner seed-runner smpp-server storage supavisor web".split()),
    "full": frozenset("api-gw archive-worker auth billing-worker campaign-scheduler clamav clickhouse clickhouse-schema-init control-api db functions imgproxy integration-gateway local-auth-user-runner local-gateway local-webhook-receiver mailpit media-gateway message-api meta migration-runner object-store object-store-init pipeline-webhook pipeline-worker provider-gateway quote-worker realtime redis redpanda redpanda-topic-init report-worker rest routing-worker runtime-role-runner seed-runner smpp-server storage storage-scan-worker studio supavisor web".split()),
    "test": frozenset("api-gw archive-worker auth billing-worker campaign-scheduler clamav clickhouse clickhouse-schema-init control-api db functions imgproxy integration-gateway local-auth-user-runner local-gateway mailpit media-gateway message-api migration-runner object-store object-store-init pipeline-worker provider-gateway quote-worker realtime redis redpanda redpanda-topic-init report-worker rest routing-worker runtime-role-runner seed-runner smpp-server storage storage-scan-worker supavisor web".split()),
    "observability": frozenset("alertmanager api-gw archive-worker auth billing-worker campaign-scheduler clamav clickhouse clickhouse-schema-init control-api db functions grafana imgproxy integration-gateway local-auth-user-runner local-gateway loki mailpit media-gateway message-api meta migration-runner object-store object-store-init otel-collector pipeline-worker prometheus provider-gateway quote-worker realtime redis redpanda redpanda-topic-init report-worker rest routing-worker runtime-role-runner seed-runner smpp-server storage storage-scan-worker studio supavisor tempo web".split()),
    "offline": frozenset("alertmanager api-gw archive-worker auth billing-worker campaign-scheduler clamav clickhouse clickhouse-schema-init control-api db functions grafana imgproxy integration-gateway local-auth-user-runner local-gateway loki mailpit media-gateway message-api meta migration-runner object-store object-store-init otel-collector pipeline-worker prometheus provider-gateway quote-worker realtime redis redpanda redpanda-topic-init report-worker rest routing-worker runtime-role-runner seed-runner smpp-server storage storage-scan-worker studio supavisor tempo web".split()),
}
APPLICATION_SERVICE_IMAGES = {
    "control-api": "control-api",
    "message-api": "message-api",
    "pipeline-worker": "pipeline-worker",
    "storage-scan-worker": "pipeline-worker",
    "quote-worker": "pipeline-worker",
    "billing-worker": "pipeline-worker",
    "routing-worker": "pipeline-worker",
    "campaign-scheduler": "pipeline-worker",
    "report-worker": "pipeline-worker",
    "archive-worker": "pipeline-worker",
    "pipeline-webhook": "pipeline-worker",
    "provider-gateway": "provider-gateway",
    "smpp-server": "smpp-server",
    "integration-gateway": "integration-gateway",
    "media-gateway": "media-gateway",
    "web": "web",
}
LOCAL_INGRESS_SERVICES = frozenset(
    {"api-gw", "local-gateway", "provider-gateway", "smpp-server", "supavisor"}
)
REQUIRED_SERVICES = frozenset(
    {
        "db",
        "auth",
        "migration-runner",
        "runtime-role-runner",
        "local-auth-user-runner",
        "seed-runner",
        "redpanda-topic-init",
        "rest",
        "web",
        "campaign-scheduler",
        "provider-gateway",
        "message-api",
        "control-api",
        "integration-gateway",
        "media-gateway",
        "object-store-init",
    }
)
OBSERVABILITY_SERVICES = frozenset({"otel-collector", "prometheus", "tempo"})
PIPELINE_PROVIDER_SERVICES = frozenset({"quote-worker", "routing-worker"})
LOCAL_WEBHOOK_SERVICES = frozenset({"pipeline-webhook", "local-webhook-receiver"})
EXPECTED_NETWORKS = frozenset({"default", "local_ingress"})
CAP_ADD_ALLOWLIST = {"local-gateway": ["NET_BIND_SERVICE"]}
CANONICAL_LOCAL_PROVIDER_ID = "f2000000-0000-4000-8000-000000000001"
CANONICAL_LOCAL_MAINTENANCE_TENANT_ID = "40000000-0000-4000-8000-00000000000a"
EXPECTED_CLAMAV_IMAGE = "clamav/clamav-debian:1.5.4"
EXPECTED_TEST_DB_IMAGE = "sms-platform-local/postgres-test:17.6.1.136"
EXPECTED_TEST_DB_BUILD_CONTEXT = os.path.realpath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")
)
EXPECTED_TEST_DB_DOCKERFILE = "deploy/compose/Dockerfile.postgres-test"
EXPECTED_TEST_DB_ENTRYPOINT = ["/usr/local/bin/sms-test-postgres-entrypoint.sh"]
EXPECTED_TEST_DB_TMPFS = [
    "/var/lib/postgresql/data:rw,nosuid,size=1g",
    "/etc/postgresql-custom:rw,nosuid,nodev,noexec,uid=100,gid=101,mode=0755,size=16m",
]
EXPECTED_TEST_DB_COMMAND = [
    "postgres",
    "-c",
    "config_file=/etc/postgresql/postgresql.conf",
    "-c",
    "log_min_messages=fatal",
]
EXPECTED_TEST_DB_INIT_TARGETS = frozenset(
    {
        "/docker-entrypoint-initdb.d/migrations/99-realtime.sql",
        "/docker-entrypoint-initdb.d/init-scripts/98-webhooks.sql",
        "/docker-entrypoint-initdb.d/init-scripts/99-roles.sql",
        "/docker-entrypoint-initdb.d/init-scripts/99-jwt.sql",
        "/docker-entrypoint-initdb.d/migrations/97-_supabase.sql",
        "/docker-entrypoint-initdb.d/migrations/99-logs.sql",
        "/docker-entrypoint-initdb.d/migrations/99-pooler.sql",
    }
)

EXPECTED_CLAMAV_PROFILES = ["full", "test", "observability", "offline"]
EXPECTED_MEDIA_GATEWAY_PROFILES = ["core", "full", "test", "observability", "offline"]
EXPECTED_MEDIA_GATEWAY_ENVIRONMENT_KEYS = frozenset(
    {
        "APP_ENV",
        "APP_VERSION",
        "HTTP_ADDR",
        "DEPLOYMENT_ID",
        "SITE_ID",
        "SITE_ROLE",
        "JURISDICTION_PROFILE",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_TRACES_SAMPLER_ARG",
        "OTEL_METRIC_EXPORT_INTERVAL",
        "SHUTDOWN_TIMEOUT",
        "DMD_MODE",
    }
)
APPLICATION_BUCKETS = (
    "tenant-documents,imports-quarantine,exports,kep-evidence,audit-evidence,branding,media-assets"
)
FLOATING_IMAGE_TAG = re.compile(r":(?:latest|stable|edge|dev-container)(?:@|$)")

# service, host_ip, target, published, protocol, mode
FIXED_PORTS = (
    ("api-gw", "127.0.0.1", 8000, "54321", "tcp", "ingress"),
    ("local-gateway", "127.0.0.1", 8080, "8080", "tcp", "ingress"),
    ("provider-gateway", "127.0.0.1", 8084, "58084", "tcp", "ingress"),
    ("smpp-server", "127.0.0.1", 2775, "2775", "tcp", "ingress"),
    ("supavisor", "127.0.0.1", 5432, "54322", "tcp", "ingress"),
    ("supavisor", "127.0.0.1", 6543, "6543", "tcp", "ingress"),
)
TEST_PORTS = tuple(
    (
        service,
        host_ip,
        target,
        None if service in {"api-gw", "local-gateway", "supavisor"} else published,
        protocol,
        mode,
    )
    for service, host_ip, target, published, protocol, mode in FIXED_PORTS
    if service != "provider-gateway"
)


class TopologyValidationError(ValueError):
    """A rendered document does not match the reviewed local topology."""


def _expect_mapping(value: Any, error: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TopologyValidationError(error)
    return value


def _normalize_port(service_name: str, value: Any) -> tuple[str, str, int, str | None, str, str]:
    port = _expect_mapping(value, "port entry is not an object")
    required_keys = {"host_ip", "target", "protocol", "mode"}
    allowed_keys = required_keys | {"published"}
    if not required_keys.issubset(port) or not set(port).issubset(allowed_keys):
        raise TopologyValidationError("port entry fields do not match the exact contract")

    host_ip = port["host_ip"]
    target = port["target"]
    published = port.get("published")
    protocol = port["protocol"]
    mode = port["mode"]
    if not isinstance(host_ip, str) or not host_ip:
        raise TopologyValidationError("published port has no explicit host IP")
    if type(target) is not int:
        raise TopologyValidationError("published port target is not an integer")
    if published is not None and not isinstance(published, str):
        raise TopologyValidationError("published port value has an invalid type")
    if not isinstance(protocol, str) or not isinstance(mode, str):
        raise TopologyValidationError("published port protocol or mode has an invalid type")
    return service_name, host_ip, target, published, protocol, mode


def _validate_ports(services: dict[str, Any], profile: str) -> None:
    actual: list[tuple[str, str, int, str | None, str, str]] = []
    for service_name, raw_service in services.items():
        if not isinstance(service_name, str):
            raise TopologyValidationError("service name is invalid")
        service = _expect_mapping(raw_service, "service entry is not an object")
        if "ports" not in service:
            continue
        ports = service["ports"]
        if not isinstance(ports, list):
            raise TopologyValidationError("service ports are not an array")
        for port in ports:
            actual.append(_normalize_port(service_name, port))

    expected = TEST_PORTS if profile == "test" else FIXED_PORTS
    if collections.Counter(actual) != collections.Counter(expected):
        raise TopologyValidationError("published port topology does not match the exact profile allowlist")


def _validate_network_modes(services: dict[str, Any], profile: str) -> None:
    for service_name, raw_service in services.items():
        service = _expect_mapping(raw_service, "service entry is not an object")
        network_mode = service.get("network_mode")
        if network_mode in (None, ""):
            continue
        if (
            profile == "full"
            and service_name == "local-webhook-receiver"
            and network_mode == "service:pipeline-webhook"
            and "networks" not in service
        ):
            continue
        raise TopologyValidationError("service network_mode is not permitted")


def _validate_network_inventory(networks: dict[str, Any]) -> None:
    if set(networks) != EXPECTED_NETWORKS:
        raise TopologyValidationError("rendered network inventory does not match the exact allowlist")

    default = _expect_mapping(networks.get("default"), "networks.default is missing or invalid")
    if default.get("internal") is not True:
        raise TopologyValidationError("networks.default.internal must be true")

    for raw_network in networks.values():
        network = _expect_mapping(raw_network, "rendered network entry is not an object")
        if network.get("external", False) is not False:
            raise TopologyValidationError("external Compose networks are not permitted")
        if network.get("attachable", False) is not False:
            raise TopologyValidationError("attachable Compose networks are not permitted")


def _bind_source_reaches_docker_socket(source: Any) -> bool:
    if not isinstance(source, str) or not source.startswith("/") or _contains_control(source):
        return False
    normalized = os.path.normpath(source)
    for socket_path in ("/var/run/docker.sock", "/run/docker.sock"):
        if normalized == socket_path or socket_path.startswith(normalized.rstrip("/") + "/"):
            return True
    return False


def _validate_runtime_escape_controls(services: dict[str, Any]) -> None:
    forbidden_runtime_fields = (
        "pid",
        "ipc",
        "uts",
        "userns_mode",
        "cgroup",
        "cgroup_parent",
        "devices",
        "device_cgroup_rules",
        "group_add",
    )
    for service_name, raw_service in services.items():
        service = _expect_mapping(raw_service, "service entry is not an object")
        if service.get("privileged") not in (None, False):
            raise TopologyValidationError("privileged Compose services are not permitted")
        if service.get("use_api_socket") not in (None, False):
            raise TopologyValidationError("Compose API socket access is not permitted")
        if any(service.get(field) not in (None, "", [], {}) for field in forbidden_runtime_fields):
            raise TopologyValidationError("service runtime namespace or device escape is not permitted")

        cap_add = service.get("cap_add")
        if cap_add not in (None, []) and cap_add != CAP_ADD_ALLOWLIST.get(service_name):
            raise TopologyValidationError("service added capabilities do not match the exact allowlist")

        volumes = service.get("volumes", [])
        if not isinstance(volumes, list):
            raise TopologyValidationError("service volumes are not an array")
        for raw_volume in volumes:
            if not isinstance(raw_volume, dict):
                continue
            if raw_volume.get("type") == "bind" and _bind_source_reaches_docker_socket(
                raw_volume.get("source")
            ):
                raise TopologyValidationError("Docker API socket bind paths are not permitted")


def _validate_local_ingress(services: dict[str, Any], networks: dict[str, Any]) -> None:
    local_ingress = _expect_mapping(
        networks.get("local_ingress"), "networks.local_ingress is missing or invalid"
    )
    if local_ingress.get("driver") != "bridge":
        raise TopologyValidationError("networks.local_ingress.driver must be bridge")
    if local_ingress.get("driver_opts") != {
        "com.docker.network.bridge.enable_ip_masquerade": "false"
    }:
        raise TopologyValidationError("networks.local_ingress.driver_opts do not match the exact contract")
    # Compose omits an explicit false value from normalized JSON. Both omitted
    # and the JSON boolean false have the same reviewed, non-internal meaning.
    if local_ingress.get("internal", False) is not False:
        raise TopologyValidationError("networks.local_ingress.internal must be false")

    attached: set[str] = set()
    for service_name, raw_service in services.items():
        service = _expect_mapping(raw_service, "service entry is not an object")
        service_networks = service.get("networks", {})
        if not isinstance(service_networks, dict):
            raise TopologyValidationError("rendered service networks are not an object")
        if "local_ingress" in service_networks:
            attached.add(service_name)
    if attached != LOCAL_INGRESS_SERVICES:
        raise TopologyValidationError("local_ingress service attachments do not match the exact allowlist")


def _service(services: dict[str, Any], name: str) -> dict[str, Any]:
    return _expect_mapping(services.get(name), "required rendered service is missing or invalid")


def _environment(service: dict[str, Any]) -> dict[str, Any]:
    return _expect_mapping(service.get("environment"), "service environment is missing or invalid")


EXPECTED_CLICKHOUSE_SCHEMA_COMMAND = (
    'clickhouse-client --host clickhouse --user sms --password "$$CLICKHOUSE_PASSWORD" '
    "--multiquery < /schema/001-reporting.sql\n"
    'test "$$(clickhouse-client --host clickhouse --user sms --password '
    '"$$CLICKHOUSE_PASSWORD" --query \'EXISTS TABLE sms.reporting_projections_v1\')" = 1\n'
)
EXPECTED_CLICKHOUSE_SCHEMA_SOURCE = os.path.realpath(
    os.path.join(os.path.dirname(__file__), "..", "config", "clickhouse-init.sql")
)
EXPECTED_REPORTING_GO_SOURCE = os.path.realpath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "internal", "reporting", "clickhouse_http.go")
)
EXPECTED_FUNCTIONS_SOURCE_ROOT = os.path.realpath(
    os.path.join(os.path.dirname(__file__), "..", "supabase", "volumes", "functions")
)
EXPECTED_FUNCTIONS_SOURCE_FILES = (
    "main/index.ts",
    "main/jwt.ts",
    "main/routing.ts",
    "main/jwt-test/index.ts",
)
MAX_FUNCTION_SOURCE_BYTES = 512 * 1024
MODULE_SPECIFIER = re.compile(
    r'''(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s*)["']([^"']+)["']'''
)
EXPECTED_WEBHOOK_SECRET_SOURCE = os.path.realpath(
    os.path.join(os.path.dirname(__file__), "..", ".local", "webhook-secrets")
)
WEBHOOK_SECRET_TARGET = "/var/run/secrets/sms-platform/webhook"
EXPECTED_WEBHOOK_WORKER_HEALTH = [
    "CMD",
    "wget",
    "-q",
    "-O",
    "-",
    "http://127.0.0.1:8083/health/ready",
]
EXPECTED_WEBHOOK_RECEIVER_HEALTH = ["CMD", "/app/receiver", "probe"]


def _contains_control(value: str) -> bool:
    return any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)


def _validate_function_source(
    source: str,
    source_path: str | None = None,
    source_root: str = EXPECTED_FUNCTIONS_SOURCE_ROOT,
) -> None:
    if len(source.encode("utf-8")) > MAX_FUNCTION_SOURCE_BYTES:
        raise TopologyValidationError("Functions source exceeds the offline size limit")
    if re.search(r"\bimport\s*\(", source):
        raise TopologyValidationError("Functions source uses dynamic module loading")
    if re.search(r"\b(?:import|export|from)\s*/[*/]", source) or re.search(r"\brequire\s*\(", source):
        raise TopologyValidationError("Functions source obscures module loading")
    for specifier in MODULE_SPECIFIER.findall(source):
        if (
            not specifier.startswith(("./", "../"))
            or _contains_control(specifier)
            or "\\" in specifier
            or "%" in specifier
            or "?" in specifier
            or "#" in specifier
            or not specifier.endswith(".ts")
        ):
            raise TopologyValidationError("Functions source uses a non-local module specifier")
        if source_path is None:
            continue
        root = os.path.realpath(source_root)
        root_prefix = root + os.sep
        source_real = os.path.realpath(source_path)
        if not source_real.startswith(root_prefix) or not os.path.isfile(source_real):
            raise TopologyValidationError("Functions importing source is outside the reviewed tree")
        target_path = os.path.abspath(os.path.join(os.path.dirname(source_real), specifier))
        target_real = os.path.realpath(target_path)
        if (
            not target_path.startswith(root_prefix)
            or not target_real.startswith(root_prefix)
            or target_real != target_path
            or os.path.islink(target_path)
            or not os.path.isfile(target_path)
        ):
            raise TopologyValidationError("Functions local module target is outside the reviewed tree")


def _validate_functions_source_tree() -> None:
    root_prefix = EXPECTED_FUNCTIONS_SOURCE_ROOT + os.sep
    main_root = os.path.join(EXPECTED_FUNCTIONS_SOURCE_ROOT, "main")
    expected_paths = {
        os.path.join(EXPECTED_FUNCTIONS_SOURCE_ROOT, *relative_path.split("/"))
        for relative_path in EXPECTED_FUNCTIONS_SOURCE_FILES
    }
    actual_paths: set[str] = set()
    for directory, directories, files in os.walk(main_root, followlinks=False):
        directories[:] = sorted(directories)
        for filename in sorted(files):
            if not filename.endswith(".ts"):
                continue
            path = os.path.join(directory, filename)
            if (
                os.path.islink(path)
                or os.path.realpath(path) != path
                or not path.startswith(root_prefix)
            ):
                raise TopologyValidationError("Functions source path escapes the reviewed tree")
            actual_paths.add(path)

    if actual_paths != expected_paths:
        raise TopologyValidationError("Functions source set does not match the exact package manifest")

    for relative_path in EXPECTED_FUNCTIONS_SOURCE_FILES:
        path = os.path.join(EXPECTED_FUNCTIONS_SOURCE_ROOT, *relative_path.split("/"))
        if not os.path.isfile(path) or os.path.islink(path) or os.path.realpath(path) != path:
            raise TopologyValidationError("Required Functions source is not a regular packaged file")
        try:
            with open(path, "r", encoding="utf-8") as source_file:
                source = source_file.read(MAX_FUNCTION_SOURCE_BYTES + 1)
        except (OSError, UnicodeError) as error:
            raise TopologyValidationError("Functions source could not be read safely") from error
        _validate_function_source(source, path, EXPECTED_FUNCTIONS_SOURCE_ROOT)


def _validate_projection_identifier_sources(schema_source: str, reporting_source: str) -> None:
    if len(re.findall(r"(?m)^\s*`projection`\s+LowCardinality\(String\),\s*$", schema_source)) != 1:
        raise TopologyValidationError("ClickHouse projection column definition is not quoted")
    if len(re.findall(r"(?m)^\s*`projection`,\s*$", schema_source)) != 1:
        raise TopologyValidationError("ClickHouse projection ORDER BY identifier is not quoted")
    if re.search(r"(?m)^\s*projection\s+LowCardinality\(String\),\s*$", schema_source) or \
            re.search(r"(?m)^\s*projection,\s*$", schema_source):
        raise TopologyValidationError("ClickHouse projection identifier is unquoted")
    required_reporting_fragments = (
        " (tenant_id,`projection`,projection_version,insert_id,",
        " AND `projection`={projection:String} AND row_kind='data'",
    )
    if not all(fragment in reporting_source for fragment in required_reporting_fragments) or \
            " (tenant_id,projection,projection_version,insert_id," in reporting_source or \
            " AND projection={projection:String} AND row_kind='data'" in reporting_source:
        raise TopologyValidationError("reporting SQL projection identifier is not quoted")


def _validate_local_source_contracts() -> None:
    _validate_functions_source_tree()
    try:
        with open(EXPECTED_CLICKHOUSE_SCHEMA_SOURCE, "r", encoding="utf-8") as schema_file:
            schema_source = schema_file.read(256 * 1024)
        with open(EXPECTED_REPORTING_GO_SOURCE, "r", encoding="utf-8") as reporting_file:
            reporting_source = reporting_file.read(512 * 1024)
    except (OSError, UnicodeError) as error:
        raise TopologyValidationError("local projection source could not be read safely") from error
    _validate_projection_identifier_sources(schema_source, reporting_source)


def _validate_clickhouse_projection(services: dict[str, Any]) -> None:
    clickhouse = _service(services, "clickhouse")
    clickhouse_environment = _environment(clickhouse)
    password = clickhouse_environment.get("CLICKHOUSE_PASSWORD")
    if (
        clickhouse_environment.get("CLICKHOUSE_DB") != "sms"
        or clickhouse_environment.get("CLICKHOUSE_USER") != "sms"
        or not isinstance(password, str)
        or not password
        or _contains_control(password)
    ):
        raise TopologyValidationError("ClickHouse local database binding does not match")

    report = _service(services, "report-worker")
    dsn = _environment(report).get("CLICKHOUSE_DSN")
    if not isinstance(dsn, str) or not dsn or _contains_control(dsn):
        raise TopologyValidationError("report worker ClickHouse DSN is invalid")
    try:
        parsed = urlsplit(dsn)
        port = parsed.port
    except ValueError as error:
        raise TopologyValidationError("report worker ClickHouse DSN is invalid") from error
    if (
        parsed.scheme != "http"
        or parsed.hostname != "clickhouse"
        or port != 8123
        or parsed.username != "sms"
        or parsed.password != password
        or parsed.path != "/sms"
        or parsed.query
        or parsed.fragment
        or dsn != f"http://sms:{password}@clickhouse:8123/sms"
    ):
        raise TopologyValidationError("report worker ClickHouse DSN does not match local policy")

    report_dependencies = _expect_mapping(
        report.get("depends_on"), "report worker dependencies are missing or invalid"
    )
    schema_dependency = _expect_mapping(
        report_dependencies.get("clickhouse-schema-init"),
        "report worker ClickHouse schema dependency is missing or invalid",
    )
    if schema_dependency.get("condition") != "service_completed_successfully":
        raise TopologyValidationError("report worker does not wait for ClickHouse schema completion")

    schema_init = _service(services, "clickhouse-schema-init")
    if schema_init.get("read_only") is not True:
        raise TopologyValidationError("ClickHouse schema provisioner root filesystem is writable")
    if _environment(schema_init).get("CLICKHOUSE_PASSWORD") != password:
        raise TopologyValidationError("ClickHouse schema password binding does not match")
    schema_dependencies = _expect_mapping(
        schema_init.get("depends_on"), "ClickHouse schema dependencies are missing or invalid"
    )
    clickhouse_dependency = _expect_mapping(
        schema_dependencies.get("clickhouse"),
        "ClickHouse schema database dependency is missing or invalid",
    )
    if clickhouse_dependency.get("condition") != "service_healthy":
        raise TopologyValidationError("ClickHouse schema provisioner does not wait for readiness")
    command = schema_init.get("command")
    if (
        not isinstance(command, list)
        or len(command) != 1
        or not isinstance(command[0], str)
        or command[0] != EXPECTED_CLICKHOUSE_SCHEMA_COMMAND
    ):
        raise TopologyValidationError("ClickHouse schema provisioner command does not match")
    volumes = schema_init.get("volumes")
    expected_volume = {
        "type": "bind",
        "source": EXPECTED_CLICKHOUSE_SCHEMA_SOURCE,
        "target": "/schema/001-reporting.sql",
        "read_only": True,
        "bind": {},
    }
    if volumes != [expected_volume]:
        raise TopologyValidationError("ClickHouse schema provisioner mount does not match")


def _validate_provider_identity(services: dict[str, Any], profile: str) -> None:
    provider_environment = _environment(_service(services, "provider-gateway"))
    if (
        provider_environment.get("PROVIDER_MODE") != "mock"
        or provider_environment.get("PROVIDER_ID") != CANONICAL_LOCAL_PROVIDER_ID
        or provider_environment.get("PROVIDER_MAINTENANCE_TENANT_ID")
        != CANONICAL_LOCAL_MAINTENANCE_TENANT_ID
    ):
        raise TopologyValidationError(
            "local provider type, identity, and maintenance tenant binding do not match"
        )
    callback_key = provider_environment.get("PROVIDER_CALLBACK_FIXTURE_KEY")
    if not isinstance(callback_key, str) or not callback_key:
        raise TopologyValidationError("provider callback fixture binding is missing")

    if profile == "core":
        if PIPELINE_PROVIDER_SERVICES.intersection(services):
            raise TopologyValidationError("core profile enables a full-profile provider stage")
        return
    if not PIPELINE_PROVIDER_SERVICES.issubset(services):
        raise TopologyValidationError("pipeline provider stage set is incomplete")
    for service_name in PIPELINE_PROVIDER_SERVICES:
        environment = _environment(_service(services, service_name))
        if environment.get("PIPELINE_PROVIDER_ID") != CANONICAL_LOCAL_PROVIDER_ID:
            raise TopologyValidationError("pipeline provider identity binding does not match")


def _validate_healthcheck(service: dict[str, Any], expected_test: list[str]) -> None:
    healthcheck = _expect_mapping(service.get("healthcheck"), "service healthcheck is missing")
    if (
        healthcheck.get("test") != expected_test
        or healthcheck.get("interval") != "5s"
        or healthcheck.get("timeout") != "3s"
        or healthcheck.get("retries") != 12
    ):
        raise TopologyValidationError("local webhook healthcheck does not match")


def _validate_hardened_webhook_service(service: dict[str, Any]) -> None:
    user = service.get("user")
    if not isinstance(user, str) or re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", user) is None:
        raise TopologyValidationError("local webhook service user is not a non-root host mapping")
    if (
        service.get("read_only") is not True
        or service.get("init") is not True
        or service.get("restart") != "unless-stopped"
        or service.get("pull_policy") != "build"
        or service.get("cap_drop") != ["ALL"]
        or service.get("cap_add") not in (None, [])
        or service.get("security_opt") != ["no-new-privileges:true"]
        or service.get("privileged") not in (None, False)
        or any(
            service.get(field) is not None
            for field in (
                "devices",
                "device_cgroup_rules",
                "pid",
                "ipc",
                "uts",
                "userns_mode",
                "cgroup",
                "cgroup_parent",
                "group_add",
                "entrypoint",
                "command",
            )
        )
    ):
        raise TopologyValidationError("local webhook service hardening does not match")


def _validate_webhook_volume(service: dict[str, Any]) -> None:
    expected = {
        "type": "bind",
        "source": EXPECTED_WEBHOOK_SECRET_SOURCE,
        "target": WEBHOOK_SECRET_TARGET,
        "read_only": True,
        "bind": {},
    }
    if service.get("volumes") != [expected]:
        raise TopologyValidationError("local webhook secret projection does not match")


def _validate_webhook_database_url(value: Any) -> None:
    if not isinstance(value, str) or _contains_control(value):
        raise TopologyValidationError("webhook worker database role does not match")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise TopologyValidationError("webhook worker database role does not match") from error
    password = parsed.password
    if (
        parsed.scheme != "postgres"
        or parsed.username != "sms_local_routing"
        or not isinstance(password, str)
        or re.fullmatch(r"[0-9a-f]{48}", password) is None
        or parsed.hostname != "db"
        or port != 5432
        or parsed.path != "/postgres"
        or parsed.query != "sslmode=disable"
        or parsed.fragment
        or value != f"postgres://sms_local_routing:{password}@db:5432/postgres?sslmode=disable"
    ):
        raise TopologyValidationError("webhook worker database role does not match")


def _validate_local_webhook_fixture(services: dict[str, Any], profile: str) -> None:
    if profile != "full":
        if LOCAL_WEBHOOK_SERVICES.intersection(services):
            raise TopologyValidationError("local webhook fixture is enabled outside the full profile")
        return
    if not LOCAL_WEBHOOK_SERVICES.issubset(services):
        raise TopologyValidationError("local webhook fixture service set is incomplete")

    worker = _service(services, "pipeline-webhook")
    receiver = _service(services, "local-webhook-receiver")
    if worker.get("profiles") != ["full"] or receiver.get("profiles") != ["full"]:
        raise TopologyValidationError("local webhook fixture profile binding does not match")
    _validate_hardened_webhook_service(worker)
    _validate_hardened_webhook_service(receiver)
    if worker.get("user") != receiver.get("user"):
        raise TopologyValidationError("local webhook secret reader identities do not match")
    if worker.get("networks") != {"default": None}:
        raise TopologyValidationError("webhook worker network binding does not match")
    if worker.get("tmpfs") != ["/tmp:rw,noexec,nosuid,size=32m"]:
        raise TopologyValidationError("webhook worker bounded tmpfs does not match")
    if receiver.get("network_mode") != "service:pipeline-webhook" or "networks" in receiver:
        raise TopologyValidationError("local webhook receiver namespace binding does not match")
    if "ports" in worker or "ports" in receiver:
        raise TopologyValidationError("local webhook fixture must not publish ports")
    if receiver.get("environment") not in (None, {}):
        raise TopologyValidationError("local webhook receiver must not receive environment secrets")
    if receiver.get("pull_policy") != "build":
        raise TopologyValidationError("local webhook receiver build policy does not match")
    receiver_image = receiver.get("image")
    if not isinstance(receiver_image, str) or "/local-webhook-receiver:" not in receiver_image:
        raise TopologyValidationError("local webhook receiver image binding does not match")
    receiver_build = _expect_mapping(receiver.get("build"), "receiver build policy is missing")
    dockerfile = receiver_build.get("dockerfile")
    if not isinstance(dockerfile, str) or not dockerfile.endswith(
        "deploy/compose/Dockerfile.webhook-receiver"
    ):
        raise TopologyValidationError("local webhook receiver build policy does not match")

    dependencies = _expect_mapping(receiver.get("depends_on"), "receiver dependency is missing")
    if set(dependencies) != {"pipeline-webhook"}:
        raise TopologyValidationError("receiver dependency set does not match")
    worker_dependency = _expect_mapping(
        dependencies.get("pipeline-webhook"), "receiver worker dependency is invalid"
    )
    if worker_dependency.get("condition") != "service_started":
        raise TopologyValidationError("receiver worker dependency does not match")
    worker_dependencies = _expect_mapping(worker.get("depends_on"), "webhook worker dependencies are missing")
    if "local-webhook-receiver" in worker_dependencies:
        raise TopologyValidationError("local webhook fixture contains a dependency cycle")

    _validate_webhook_volume(worker)
    _validate_webhook_volume(receiver)
    _validate_healthcheck(worker, EXPECTED_WEBHOOK_WORKER_HEALTH)
    _validate_healthcheck(receiver, EXPECTED_WEBHOOK_RECEIVER_HEALTH)
    environment = _environment(worker)
    expected_environment = {
        "HTTP_ADDR": ":8083",
        "WORKER_MODE": "webhook",
        "WEBHOOK_WORKER_ACTOR_ID": "f3000000-0000-4000-8000-000000000001",
        "WEBHOOK_HTTP_TIMEOUT": "10s",
        "WEBHOOK_SECRET_DIRECTORY": WEBHOOK_SECRET_TARGET,
        "WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE": "true",
        "WEBHOOK_LOCAL_DEPLOYMENT_EPOCH": "1",
        "EGRESS_ALLOWED_HOSTS": "127.0.0.1",
    }
    for key, expected in expected_environment.items():
        if environment.get(key) != expected:
            raise TopologyValidationError("webhook worker local policy does not match")
    prefixed_secret_keys = {
        key for key in environment if key.startswith("WEBHOOK_SECRET_")
    }
    if prefixed_secret_keys != {"WEBHOOK_SECRET_DIRECTORY"}:
        raise TopologyValidationError("webhook signing material is exposed through environment")
    _validate_webhook_database_url(environment.get("DATABASE_URL"))


def _validate_test_db_isolation(services: dict[str, Any], profile: str) -> None:
    database = _service(services, "db")
    build = database.get("build")
    uses_test_wrapper = (
        database.get("image") == EXPECTED_TEST_DB_IMAGE
        or database.get("entrypoint") == EXPECTED_TEST_DB_ENTRYPOINT
        or (
            isinstance(build, dict)
            and build.get("dockerfile") == EXPECTED_TEST_DB_DOCKERFILE
        )
    )
    if profile != "test":
        if uses_test_wrapper:
            raise TopologyValidationError("test PostgreSQL wrapper escaped the test profile")
        return

    if (
        database.get("image") != EXPECTED_TEST_DB_IMAGE
        or database.get("pull_policy") != "build"
        or database.get("restart") != "no"
        or database.get("entrypoint") != EXPECTED_TEST_DB_ENTRYPOINT
        or database.get("command") != EXPECTED_TEST_DB_COMMAND
        or database.get("tmpfs") != EXPECTED_TEST_DB_TMPFS
        or database.get("user") not in (None, "", "0:0")
    ):
        raise TopologyValidationError("test PostgreSQL runtime contract does not match")
    if build != {
        "context": EXPECTED_TEST_DB_BUILD_CONTEXT,
        "dockerfile": EXPECTED_TEST_DB_DOCKERFILE,
    }:
        raise TopologyValidationError("test PostgreSQL current-source build does not match")

    volumes = database.get("volumes")
    if not isinstance(volumes, list) or len(volumes) != len(EXPECTED_TEST_DB_INIT_TARGETS):
        raise TopologyValidationError("test PostgreSQL init mounts do not match")
    targets: set[str] = set()
    for raw_volume in volumes:
        volume = _expect_mapping(raw_volume, "test PostgreSQL init mount is invalid")
        target = volume.get("target")
        if (
            volume.get("type") != "bind"
            or volume.get("read_only") is not True
            or not isinstance(target, str)
            or target == "/etc/postgresql-custom"
        ):
            raise TopologyValidationError("test PostgreSQL uses a mutable or named config mount")
        targets.add(target)
    if targets != EXPECTED_TEST_DB_INIT_TARGETS:
        raise TopologyValidationError("test PostgreSQL init mount targets do not match")


def _validate_services_and_images(services: dict[str, Any], profile: str) -> None:
    if set(services) != EXPECTED_SERVICES_BY_PROFILE[profile]:
        raise TopologyValidationError("rendered service inventory does not match the closed profile contract")

    for raw_service in services.values():
        service = _expect_mapping(raw_service, "service entry is not an object")
        image = service.get("image")
        if not isinstance(image, str) or not image:
            raise TopologyValidationError("rendered service image is missing or invalid")
        if FLOATING_IMAGE_TAG.search(image):
            raise TopologyValidationError("rendered service image uses a floating tag")
        if profile == "offline" and service.get("pull_policy") != "never":
            raise TopologyValidationError(
                "every offline rendered service must use pull_policy=never"
            )

    for service_name, expected_image_name in APPLICATION_SERVICE_IMAGES.items():
        if service_name not in services:
            continue
        service = _service(services, service_name)
        image = service["image"]
        repository_and_tag = image.split("@", 1)[0].rsplit("/", 1)[-1]
        repository_name = repository_and_tag.rsplit(":", 1)[0]
        if repository_name != expected_image_name:
            raise TopologyValidationError(
                f"application service {service_name} uses the wrong production image identity"
            )
        build = _expect_mapping(service.get("build"), f"{service_name} build policy is missing")
        if expected_image_name == "web":
            dockerfile = build.get("dockerfile")
            if not isinstance(dockerfile, str) or not dockerfile.endswith("deploy/compose/Dockerfile.web"):
                raise TopologyValidationError("web build policy does not match its production image")
        else:
            dockerfile = build.get("dockerfile")
            if not isinstance(dockerfile, str) or not dockerfile.endswith(
                "deploy/compose/Dockerfile.backend"
            ):
                raise TopologyValidationError(
                    f"application service {service_name} does not use the reviewed backend Dockerfile"
                )
            build_args = _expect_mapping(build.get("args"), f"{service_name} build arguments are missing")
            if build_args.get("SERVICE") != expected_image_name:
                raise TopologyValidationError(
                    f"application service {service_name} build argument does not match its production image"
                )

    if profile == "core":
        if "clamav" in services:
            raise TopologyValidationError("core profile enables the ClamAV fixture")
    else:
        clamav = _service(services, "clamav")
        if (
            clamav.get("image") != EXPECTED_CLAMAV_IMAGE
            or clamav.get("profiles") != EXPECTED_CLAMAV_PROFILES
            or "platform" in clamav
        ):
            raise TopologyValidationError("rendered ClamAV multi-platform image does not match")

    _validate_test_db_isolation(services, profile)
    _validate_provider_identity(services, profile)
    _validate_local_webhook_fixture(services, profile)

    integration_environment = _environment(_service(services, "integration-gateway"))
    if "DATABASE_URL" in integration_environment:
        raise TopologyValidationError("integration gateway must not receive a database credential")

    media = _service(services, "media-gateway")
    media_environment = _environment(media)
    expected_media_environment = {
        "APP_ENV": "ci" if profile == "test" else "local",
        "HTTP_ADDR": ":8087",
        "DEPLOYMENT_ID": "30000000-0000-4000-8000-000000000001",
        "SITE_ID": "30000000-0000-4000-8000-000000000002",
        "SITE_ROLE": "primary",
        "JURISDICTION_PROFILE": "TR",
        "OTEL_EXPORTER_OTLP_ENDPOINT": (
            "http://otel-collector:4318" if profile in {"observability", "offline"} else ""
        ),
        "OTEL_TRACES_SAMPLER_ARG": "1",
        "OTEL_METRIC_EXPORT_INTERVAL": "5000",
        "SHUTDOWN_TIMEOUT": "15s",
        "DMD_MODE": "disabled",
    }
    if (
        set(media_environment) != EXPECTED_MEDIA_GATEWAY_ENVIRONMENT_KEYS
        or any(media_environment.get(key) != value for key, value in expected_media_environment.items())
        or not isinstance(media_environment.get("APP_VERSION"), str)
        or not media_environment["APP_VERSION"]
        or {key for key in media_environment if key.startswith("DMD_")} != {"DMD_MODE"}
    ):
        raise TopologyValidationError("media gateway is not an exact DMD-disabled inert runtime")
    media_build = _expect_mapping(media.get("build"), "media gateway build policy is missing")
    media_build_args = _expect_mapping(
        media_build.get("args"), "media gateway build arguments are missing"
    )
    media_labels = _expect_mapping(media.get("labels"), "media gateway labels are missing")
    if (
        media.get("profiles") != EXPECTED_MEDIA_GATEWAY_PROFILES
        or media.get("networks") != {"default": None}
        or "ports" in media
        or media.get("read_only") is not True
        or media.get("init") is not True
        or media.get("pull_policy") != ("never" if profile == "offline" else "build")
        or media.get("cap_drop") != ["ALL"]
        or media.get("security_opt") != ["no-new-privileges:true"]
        or media_build_args.get("SERVICE") != "media-gateway"
        or media_labels.get("sms.platform.capability") != "dmd_disabled_inert_runtime"
        or media_labels.get("sms.platform.dmd_mode") != "disabled"
        or media_labels.get("sms.platform.real_send") != "forbidden"
    ):
        raise TopologyValidationError("media gateway inert topology does not match")

    message_environment = _environment(_service(services, "message-api"))
    if message_environment.get("OTEL_TRACES_SAMPLER_ARG") != "1":
        raise TopologyValidationError("local trace sampling policy does not match")
    if message_environment.get("OTEL_METRIC_EXPORT_INTERVAL") != "5000":
        raise TopologyValidationError("local metric export interval does not match")
    if message_environment.get("S3_BUCKETS") != APPLICATION_BUCKETS:
        raise TopologyValidationError("application bucket allowlist does not match")

    control = _service(services, "control-api")
    if control.get("tmpfs") != ["/tmp:rw,noexec,nosuid,size=256m"]:
        raise TopologyValidationError("control API bounded import/XLSX spool does not match")

    object_store_init = _service(services, "object-store-init")
    raw_object_store_command = object_store_init.get("command")
    if (
        not isinstance(raw_object_store_command, list)
        or len(raw_object_store_command) != 1
        or not isinstance(raw_object_store_command[0], str)
    ):
        raise TopologyValidationError("object-store provisioner command is invalid")
    object_store_command = raw_object_store_command[0]
    if (
        "for bucket in tenant-documents imports-quarantine exports kep-evidence branding media-assets"
        not in object_store_command
    ):
        raise TopologyValidationError("logical-bucket provisioner does not match")
    if "mc mb --ignore-existing --with-lock local/audit-evidence" not in object_store_command:
        raise TopologyValidationError("archive Object Lock provisioner does not match")

    observability_profile = profile in {"observability", "offline"}
    if observability_profile:
        if not OBSERVABILITY_SERVICES.issubset(services):
            raise TopologyValidationError("observability service set is incomplete")
        if message_environment.get("OTEL_EXPORTER_OTLP_ENDPOINT") != (
            "http://otel-collector:4318"
        ):
            raise TopologyValidationError("local OTLP endpoint does not match")
        collector = _service(services, "otel-collector")
        if collector.get("read_only") is not True:
            raise TopologyValidationError("collector root filesystem is writable")
        if collector.get("tmpfs") != ["/tmp:rw,noexec,nosuid,size=32m"]:
            raise TopologyValidationError("collector hardened tmpfs does not match")
        volumes = collector.get("volumes")
        if not isinstance(volumes, list):
            raise TopologyValidationError("collector config mounts are invalid")
        config_mounts = [
            volume
            for volume in volumes
            if isinstance(volume, dict)
            and volume.get("target") == "/etc/otelcol-contrib/config.yaml"
            and volume.get("read_only") is True
        ]
        if len(config_mounts) != 1:
            raise TopologyValidationError("collector read-only config mount does not match")
    else:
        if OBSERVABILITY_SERVICES.intersection(services):
            raise TopologyValidationError("observability services are enabled unexpectedly")
        if message_environment.get("OTEL_EXPORTER_OTLP_ENDPOINT") != "":
            raise TopologyValidationError("telemetry export is enabled unexpectedly")

    if profile == "core":
        if {
            "storage-scan-worker",
            "report-worker",
            "archive-worker",
            "clickhouse",
            "clickhouse-schema-init",
        }.intersection(services):
            raise TopologyValidationError("core profile enables a full-profile durable service")
    else:
        if not {
            "storage-scan-worker",
            "report-worker",
            "archive-worker",
            "clickhouse",
            "clickhouse-schema-init",
        }.issubset(services):
            raise TopologyValidationError("durable worker service set is incomplete")
        _validate_clickhouse_projection(services)
        storage_environment = _environment(_service(services, "storage-scan-worker"))
        if storage_environment.get("WORKER_MODE") != "compliance":
            raise TopologyValidationError("storage scanner mode does not match")
        database_url = storage_environment.get("DATABASE_URL")
        if not isinstance(database_url, str) or not database_url.startswith(
            "postgres://sms_local_compliance:"
        ):
            raise TopologyValidationError("storage scanner database role does not match")


def validate_document(document: Any, profile: str) -> None:
    if profile not in ALL_PROFILES:
        raise TopologyValidationError("unsupported Compose profile")
    root = _expect_mapping(document, "rendered Compose document is not an object")
    services = _expect_mapping(root.get("services"), "rendered Compose services are missing or invalid")
    networks = _expect_mapping(root.get("networks"), "rendered Compose networks are missing or invalid")
    _validate_local_source_contracts()
    _validate_network_inventory(networks)
    _validate_runtime_escape_controls(services)
    _validate_network_modes(services, profile)
    _validate_ports(services, profile)
    _validate_local_ingress(services, networks)
    _validate_services_and_images(services, profile)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TopologyValidationError("rendered Compose JSON contains duplicate keys")
        result[key] = value
    return result


def _reject_non_finite_number(_value: str) -> Any:
    raise TopologyValidationError("rendered Compose JSON contains a non-finite number")


def load_payload(payload: bytes) -> Any:
    if len(payload) > MAX_RENDERED_BYTES:
        raise TopologyValidationError("rendered Compose JSON exceeds the size limit")
    if not payload:
        raise TopologyValidationError("rendered Compose JSON is empty")
    try:
        return json.loads(
            payload,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_number,
        )
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise TopologyValidationError("rendered Compose JSON could not be parsed") from error


def load_stdin() -> Any:
    return load_payload(sys.stdin.buffer.read(MAX_RENDERED_BYTES + 1))


def _kill_producer(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_producer(command: list[str]) -> bytes:
    """Run a trusted argv producer while retaining at most MAX+1 stdout bytes."""

    if not command:
        raise TopologyValidationError("rendered Compose producer command is missing")
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except (OSError, ValueError) as error:
        raise TopologyValidationError("rendered Compose producer could not be started") from error

    if process.stdout is None or process.stderr is None:
        _kill_producer(process)
        process.wait()
        raise TopologyValidationError("rendered Compose producer pipes are unavailable")

    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    payload = bytearray()
    oversized = False
    read_failed = False
    try:
        while selector.get_map():
            try:
                ready = selector.select()
            except InterruptedError:
                continue
            for key, _events in ready:
                try:
                    chunk = os.read(key.fd, 64 * 1024)
                except OSError:
                    read_failed = True
                    _kill_producer(process)
                    selector.unregister(key.fileobj)
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if key.data != "stdout" or oversized:
                    # Producer stderr and excess stdout are deliberately
                    # discarded. They may contain rendered config or secrets.
                    continue
                remaining = MAX_RENDERED_BYTES + 1 - len(payload)
                payload.extend(chunk[:remaining])
                if len(payload) > MAX_RENDERED_BYTES:
                    oversized = True
                    _kill_producer(process)
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()

    return_code = process.wait()
    if oversized:
        raise TopologyValidationError("rendered Compose JSON exceeds the size limit")
    if read_failed:
        raise TopologyValidationError("rendered Compose producer output could not be read")
    if return_code != 0:
        # Check producer status before parsing even when stdout is complete or
        # looks like valid JSON. Never include argv, stderr, or output bodies.
        raise TopologyValidationError("rendered Compose producer exited non-zero")
    return bytes(payload)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=sorted(ALL_PROFILES))
    parser.add_argument(
        "--producer",
        nargs=argparse.REMAINDER,
        help="trusted argv that emits rendered Compose JSON on stdout",
    )
    args = parser.parse_args(argv)
    try:
        if args.producer is None:
            document = load_stdin()
        else:
            document = load_payload(run_producer(args.producer))
        validate_document(document, args.profile)
    except TopologyValidationError as error:
        # Error strings are fixed validator messages. Never include the input,
        # service environment, secret values, config bodies, or JSON excerpts.
        print(f"error: rendered Compose topology validation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
