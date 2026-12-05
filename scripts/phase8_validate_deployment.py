#!/usr/bin/env python3
"""Static fail-closed checks for the Phase 8 Helm/Kubernetes package.

Helm rendering remains a separate gate because this script does not implement a
Go-template engine.  It validates schemas, value invariants and security tokens
without contacting a cluster or registry.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import ipaddress
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

import jsonschema
import yaml


ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy/helm/sms-platform"
REQUIRED_DEPENDENCIES = {
    "database",
    "redis",
    "redpanda",
    "clickhouse",
    "s3",
    "otel",
    "epochAuthority",
    "allowedGateway",
}
SIDE_EFFECT_COMPONENTS = {
    "provider-canary",
    "provider-gateway",
    "smpp-server",
    "integration-gateway",
    "media-gateway",
    "pipeline-outbox",
    "pipeline-compliance",
    "pipeline-routing",
    "pipeline-scheduler",
    "pipeline-webhook",
    "pipeline-finance",
}
WARM_STANDBY_REPLICAS = {"webReplicas": 1, "providerGatewayReplicas": 1}
WARM_STANDBY_COMPONENTS = {"web", "provider-gateway"}
WARM_STANDBY_DATABASE_SECRET_NAME = "runtime-svc-standby-readiness-provider-gateway"
WARM_STANDBY_DATABASE_SECRET_KEY = "STANDBY_DATABASE_URL"
SITE_MUTABLE_COMPONENT_FIELDS = {"replicas", "runtimeSecretRef"}
PRIVATE_STANDBY_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
MINIMUM_STANDBY_PREFIX = {4: 28, 6: 120}
MAXIMUM_STANDBY_CIDRS_PER_DEPENDENCY = 4
WARM_STANDBY_DEPENDENCY_CONTRACTS = {
    "database": {"ports": [5432], "secretKey": "DATABASE_URL"},
    "otel": {"ports": [4318], "secretKey": "OTEL_EXPORTER_OTLP_ENDPOINT"},
}
WORKER_MODES = {
    "outbox",
    "compliance",
    "quote",
    "billing",
    "routing",
    "webhook",
    "archive",
    "report",
    "scheduler",
}
PRODUCTION_IMAGES = {
    "control-api",
    "integration-gateway",
    "media-gateway",
    "message-api",
    "pipeline-worker",
    "provider-gateway",
    "smpp-server",
    "web",
}
COMPONENT_IMAGES = {
    "control-api": "control-api",
    "message-api": "message-api",
    "web": "web",
    "provider-canary": "provider-gateway",
    "provider-gateway": "provider-gateway",
    "smpp-server": "smpp-server",
    "integration-gateway": "integration-gateway",
    "media-gateway": "media-gateway",
    "pipeline-outbox": "pipeline-worker",
    "pipeline-compliance": "pipeline-worker",
    "pipeline-quote": "pipeline-worker",
    "pipeline-routing": "pipeline-worker",
    "pipeline-archive": "pipeline-worker",
    "pipeline-scheduler": "pipeline-worker",
    "pipeline-webhook": "pipeline-worker",
    "pipeline-finance": "pipeline-worker",
    "pipeline-reporting": "pipeline-worker",
}
COMPONENT_DATABASE_ROLES: dict[str, str | None] = {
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
COMPONENT_RUNTIME_SECRET_NAMES = {
    "control-api": "runtime-svc-control-api-control-api",
    "message-api": "runtime-svc-ingest-message-api",
    "provider-canary": "runtime-svc-routing-provider-canary",
    "provider-gateway": "runtime-svc-routing-provider-gateway",
    "smpp-server": "runtime-svc-ingest-smpp-server",
    "integration-gateway": "runtime-integration-gateway",
    "media-gateway": "runtime-svc-media-gateway-media-gateway",
    "pipeline-outbox": "runtime-svc-routing-pipeline-outbox",
    "pipeline-compliance": "runtime-svc-compliance-pipeline-compliance",
    "pipeline-quote": "runtime-svc-routing-pipeline-quote",
    "pipeline-routing": "runtime-svc-routing-pipeline-routing",
    "pipeline-archive": "runtime-svc-archive-pipeline-archive",
    "pipeline-scheduler": "runtime-svc-scheduler-pipeline-scheduler",
    "pipeline-webhook": "runtime-svc-routing-pipeline-webhook",
    "pipeline-finance": "runtime-svc-billing-pipeline-finance",
    "pipeline-reporting": "runtime-svc-archive-pipeline-reporting",
}
IMAGE_PORTS = {
    "control-api": 8081,
    "message-api": 8082,
    "pipeline-worker": 8083,
    "provider-gateway": 8084,
    "smpp-server": 8085,
    "integration-gateway": 8086,
    "media-gateway": 8087,
    "web": 8080,
}
IMAGE_COMMANDS = {
    **{name: ["/app/service"] for name in PRODUCTION_IMAGES if name != "web"},
    "web": ["/usr/sbin/nginx"],
}
DASHBOARD_SPECS = {
    "01-slo-error-budget.json": ("sms-slo-error-budget", "01 SLO and Error Budget"),
    "02-message-pipeline.json": ("sms-message-pipeline", "02 Message Pipeline"),
    "03-provider-route.json": ("sms-provider-route", "03 Provider and Route"),
    "04-tenant-quota-abuse.json": ("sms-tenant-quota-abuse", "04 Tenant Quota and Abuse"),
    "05-compliance-evidence.json": ("sms-compliance-evidence", "05 Compliance, IYS, RET and Evidence"),
    "06-billing-ledger-reconciliation.json": ("sms-billing-ledger", "06 Billing, Ledger and Reconciliation"),
    "07-postgres-supabase.json": ("sms-postgres-supabase", "07 PostgreSQL and Supabase"),
    "08-redpanda-redis.json": ("sms-redpanda-redis", "08 Redpanda and Redis"),
    "09-clickhouse-s3.json": ("sms-clickhouse-s3", "09 ClickHouse and S3"),
    "10-primary-dr-backup.json": ("sms-primary-dr-backup", "10 Primary, DR and Backup"),
    "11-release-security.json": ("sms-release-security", "11 Release and Security"),
}
REQUIRED_ALERT_ANNOTATIONS = {
    "summary",
    "user_impact",
    "dashboard",
    "runbook",
    "dimensions",
    "escalation",
}
METRIC_PRODUCER_INVENTORY = (
    ROOT / "deploy/compose/config/prometheus/metric-producers.yaml"
)
ACTIVE_ALERT_RULES = "rules/sms-platform-alerts.yaml"
PLANNED_ALERT_RULES = "planned/sms-platform-alerts-planned.yaml"
PLANNED_NON_OPERATIONAL_TAG = "planned-non-operational"
METRIC_INVENTORY_KINDS = {
    "counter",
    "histogram_seconds",
    "updown",
    "gauge",
}
GO_METRIC_CONSTRUCTORS = {
    "Int64Counter": "counter",
    "Float64Histogram": "histogram_seconds",
    "Int64UpDownCounter": "updown",
    "Int64ObservableGauge": "gauge",
}
GO_METRIC_DECLARATION = re.compile(
    r'\.(?P<constructor>Int64Counter|Float64Histogram|Int64UpDownCounter|Int64ObservableGauge)'
    r'\(\s*"(?P<instrument>sms\.[a-z0-9][a-z0-9._]*)"'
)
PROMQL_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
PROMQL_SMS_METRIC = re.compile(r"(?<![A-Za-z0-9_:])(sms_[A-Za-z0-9_:]+)")


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def require_nonplaceholder_hash(value: str, field: str, prefix: str = "") -> None:
    body = value.removeprefix(prefix)
    require(len(body) == 64 and len(set(body)) > 1, f"{field} contains a placeholder hash")


class DeploymentValidationError(ValueError):
    """A deployment package invariant was not present."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise DeploymentValidationError(message)


def _go_call_text(source: str, open_parenthesis: int) -> str:
    """Return one balanced Go call, ignoring parentheses inside string literals."""
    require(
        0 <= open_parenthesis < len(source) and source[open_parenthesis] == "(",
        "invalid Go metric constructor boundary",
    )
    depth = 0
    quote = ""
    escaped = False
    for index in range(open_parenthesis, len(source)):
        character = source[index]
        if quote:
            if quote != "`" and escaped:
                escaped = False
            elif quote != "`" and character == "\\":
                escaped = True
            elif character == quote:
                quote = ""
            continue
        if character in {'"', "'", "`"}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return source[open_parenthesis : index + 1]
    raise DeploymentValidationError("unterminated Go metric constructor call")


def discover_go_metric_producers(root: Path) -> dict[str, dict[str, str]]:
    """Discover actual OTel instruments from the reviewed telemetry package."""
    telemetry_dir = root / "internal/platform/telemetry"
    require(telemetry_dir.is_dir(), "Go telemetry producer directory is missing")
    discovered: dict[str, dict[str, str]] = {}
    for path in sorted(telemetry_dir.glob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        source = path.read_text(encoding="utf-8")
        for match in GO_METRIC_DECLARATION.finditer(source):
            instrument = match.group("instrument")
            constructor = match.group("constructor")
            kind = GO_METRIC_CONSTRUCTORS[constructor]
            call_start = source.find("(", match.start(), match.end())
            call = _go_call_text(source, call_start)
            if kind == "histogram_seconds":
                require(
                    'metric.WithUnit("s")' in call,
                    f"{instrument} histogram is not explicitly seconds-valued",
                )
            require(instrument not in discovered, f"duplicate Go metric producer: {instrument}")
            discovered[instrument] = {
                "kind": kind,
                "source": path.relative_to(root).as_posix(),
            }
    require(discovered, "no Go telemetry producers were discovered")
    return discovered


def _prometheus_metric_family(instrument: str, kind: str) -> tuple[str, set[str]]:
    base = instrument.replace(".", "_")
    if kind == "counter":
        primary = f"{base}_total"
        return primary, {primary}
    if kind == "histogram_seconds":
        primary = f"{base}_seconds_bucket"
        return primary, {
            primary,
            f"{base}_seconds_count",
            f"{base}_seconds_sum",
        }
    require(kind in {"updown", "gauge"}, f"unsupported metric producer kind: {kind}")
    return base, {base}


def validate_metric_producer_inventory(
    inventory: dict[str, Any], root: Path = ROOT
) -> set[str]:
    """Ground the explicit Prometheus inventory in real Go constructors."""
    require(isinstance(inventory, dict), "metric producer inventory must be a YAML object")
    require(inventory.get("version") == 1, "metric producer inventory version drift")
    entries = inventory.get("metrics")
    require(isinstance(entries, list) and entries, "metric producer inventory is empty")

    declared: dict[str, dict[str, str]] = {}
    prometheus_names: set[str] = set()
    producer_metrics: set[str] = set()
    for entry in entries:
        require(isinstance(entry, dict), "metric producer inventory contains a non-object entry")
        require(
            set(entry) == {"prometheus", "instrument", "kind", "source"},
            "metric producer inventory entry schema drift",
        )
        instrument = entry.get("instrument")
        kind = entry.get("kind")
        source = entry.get("source")
        prometheus = entry.get("prometheus")
        require(
            isinstance(instrument, str)
            and re.fullmatch(r"sms\.[a-z0-9][a-z0-9._]*", instrument) is not None,
            "metric producer inventory contains an invalid OTel instrument",
        )
        require(kind in METRIC_INVENTORY_KINDS, f"{instrument} has an invalid producer kind")
        require(isinstance(source, str) and source, f"{instrument} has no producer source")
        source_path = Path(source)
        require(
            not source_path.is_absolute()
            and ".." not in source_path.parts
            and source_path.parts[:3] == ("internal", "platform", "telemetry")
            and source_path.suffix == ".go"
            and not source_path.name.endswith("_test.go"),
            f"{instrument} producer source is outside the Go telemetry package",
        )
        expected_prometheus, family = _prometheus_metric_family(instrument, kind)
        require(
            prometheus == expected_prometheus,
            f"{instrument} Prometheus name does not match its OTel kind",
        )
        require(instrument not in declared, f"duplicate inventoried OTel instrument: {instrument}")
        require(prometheus not in prometheus_names, f"duplicate inventoried Prometheus metric: {prometheus}")
        declared[instrument] = {"kind": kind, "source": source}
        prometheus_names.add(prometheus)
        producer_metrics.update(family)

    discovered = discover_go_metric_producers(root)
    missing = sorted(set(discovered) - set(declared))
    invented = sorted(set(declared) - set(discovered))
    require(
        not missing and not invented,
        "metric producer inventory does not match actual Go telemetry declarations: "
        f"missing={missing}, invented={invented}",
    )
    for instrument, actual in discovered.items():
        require(
            declared[instrument] == actual,
            f"{instrument} producer kind/source does not match its Go declaration",
        )
    return producer_metrics


def validate_missing_source_non_operational_inventory(
    inventory: dict[str, Any], producer_metrics: set[str]
) -> dict[str, set[str]]:
    """Return source-less loaded rules that are explicitly not operational evidence."""
    entries = inventory.get("missing_source_non_operational", [])
    require(
        isinstance(entries, list),
        "missing-source non-operational inventory must be a list",
    )
    by_rule: dict[str, set[str]] = {}
    pairs: set[tuple[str, str]] = set()
    for entry in entries:
        require(
            isinstance(entry, dict)
            and set(entry) == {"prometheus", "rule", "reason"},
            "missing-source non-operational inventory entry schema drift",
        )
        prometheus = entry.get("prometheus")
        rule = entry.get("rule")
        reason = entry.get("reason")
        require(
            isinstance(prometheus, str)
            and re.fullmatch(r"sms_[A-Za-z0-9_:]+", prometheus) is not None,
            "missing-source inventory contains an invalid Prometheus metric",
        )
        require(isinstance(rule, str) and rule, f"{prometheus} missing-source rule is empty")
        require(
            isinstance(reason, str) and reason.strip(),
            f"{prometheus} missing-source exception has no reason",
        )
        require(
            prometheus not in producer_metrics,
            f"{prometheus} is both producer-backed and classified missing-source",
        )
        pair = (rule, prometheus)
        require(pair not in pairs, f"duplicate missing-source exception: {rule}/{prometheus}")
        pairs.add(pair)
        by_rule.setdefault(rule, set()).add(prometheus)
    return by_rule


def prometheus_query_metrics(expression: str) -> set[str]:
    without_strings = PROMQL_STRING.sub("", expression)
    return set(PROMQL_SMS_METRIC.findall(without_strings))


def validate_prometheus_query_sources(
    expression: str, producer_metrics: set[str], context: str
) -> set[str]:
    require(bool(expression.strip()), f"{context} contains an empty Prometheus query")
    metrics = prometheus_query_metrics(expression)
    require(metrics, f"{context} has no explicit sms_* producer metric")
    unsupported = sorted(metrics - producer_metrics)
    require(
        not unsupported,
        f"{context} queries metrics without an inventoried Go producer: {unsupported}",
    )
    return metrics


def validate_dashboard_classification(
    inventory: dict[str, Any], dashboards: dict[str, dict[str, Any]]
) -> tuple[set[str], set[str]]:
    classification = inventory.get("dashboards")
    require(isinstance(classification, dict), "dashboard operational classification is missing")
    require(
        set(classification) == {"operational", "planned"},
        "dashboard operational classification schema drift",
    )
    operational_list = classification.get("operational")
    planned_list = classification.get("planned")
    require(
        isinstance(operational_list, list) and operational_list,
        "operational dashboard inventory is empty",
    )
    require(isinstance(planned_list, list), "planned dashboard inventory is invalid")
    require(
        all(isinstance(name, str) and name for name in operational_list + planned_list),
        "dashboard classification contains an invalid filename",
    )
    operational = set(operational_list)
    planned = set(planned_list)
    require(len(operational) == len(operational_list), "duplicate operational dashboard classification")
    require(len(planned) == len(planned_list), "duplicate planned dashboard classification")
    require(not operational.intersection(planned), "dashboard is both operational and planned")
    require(
        operational.union(planned) == set(DASHBOARD_SPECS),
        "dashboard operational/planned classification inventory drift",
    )
    require(set(dashboards) == set(DASHBOARD_SPECS), "Grafana dashboard inventory drift")
    for filename, dashboard in dashboards.items():
        tags = dashboard.get("tags", [])
        require(isinstance(tags, list), f"{filename} dashboard tags are invalid")
        if filename in planned:
            require(
                PLANNED_NON_OPERATIONAL_TAG in tags,
                f"{filename} planned dashboard lacks the non-operational tag",
            )
        else:
            require(
                PLANNED_NON_OPERATIONAL_TAG not in tags,
                f"{filename} operational dashboard is tagged non-operational",
            )
    return operational, planned


def validate_dashboard_query_sources(
    filename: str,
    dashboard: dict[str, Any],
    producer_metrics: set[str],
    operational: bool,
) -> None:
    panels = dashboard.get("panels")
    require(isinstance(panels, list) and len(panels) >= 2, f"{filename} lacks required panels")
    for panel_index, panel in enumerate(panels, start=1):
        targets = panel.get("targets")
        require(isinstance(targets, list) and targets, f"{filename} contains a panel without targets")
        for target_index, target in enumerate(targets, start=1):
            expression = str(target.get("expr", "")).strip()
            require(bool(expression), f"{filename} contains an empty Prometheus query")
            if operational:
                validate_prometheus_query_sources(
                    expression,
                    producer_metrics,
                    f"operational dashboard {filename} panel {panel_index} target {target_index}",
                )


def validate_alert_metric_sources(
    alerts: list[dict[str, Any]],
    producer_metrics: set[str],
    active: bool,
    missing_source_by_rule: dict[str, set[str]] | None = None,
) -> set[str]:
    missing_source_by_rule = missing_source_by_rule or {}
    missing_source_alerts: set[str] = set()
    seen_missing_rules: set[str] = set()
    for rule in alerts:
        name = str(rule.get("alert", "unnamed"))
        labels = rule.get("labels", {})
        require(isinstance(labels, dict), f"{name} has invalid labels")
        if active:
            expression = str(rule.get("expr", "")).strip()
            require(bool(expression), f"active alert {name} contains an empty Prometheus query")
            metrics = prometheus_query_metrics(expression)
            require(metrics, f"active alert {name} has no explicit sms_* producer metric")
            missing_metrics = metrics - producer_metrics
            expected_missing = missing_source_by_rule.get(name, set())
            require(
                missing_metrics == expected_missing,
                f"active alert {name} missing-source inventory mismatch: "
                f"query={sorted(missing_metrics)}, inventory={sorted(expected_missing)}",
            )
            if missing_metrics:
                require(
                    labels.get("status") == PLANNED_NON_OPERATIONAL_TAG,
                    f"loaded alert {name} has no source but is not marked non-operational",
                )
                missing_source_alerts.add(name)
                seen_missing_rules.add(name)
            else:
                require(
                    labels.get("status") != PLANNED_NON_OPERATIONAL_TAG,
                    f"producer-backed alert {name} is incorrectly marked non-operational",
                )
        else:
            require(
                labels.get("status") == PLANNED_NON_OPERATIONAL_TAG,
                f"planned alert {name} lacks the non-operational status label",
            )
    if active:
        unused = sorted(set(missing_source_by_rule) - seen_missing_rules)
        require(not unused, f"missing-source inventory references unknown/unused active rules: {unused}")
    return missing_source_alerts


def validate_production_observability(
    non_operational_loaded_alerts: set[str], production_ready: bool
) -> None:
    if production_ready:
        require(
            not non_operational_loaded_alerts,
            "production readiness is blocked by loaded non-operational alerts: "
            + ", ".join(sorted(non_operational_loaded_alerts)),
        )


def expected_runtime_secret_name(component_name: str) -> str | None:
    require(component_name in COMPONENT_DATABASE_ROLES, f"unknown component database role: {component_name}")
    role = COMPONENT_DATABASE_ROLES[component_name]
    if component_name == "web":
        return None
    if role is None:
        require(component_name == "integration-gateway", "backend component has no database role")
        return "runtime-integration-gateway"
    return f"runtime-{role.replace('_', '-')}-{component_name}"


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def snapshot_site_values(source_value: str, destination_value: str) -> str:
    """Copy one stable regular file into an owned read-only snapshot."""
    source = Path(source_value)
    destination = Path(destination_value)
    require(source.is_absolute(), "--site-values must be an absolute path")
    require(destination.is_absolute(), "--snapshot-output must be an absolute path")
    require(not destination.exists(), "--snapshot-output must not already exist")

    parent = destination.parent
    parent_metadata = parent.lstat()
    require(
        stat.S_ISDIR(parent_metadata.st_mode)
        and not stat.S_ISLNK(parent_metadata.st_mode),
        "snapshot parent must be a regular non-symlink directory",
    )
    require(
        parent_metadata.st_uid == os.geteuid()
        and stat.S_IMODE(parent_metadata.st_mode) == 0o700,
        "snapshot parent must be owned by the current user with mode 0700",
    )

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    source_descriptor = os.open(source, os.O_RDONLY | nofollow | cloexec)
    destination_descriptor: int | None = None
    destination_created = False
    digest = hashlib.sha256()
    try:
        initial = os.fstat(source_descriptor)
        require(
            stat.S_ISREG(initial.st_mode),
            "site values must be a regular non-symlink file",
        )
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow | cloexec,
            0o600,
        )
        destination_created = True
        while True:
            chunk = os.read(source_descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            pending = memoryview(chunk)
            while pending:
                written = os.write(destination_descriptor, pending)
                require(written > 0, "site values snapshot write made no progress")
                pending = pending[written:]
        os.fsync(destination_descriptor)
        final = os.fstat(source_descriptor)
        require(
            (
                initial.st_dev,
                initial.st_ino,
                initial.st_size,
                initial.st_mtime_ns,
                initial.st_ctime_ns,
            )
            == (
                final.st_dev,
                final.st_ino,
                final.st_size,
                final.st_mtime_ns,
                final.st_ctime_ns,
            ),
            "site values changed while the immutable snapshot was created",
        )
        snapshot_metadata = os.fstat(destination_descriptor)
        os.fchmod(destination_descriptor, 0o400)
        os.fsync(destination_descriptor)
        snapshot_metadata = os.fstat(destination_descriptor)
        require(
            stat.S_ISREG(snapshot_metadata.st_mode)
            and snapshot_metadata.st_uid == os.geteuid()
            and stat.S_IMODE(snapshot_metadata.st_mode) == 0o400
            and snapshot_metadata.st_size == initial.st_size,
            "site values snapshot ownership, mode, or size drift",
        )
        directory_descriptor = os.open(
            parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow | cloexec,
        )
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
        return digest.hexdigest()
    except Exception:
        if destination_created:
            try:
                destination.unlink()
            except FileNotFoundError:
                pass
        raise
    finally:
        if destination_descriptor is not None:
            os.close(destination_descriptor)
        os.close(source_descriptor)


def recursive_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = recursive_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def validate_primary_overlay_ownership(
    site_values: dict[str, Any], primary_overlay: dict[str, Any]
) -> None:
    site_global = site_values.get("global", {})
    require(isinstance(site_global, dict), "site global values must be a YAML object")
    for field, expected in primary_overlay["global"].items():
        if field in site_global:
            require(
                site_global[field] == expected,
                f"site values must not override authoritative primary field global.{field}",
            )


def production_fixture(values: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(values)
    result["global"].update(
        {
            "siteID": "production-primary",
            "deploymentID": "00000000-0000-4000-8000-000000000008",
            "appVersion": "2026.08.24-phase8",
            "deploymentEpoch": "8",
            "expectedMigrationVersion": "20260823003200",
            "expectedRLSMigrationChecksum": "sha256:" + sha256("rls-migration-manifest"),
        }
    )
    for name, image in result["images"].items():
        image["repository"] = f"registry.invalid/sms/{name}"
        image["digest"] = "sha256:" + sha256(f"image-{name}")
    for index, (name, dependency) in enumerate(result["network"]["externalDependencies"].items(), start=1):
        dependency["release"] = f"pinned-{name}-1"
        dependency["artifactDigest"] = "sha256:" + sha256(f"artifact-{name}")
        dependency["configurationChecksum"] = sha256(f"configuration-{name}")
        dependency["readinessEvidenceRef"] = f"evidence/{name}/immutable-1"
        dependency["cidrs"] = [f"10.208.{index}.0/28"]
        if name != "allowedGateway":
            dependency["secretRef"]["name"] = f"external-{name}"
    result["providerCredentialsSecretRef"]["name"] = "external-provider-credentials"
    result["webhookSigningSecretRef"]["name"] = "external-webhook-signing-keys"
    for name, secret_name in COMPONENT_RUNTIME_SECRET_NAMES.items():
        result["components"][name]["runtimeSecretRef"]["name"] = secret_name
    result["webRuntimeConfigMapRef"]["name"] = "external-web-runtime"
    return result


def validate_cidrs(values: dict[str, Any]) -> None:
    for name, dependency in values["network"]["externalDependencies"].items():
        for cidr in dependency["cidrs"]:
            try:
                network = ipaddress.ip_network(cidr, strict=True)
            except ValueError as exc:
                raise DeploymentValidationError(f"dependency {name} has invalid canonical CIDR {cidr}: {exc}") from exc
            require(network.prefixlen != 0, f"dependency {name} contains allow-all CIDR {cidr}")


def is_narrow_private_standby_network(cidr: str) -> bool:
    candidate = ipaddress.ip_network(cidr, strict=True)
    return (
        candidate.prefixlen >= MINIMUM_STANDBY_PREFIX[candidate.version]
        and any(
            candidate.version == allowed.version and candidate.subnet_of(allowed)
            for allowed in PRIVATE_STANDBY_NETWORKS
        )
    )


def validate_merged_component_contracts(
    values: dict[str, Any], defaults: dict[str, Any]
) -> None:
    """Permit site-specific scaling/Secret names, never executable topology drift."""
    components = values.get("components")
    default_components = defaults.get("components")
    require(
        isinstance(components, dict) and isinstance(default_components, dict),
        "components must be a YAML object",
    )
    require(
        set(components) == set(default_components),
        "component inventory differs from the reviewed chart contract",
    )
    for name, expected_component in default_components.items():
        component = components[name]
        require(isinstance(component, dict), f"component {name} must be a YAML object")
        expected = {
            key: value
            for key, value in expected_component.items()
            if key not in SITE_MUTABLE_COMPONENT_FIELDS
        }
        actual = {
            key: value
            for key, value in component.items()
            if key not in SITE_MUTABLE_COMPONENT_FIELDS
        }
        drift = sorted(
            key
            for key in set(expected) | set(actual)
            if expected.get(key) != actual.get(key) or (key in expected) != (key in actual)
        )
        require(
            not drift,
            f"component {name} immutable contract drift: {', '.join(drift)}",
        )


def validate_packaged_component_contract(defaults: dict[str, Any]) -> None:
    reviewed = load_yaml(CHART / "files/reviewed-components.yaml")
    expected = {
        name: {
            key: value
            for key, value in component.items()
            if key not in SITE_MUTABLE_COMPONENT_FIELDS
        }
        for name, component in defaults["components"].items()
    }
    require(
        isinstance(reviewed, dict) and set(reviewed) == set(expected),
        "packaged reviewed component inventory differs from values.yaml",
    )
    for name, expected_component in expected.items():
        require(
            reviewed[name] == expected_component,
            f"packaged reviewed component {name} immutable contract differs from values.yaml",
        )


def validate_warm_standby_dependency_contracts(values: dict[str, Any]) -> None:
    dependencies = values["network"]["externalDependencies"]
    standby_database = values["standbyDatabaseSecretRef"]
    require(
        standby_database["name"],
        "DR dedicated standby database Secret reference is empty",
    )
    require(
        standby_database["key"] == WARM_STANDBY_DATABASE_SECRET_KEY,
        "DR dedicated standby database Secret key must be "
        f"{WARM_STANDBY_DATABASE_SECRET_KEY}",
    )
    require(
        standby_database["name"]
        not in {
            dependencies["database"]["secretRef"]["name"],
            dependencies["otel"]["secretRef"]["name"],
        },
        "DR dedicated standby database Secret must be distinct from dependency Secrets",
    )
    for name, expected in WARM_STANDBY_DEPENDENCY_CONTRACTS.items():
        dependency = dependencies[name]
        require(
            len(dependency["cidrs"]) <= MAXIMUM_STANDBY_CIDRS_PER_DEPENDENCY,
            f"DR dependency {name} permits at most "
            f"{MAXIMUM_STANDBY_CIDRS_PER_DEPENDENCY} narrow CIDRs",
        )
        require(
            dependency["ports"] == expected["ports"],
            f"DR dependency {name} ports must be exactly {expected['ports']}",
        )
        require(
            dependency["secretRef"]["key"] == expected["secretKey"],
            f"DR dependency {name} Secret key must be {expected['secretKey']}",
        )
        require(
            all(is_narrow_private_standby_network(cidr) for cidr in dependency["cidrs"]),
            f"DR dependency {name} requires narrow private RFC1918/ULA CIDRs "
            "(/28+ IPv4 or /120+ IPv6)",
        )


def validate_site_file(
    path_value: str,
    role: str,
    expected_deployment_epoch: str | None = None,
) -> None:
    path = Path(path_value)
    require(path.is_absolute(), "--site-values must be an absolute path")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        require(not stat.S_ISLNK(current.lstat().st_mode), "site values path contains a symlink component")
    metadata = path.lstat()
    require(stat.S_ISREG(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode), "site values must be a regular non-symlink file")
    site_values = load_yaml(path)
    require(isinstance(site_values, dict), "site values must contain a YAML object")
    defaults = load_yaml(CHART / "values.yaml")
    validate_packaged_component_contract(defaults)
    overlay_name = "values-primary.yaml" if role == "primary" else "values-dr.yaml"
    authoritative_overlay = load_yaml(CHART / overlay_name)
    if role == "primary":
        validate_primary_overlay_ownership(site_values, authoritative_overlay)
    merged = recursive_merge(recursive_merge(defaults, site_values), authoritative_overlay)
    require(
        merged["components"]["media-gateway"]["replicas"] == 0,
        "media-gateway replicas must remain zero until the production composition root is reviewed",
    )
    if expected_deployment_epoch is not None:
        require(
            re.fullmatch(r"[1-9][0-9]{0,18}", expected_deployment_epoch)
            is not None,
            "expected deployment epoch must be a positive canonical integer",
        )
        require(
            merged["global"]["deploymentEpoch"] == expected_deployment_epoch,
            "site values deploymentEpoch does not match the exact requested promotion epoch",
        )
    validate_merged_component_contracts(merged, defaults)
    schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(merged)
    validate_cidrs(merged)
    require_nonplaceholder_hash(
        merged["global"]["expectedRLSMigrationChecksum"],
        "global.expectedRLSMigrationChecksum",
        "sha256:",
    )
    image_repositories: set[str] = set()
    image_digests: set[str] = set()
    for name, image in merged["images"].items():
        require(
            image["repository"].rsplit("/", 1)[-1] == name,
            f"images.{name}.repository must end with its exact logical image name",
        )
        require(
            image["repository"] not in image_repositories,
            f"images.{name}.repository is reused across production images",
        )
        image_repositories.add(image["repository"])
        require_nonplaceholder_hash(image["digest"], f"images.{name}.digest", "sha256:")
        require(
            image["digest"] not in image_digests,
            f"images.{name}.digest is reused across production images",
        )
        image_digests.add(image["digest"])
    for name, dependency in merged["network"]["externalDependencies"].items():
        require_nonplaceholder_hash(
            dependency["artifactDigest"], f"dependency {name}.artifactDigest", "sha256:"
        )
        require_nonplaceholder_hash(
            dependency["configurationChecksum"], f"dependency {name}.configurationChecksum"
        )
    stage_number = {"standby": 0, "database": 1, "api": 2, "provider-canary": 3, "provider": 4, "async": 5}[
        merged["global"]["activationStage"]
    ]
    runtime_secret_refs = {
        name: component["runtimeSecretRef"]["name"] for name, component in merged["components"].items()
    }
    enabled_backend_runtime_secret_refs = {
        name: component["runtimeSecretRef"]["name"]
        for name, component in merged["components"].items()
        if component["enabled"] and component["image"] != "web"
    }
    webhook_signing_secret = merged["webhookSigningSecretRef"]["name"]
    if role == "primary":
        require(merged["global"]["environment"] == "production-primary", "primary site environment mismatch")
        require(merged["global"]["siteRole"] == "primary", "primary site role mismatch")
        missing = sorted(name for name, secret_name in enabled_backend_runtime_secret_refs.items() if not secret_name)
        require(not missing, "primary enabled backend runtime Secret reference is empty: " + ", ".join(missing))
        require(
            len(set(enabled_backend_runtime_secret_refs.values())) == len(enabled_backend_runtime_secret_refs),
            "runtime Secret references must be unique per enabled backend workload",
        )
        require(not runtime_secret_refs["web"], "web component references a runtime Secret")
        if webhook_signing_secret:
            require(
                webhook_signing_secret not in enabled_backend_runtime_secret_refs.values(),
                "webhook signing Secret must be distinct from workload runtime Secrets",
            )
            require(
                webhook_signing_secret != merged["providerCredentialsSecretRef"]["name"],
                "webhook signing Secret must be distinct from provider credentials",
            )
        webhook = merged["components"]["pipeline-webhook"]
        webhook_stage = {"api": 2, "provider-canary": 3, "provider": 4, "async": 5}[
            webhook["activationStage"]
        ]
        if webhook["enabled"] and webhook["replicas"] > 0 and stage_number >= webhook_stage:
            require(webhook_signing_secret, "active pipeline-webhook signing Secret reference is empty")
        if stage_number >= 2:
            require(merged["webRuntimeConfigMapRef"]["name"], "active web stage runtime ConfigMap reference is empty")
            require(
                merged["providerCredentialsSecretRef"]["name"],
                "active API/provider material stage payload key Secret reference is empty",
            )
        if stage_number >= 3:
            require(merged["global"]["externalSideEffectsEnabled"], "provider or async stage lacks explicit side-effect enablement")
        else:
            require(not merged["global"]["externalSideEffectsEnabled"], "pre-provider stage enables external side effects")
    else:
        require(merged["global"]["environment"] == "production-dr", "DR environment mismatch")
        require(merged["global"]["siteRole"] == "warm_standby", "DR role mismatch")
        require(merged["global"]["activationStage"] == "standby", "DR stage must be standby")
        require(not merged["global"]["externalSideEffectsEnabled"], "DR enables external side effects")
        require(merged["global"]["globalKillSwitch"], "DR global kill switch is disabled")
        require(merged["global"]["providerKillSwitch"], "DR provider kill switch is disabled")
        require(not merged["providerCredentialsSecretRef"]["name"], "DR references provider credentials")
        require(not merged["providerCredentialsSecretRef"]["rootCAKey"], "DR references a provider root CA")
        require(not webhook_signing_secret, "DR references webhook signing secrets")
        require(not any(runtime_secret_refs.values()), "DR references runtime secrets")
        require(merged["webRuntimeConfigMapRef"]["name"], "DR web runtime config reference is empty")
        require(
            merged["standbyDatabaseSecretRef"]["name"],
            "DR dedicated standby database Secret reference is empty",
        )
        require(merged["warmStandby"] == WARM_STANDBY_REPLICAS, "DR warm standby replica allowlist drift")
        require(
            all(merged["components"][name]["enabled"] for name in WARM_STANDBY_COMPONENTS),
            "DR warm standby web and provider-gateway must remain enabled",
        )
        require(all(component["replicas"] == 0 for component in merged["components"].values()), "DR component scaling contains nonzero replicas")
        require(
            merged["network"]["externalDependencies"]["database"]["secretRef"]["name"]
            != merged["network"]["externalDependencies"]["otel"]["secretRef"]["name"],
            "DR database and OTel references must be distinct",
        )
        validate_warm_standby_dependency_contracts(merged)


def validate_value_models() -> None:
    values = load_yaml(CHART / "values.yaml")
    primary = load_yaml(CHART / "values-primary.yaml")
    standby = load_yaml(CHART / "values-dr.yaml")
    schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validate_packaged_component_contract(values)
    validate_application_image_contract()
    validate_application_database_role_contract()
    release_schema = json.loads(
        (ROOT / "deploy/release/release-evidence-input.schema.json").read_text(encoding="utf-8")
    )
    release_image_names = set(
        release_schema["properties"]["images"]["items"]["properties"]["name"]["enum"]
    )

    require(release_image_names == PRODUCTION_IMAGES, "Helm/release-evidence image inventory drift")
    require(
        release_schema["properties"]["images"]["minItems"] == len(PRODUCTION_IMAGES)
        and release_schema["properties"]["images"]["maxItems"] == len(PRODUCTION_IMAGES),
        "release-evidence image cardinality drift",
    )
    require(set(values["images"]) == PRODUCTION_IMAGES, "production image inventory drift")
    require(set(values["components"]) == set(COMPONENT_IMAGES), "component/image mapping inventory drift")
    require(set(COMPONENT_DATABASE_ROLES) == set(COMPONENT_IMAGES), "component/database-role inventory drift")
    expected_secret_names = {
        name: expected_runtime_secret_name(name)
        for name in COMPONENT_DATABASE_ROLES
        if expected_runtime_secret_name(name) is not None
    }
    require(
        COMPONENT_RUNTIME_SECRET_NAMES == expected_secret_names,
        "runtime Secret names do not match the independent database-role contract",
    )
    require(COMPONENT_DATABASE_ROLES["pipeline-scheduler"] == "svc_scheduler", "scheduler database role drift")
    require(COMPONENT_DATABASE_ROLES["integration-gateway"] is None, "integration gateway invents a database role")
    require(COMPONENT_DATABASE_ROLES["media-gateway"] == "svc_media_gateway", "media gateway database role drift")
    require("database" not in values["components"]["integration-gateway"]["dependencies"], "integration gateway claims database egress")
    require(
        values["components"]["media-gateway"]["dependencies"]
        == ["database", "redpanda", "otel", "epochAuthority", "allowedGateway"],
        "media gateway dependency contract drift",
    )
    require(
        values["components"]["media-gateway"]["replicas"] == 0,
        "media gateway default replicas must remain zero",
    )
    require(
        all(
            "database" in values["components"][name]["dependencies"]
            for name, role in COMPONENT_DATABASE_ROLES.items()
            if role is not None
        ),
        "a database-backed component omits the database dependency",
    )
    require(all(not component["runtimeSecretRef"]["name"] for component in values["components"].values()), "default chart must not ship runtime Secret references")
    require(not values["webhookSigningSecretRef"]["name"], "default chart must not ship a webhook signing Secret reference")
    require(set(values["network"]["externalDependencies"]) == REQUIRED_DEPENDENCIES, "dependency set drift")
    require(not values["global"]["externalSideEffectsEnabled"], "default values enable side effects")
    require(values["warmStandby"] == {"webReplicas": 0, "providerGatewayReplicas": 0}, "default chart enables warm standby replicas")
    require(
        values["standbyDatabaseSecretRef"]
        == {"name": "", "key": WARM_STANDBY_DATABASE_SECRET_KEY},
        "default chart ships a standby database Secret reference",
    )
    require(values["global"]["activationStage"] == "database", "default primary must start at database stage")
    require(all(not image["digest"] for image in values["images"].values()), "default chart must not ship image digests")
    require(
        all(not dependency["cidrs"] for dependency in values["network"]["externalDependencies"].values()),
        "default chart must not ship environment CIDRs",
    )
    require(
        SIDE_EFFECT_COMPONENTS.issubset(
            {name for name, component in values["components"].items() if component["sideEffect"]}
        ),
        "a known outbound/scheduler/webhook/payment workload is not classified as side-effecting",
    )
    worker_modes = {
        component["mode"]
        for component in values["components"].values()
        if component["image"] == "pipeline-worker"
    }
    require(worker_modes == WORKER_MODES, "pipeline worker mode inventory does not match the runtime contract")
    for name, component in values["components"].items():
        expected_image = COMPONENT_IMAGES[name]
        require(component["image"] == expected_image, f"component {name} uses the wrong production image")
        require(
            component["command"] == IMAGE_COMMANDS[expected_image],
            f"component {name} executable does not match its image contract",
        )
        require(component["port"] == IMAGE_PORTS[expected_image], f"component {name} health port contract drift")
        if expected_image != "pipeline-worker":
            require(component["mode"] == "", f"non-worker component {name} sets WORKER_MODE")
    provider_credential_components = {
        name for name, component in values["components"].items() if component["providerCredentials"]
    }
    require(
        provider_credential_components == {"provider-canary", "provider-gateway"},
        "provider credential projection is broader than the provider processes",
    )
    provider_payload_key_components = {
        name for name, component in values["components"].items() if component.get("providerPayloadKey", False)
    }
    require(
        provider_payload_key_components == {"message-api", "smpp-server", "pipeline-routing"},
        "provider payload key projection does not match the encrypt/transform boundary",
    )
    require(
        provider_payload_key_components.isdisjoint(provider_credential_components),
        "a component requests both full provider credentials and payload-only key projection",
    )
    require(values["probes"]["startup"]["path"] == "/health/live", "startup probe path drift")
    require(values["probes"]["readiness"]["path"] == "/health/ready", "readiness probe path drift")
    require(values["probes"]["liveness"]["path"] == "/health/live", "liveness probe path drift")

    primary_values = production_fixture(recursive_merge(values, primary))
    validate_merged_component_contracts(primary_values, values)
    jsonschema.Draft202012Validator(schema).validate(primary_values)
    require(primary_values["global"]["siteRole"] == "primary", "primary overlay site role drift")
    require(primary_values["global"]["activationStage"] == "database", "primary must initially run no app")
    require(not primary_values["global"]["externalSideEffectsEnabled"], "primary initial side effects must be disabled")
    require(primary_values["components"]["media-gateway"]["replicas"] == 0, "primary media gateway is not fenced")
    primary_runtime_refs = {
        name: primary_values["components"][name]["runtimeSecretRef"]["name"]
        for name in COMPONENT_RUNTIME_SECRET_NAMES
    }
    require(primary_runtime_refs == COMPONENT_RUNTIME_SECRET_NAMES, "production fixture runtime Secret mapping drift")
    require(
        len(set(primary_runtime_refs.values())) == len(primary_runtime_refs),
        "production fixture reuses a runtime Secret across backend workloads",
    )
    require(not primary_values["components"]["web"]["runtimeSecretRef"]["name"], "web runtime Secret drift")
    require(
        primary_values["webhookSigningSecretRef"]["name"] == "external-webhook-signing-keys",
        "webhook signing Secret fixture drift",
    )
    require(
        primary_values["webhookSigningSecretRef"]["name"] not in primary_runtime_refs.values(),
        "webhook signing Secret reuses a runtime Secret",
    )
    require(
        primary_values["webhookSigningSecretRef"]["name"] != primary_values["providerCredentialsSecretRef"]["name"],
        "webhook signing Secret reuses provider credentials",
    )

    dr_values = recursive_merge(primary_values, standby)
    dr_values["global"]["siteID"] = "production-dr"
    dr_values["standbyDatabaseSecretRef"]["name"] = (
        WARM_STANDBY_DATABASE_SECRET_NAME
    )
    validate_merged_component_contracts(dr_values, values)
    jsonschema.Draft202012Validator(schema).validate(dr_values)
    require(dr_values["global"]["environment"] == "production-dr", "DR environment drift")
    require(dr_values["global"]["siteRole"] == "warm_standby", "DR role drift")
    require(dr_values["global"]["activationStage"] == "standby", "DR activation must be standby")
    require(not dr_values["global"]["externalSideEffectsEnabled"], "DR side effects enabled")
    require(dr_values["global"]["globalKillSwitch"], "DR global kill switch disabled")
    require(dr_values["global"]["providerKillSwitch"], "DR provider kill switch disabled")
    require(not dr_values["providerCredentialsSecretRef"]["name"], "DR references provider credentials")
    require(not dr_values["providerCredentialsSecretRef"]["rootCAKey"], "DR references a provider root CA")
    require(not dr_values["webhookSigningSecretRef"]["name"], "DR references webhook signing secrets")
    require(
        all(not component["runtimeSecretRef"]["name"] for component in dr_values["components"].values()),
        "DR references runtime secrets",
    )
    require(dr_values["webRuntimeConfigMapRef"]["name"] == "external-web-runtime", "DR web runtime config drift")
    require(
        dr_values["standbyDatabaseSecretRef"]
        == {
            "name": WARM_STANDBY_DATABASE_SECRET_NAME,
            "key": WARM_STANDBY_DATABASE_SECRET_KEY,
        },
        "DR dedicated standby database Secret mapping drift",
    )
    require(dr_values["warmStandby"] == WARM_STANDBY_REPLICAS, "DR warm standby replica allowlist drift")
    require(
        all(dr_values["components"][name]["enabled"] for name in WARM_STANDBY_COMPONENTS),
        "DR warm standby web and provider-gateway must remain enabled",
    )
    require(
        all(component["replicas"] == 0 for component in dr_values["components"].values()),
        "DR overlay contains nonzero component scaling",
    )
    for dependency in primary_values["network"]["externalDependencies"].values():
        require(dependency["configurationChecksum"], "dependency configuration checksum missing")
    validate_warm_standby_dependency_contracts(dr_values)
    validate_cidrs(primary_values)


def require_tokens(path: Path, tokens: tuple[str, ...]) -> None:
    content = path.read_text(encoding="utf-8")
    for token in tokens:
        require(token in content, f"{path.relative_to(ROOT)} missing security token: {token}")


def validate_application_image_contract() -> None:
    require_tokens(
        ROOT / "deploy/compose/Dockerfile.backend",
        (
            "control-api|message-api|pipeline-worker|provider-gateway|smpp-server|integration-gateway|media-gateway",
            '-o /out/service "./cmd/${SERVICE}"',
            "COPY --from=build --chown=65532:65532 /out/service /app/service",
            'ENTRYPOINT ["/app/service"]',
        ),
    )
    require_tokens(
        ROOT / "scripts/build-multiarch.sh",
        (
            "for service in control-api message-api pipeline-worker provider-gateway smpp-server integration-gateway media-gateway; do",
            "--build-arg \"SERVICE=$service\"",
            "deploy/compose/Dockerfile.web",
            "7 Go services and web",
        ),
    )


def validate_application_database_role_contract() -> None:
    evidence = {
        ROOT / "internal/controlapi/runtime/builder.go": ('RequiredRole: "svc_control_api"',),
        ROOT / "internal/messageapi/runtime/builder.go": ('RequiredRole:     "svc_ingest"',),
        ROOT / "internal/smpp/runtime/builder.go": ('RequiredRole:     "svc_ingest"',),
        ROOT / "internal/providergateway/builder.go": (
            'primaryDatabaseRole = "svc_routing"',
            'standbyDatabaseRole = "svc_standby_readiness"',
        ),
        ROOT / "internal/pipelineworker/outbox.go": ('serviceDatabaseRole = "svc_routing"',),
        ROOT / "internal/pipelineworker/scheduler.go": ('RequiredRole: "svc_scheduler"',),
        ROOT / "internal/pipelineworker/storage.go": ('const storageDatabaseRole = "svc_compliance"',),
        ROOT / "internal/pipelineworker/stages.go": ('return "svc_compliance"', 'return "svc_billing"', 'return "svc_routing"'),
        ROOT / "internal/pipelineworker/report_archive.go": ('const archiveDatabaseRole = "svc_archive"',),
        ROOT / "internal/pipelineworker/webhook.go": ('RequiredRole: serviceDatabaseRole',),
        ROOT / "internal/mediagateway/active_repository_postgres.go": (
            'activeRepositoryDatabaseRole    = "svc_media_gateway"',
            "RequiredRole:     activeRepositoryDatabaseRole",
        ),
    }
    for path, tokens in evidence.items():
        require_tokens(path, tokens)

    integration_builder = ROOT / "internal/integrationgateway/builder.go"
    integration_content = integration_builder.read_text(encoding="utf-8")
    for forbidden in (
        "platform/postgres",
        "platformpostgres.Open",
        "loaded.DatabaseURL",
    ):
        require(forbidden not in integration_content, f"integration gateway unexpectedly uses database token: {forbidden}")

    compose = (ROOT / "deploy/compose/compose.yaml").read_text(encoding="utf-8")
    match = re.search(r"\n  integration-gateway:\n(?P<body>.*?)(?=\n  media-gateway:\n)", compose, re.DOTALL)
    require(match is not None, "Compose integration gateway block is missing")
    require("DATABASE_URL:" not in match.group("body"), "Compose integration gateway receives an unused database credential")
    media_match = re.search(r"\n  media-gateway:\n(?P<body>.*?)(?=\n  web:\n)", compose, re.DOTALL)
    require(media_match is not None, "Compose media gateway block is missing")
    media_body = media_match.group("body")
    for token in (
        "SERVICE: media-gateway",
        "HTTP_ADDR: :8087",
        "DMD_MODE: disabled",
        "sms.platform.capability: dmd_disabled_inert_runtime",
        "sms.platform.dmd_mode: disabled",
    ):
        require(token in media_body, f"Compose media gateway block lacks inert token: {token}")
    for forbidden in ("DATABASE_URL:", "DMD_MEDIA_SCOPE:", "DMD_LOCAL_FIXTURE_ENABLED:", "ports:"):
        require(forbidden not in media_body, f"Compose media gateway block contains active token: {forbidden}")
    require("<<: *app-environment" not in media_body, "Compose media gateway inherits unrelated application secrets")
    for forbidden in ("REAL_SEND_ENABLED:", "API_SECRET:", "REDIS_URL:", "S3_SECRET_ACCESS_KEY:"):
        require(forbidden not in media_body, f"Compose media gateway projects forbidden environment: {forbidden}")


def validate_template_block_balance() -> None:
    action_pattern = re.compile(r"{{-?\s*(.*?)\s*-?}}", re.DOTALL)
    openers = {"define", "range", "if", "with", "block"}
    for path in sorted((CHART / "templates").glob("*.tpl")):
        stack: list[str] = []
        for match in action_pattern.finditer(path.read_text(encoding="utf-8")):
            action = match.group(1).strip()
            if not action or action.startswith(("/*", "//")):
                continue
            keyword = action.split(maxsplit=1)[0]
            if keyword in openers:
                stack.append(keyword)
            elif keyword == "else":
                require(bool(stack), f"{path.relative_to(ROOT)} contains else outside a template block")
            elif keyword == "end":
                require(bool(stack), f"{path.relative_to(ROOT)} contains an unmatched end")
                stack.pop()
        require(not stack, f"{path.relative_to(ROOT)} has unclosed template blocks: {stack}")


def validate_templates() -> None:
    validate_template_block_balance()
    deployment = CHART / "templates/deployments.tpl"
    require_tokens(
        deployment,
        (
            'printf "%s@%s"',
            "automountServiceAccountToken: false",
            "runAsNonRoot: true",
            "runAsUser: 65532",
            "seccompProfile:",
            "type: RuntimeDefault",
            "allowPrivilegeEscalation: false",
            "privileged: false",
            "readOnlyRootFilesystem: true",
            'drop: ["ALL"]',
            "startupProbe:",
            "readinessProbe:",
            "livenessProbe:",
            "resources:",
            "topologySpreadConstraints:",
            "podAntiAffinity:",
            "checksum/external-dependencies:",
            'if and (eq $.Values.global.siteRole "primary") (gt $replicas 0) (ne $component.image "web")',
            "components.%s.runtimeSecretRef.name is required for an active backend workload",
            "RUNNING_IMAGE_DIGEST",
            "EXPECTED_IMAGE_DIGEST",
            "HTTP_ADDR",
            "DMD_MODE",
            'eq $name "provider-canary"',
            "$providerProjection",
            "$payloadKeyProjection",
            "$providerMaterialProjection",
            "PROVIDER_SECRET_DIRECTORY",
            "PROVIDER_ROOT_CA_FILE",
            "mountPath: /var/run/secrets/sms-platform/provider",
            "$webhookSigningProjection",
            "WEBHOOK_SECRET_DIRECTORY",
            "mountPath: /var/run/secrets/sms-platform/webhook",
            "$outboxWorkerIdentity",
            "OUTBOX_WORKER_INSTANCE_ID",
            "fieldPath: metadata.uid",
            "active pipeline-webhook signing Secret reference is required",
            "defaultMode: 288",
            "key: payload-aead-key",
            "path: payload-aead-key",
            "external web runtime ConfigMap reference is required",
            "$standbyProvider",
            "warm standby dedicated database Secret reference is required",
            "checksum/standby-database-secret-ref:",
            "warm standby OTel Secret reference is required",
            "PROVIDER_MODE",
            "/usr/share/nginx/html/runtime-config.json",
        ),
    )
    require_tokens(CHART / "templates/serviceaccounts.tpl", ("automountServiceAccountToken: false",))
    require_tokens(
        CHART / "templates/configmap.tpl",
        (
            "APP_VERSION:",
            "EXPECTED_MIGRATION_VERSION:",
            "EXPECTED_RLS_MIGRATION_CHECKSUM:",
            "REAL_SEND_ENABLED:",
            "GLOBAL_KILL_SWITCH:",
            "PROVIDER_KILL_SWITCH:",
        ),
    )
    require_tokens(CHART / "templates/services.tpl", ("type: ClusterIP",))
    require_tokens(CHART / "templates/pdb.tpl", ("apiVersion: policy/v1", "maxUnavailable: 1"))
    require_tokens(
        CHART / "templates/networkpolicies.tpl",
        (
            "sms-platform-default-deny",
            "policyTypes: [Ingress, Egress]",
            "ingress: []",
            "egress: []",
            "namespaceLabels",
            "allowedGateway",
            "externalSideEffectsEnabled",
            "and $component.publicIngress $active",
            "$standbyDependency",
            'list "database" "otel"',
            "ipBlock:",
            'if eq $name "media-gateway"',
            "No media-gateway Pod is permitted by this release",
        ),
    )
    require_tokens(
        CHART / "templates/validate.tpl",
        (
            "standby/restore external side effects must be false",
            "standby/restore must not reference provider credentials",
            "standby/restore must not reference webhook signing secrets",
            "external side effects may be enabled only at the primary site",
            "standby/database/api stages must keep external side effects disabled",
            "provider-canary/provider/async stages require explicit external side effect enablement",
            "components.%s.runtimeSecretRef.name is required at the primary site",
            "runtimeSecretRef.name must be unique per enabled backend workload",
            "standby/restore component %s must not reference runtime secrets",
            "standby/restore component %s configured replicas must remain zero",
            "warm standby kill switches must remain enabled",
            "warm standby requires exactly one web and one passive provider-gateway replica",
            "warm standby web runtime ConfigMap reference is required",
            "warm standby database and OTel Secret references must be distinct",
            "warm standby dependency %s requires a narrow private RFC1918/ULA CIDR (/28+ IPv4 or /120+ IPv6)",
            "warm standby dependency %s permits at most four narrow CIDRs",
            "web component must not reference a runtime Secret",
            "configurationChecksum must be sha256",
            "requires explicit CIDRs",
            "contains an allow-all CIDR",
            "primary siteRole requires production-primary environment",
            "warm_standby siteRole requires production-dr environment",
            "webhook signing Secret must be distinct from workload runtime Secrets",
            "webhook signing Secret must be distinct from provider credentials",
            "media-gateway replicas must remain zero until the production composition root is reviewed",
        ),
    )
    all_templates = "\n".join(path.read_text(encoding="utf-8") for path in (CHART / "templates").glob("*"))
    require("kind: Secret" not in all_templates, "chart creates a Kubernetes Secret")
    for forbidden in ("hostNetwork: true", "hostPID: true", "hostIPC: true", "hostPath:", "type: LoadBalancer"):
        require(forbidden not in all_templates, f"chart contains forbidden setting: {forbidden}")


def validate_baseline_and_contract() -> None:
    baseline_path = ROOT / "deploy/kubernetes/namespace-baseline.yaml"
    with baseline_path.open(encoding="utf-8") as handle:
        documents = list(yaml.safe_load_all(handle))
    kinds = {document["kind"]: document for document in documents}
    require(set(kinds) == {"Namespace", "ResourceQuota", "LimitRange"}, "namespace baseline kind drift")
    labels = kinds["Namespace"]["metadata"]["labels"]
    require(labels["pod-security.kubernetes.io/enforce"] == "restricted", "restricted PSA not enforced")
    require(kinds["ResourceQuota"]["spec"]["hard"]["services.loadbalancers"] == "0", "LoadBalancer quota not zero")
    contract = json.loads(
        (ROOT / "deploy/kubernetes/external-dependencies.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator.check_schema(contract)
    dependency = contract["$defs"]["dependency"]
    require(
        {"release", "artifact_digest", "configuration_checksum", "ready", "evidence_ref"}
        == set(dependency["required"]),
        "external dependency readiness contract is incomplete",
    )


def validate_observability_assets(production_ready: bool = False) -> None:
    grafana = ROOT / "deploy/compose/config/grafana"
    dashboard_dir = grafana / "dashboards"
    dashboard_paths = {path.name: path for path in dashboard_dir.glob("*.json")}
    require(set(dashboard_paths) == set(DASHBOARD_SPECS), "Grafana dashboard inventory drift")

    inventory = load_yaml(METRIC_PRODUCER_INVENTORY)
    producer_metrics = validate_metric_producer_inventory(inventory, ROOT)
    missing_source_by_rule = validate_missing_source_non_operational_inventory(
        inventory, producer_metrics
    )
    dashboards = {
        filename: json.loads(path.read_text(encoding="utf-8"))
        for filename, path in dashboard_paths.items()
    }
    operational_dashboards, planned_dashboards = validate_dashboard_classification(
        inventory, dashboards
    )

    dashboard_uids: set[str] = set()
    operational_dashboard_uids: set[str] = set()
    for filename, (expected_uid, expected_title) in DASHBOARD_SPECS.items():
        dashboard = dashboards[filename]
        require(dashboard.get("uid") == expected_uid, f"{filename} dashboard UID drift")
        require(dashboard.get("title") == expected_title, f"{filename} dashboard title drift")
        require(dashboard.get("editable") is False, f"{filename} must be provisioned read-only")
        require(isinstance(dashboard.get("version"), int), f"{filename} lacks a dashboard version")
        validate_dashboard_query_sources(
            filename,
            dashboard,
            producer_metrics,
            filename in operational_dashboards,
        )
        for panel in dashboard["panels"]:
            datasource = panel.get("datasource", {})
            require(datasource.get("uid") == "prometheus", f"{filename} panel datasource UID drift")
        require(expected_uid not in dashboard_uids, f"duplicate Grafana dashboard UID: {expected_uid}")
        dashboard_uids.add(expected_uid)
        if filename in operational_dashboards:
            operational_dashboard_uids.add(expected_uid)
    require(
        planned_dashboards,
        "planned dashboard inventory is empty; templates would be misrepresented as operational",
    )

    datasource_dir = grafana / "provisioning/datasources"
    datasource_paths = sorted(datasource_dir.glob("*.yaml"))
    require(
        [path.name for path in datasource_paths] == ["datasources.yaml"],
        "Grafana must have one authoritative datasource provisioning file",
    )
    datasource_config = load_yaml(datasource_paths[0])
    datasources = datasource_config.get("datasources", [])
    require(
        {source.get("uid") for source in datasources} == {"prometheus", "loki", "tempo"},
        "Grafana datasource UID inventory drift",
    )
    require(all(source.get("editable") is False for source in datasources), "Grafana datasources must be read-only")
    prometheus_source = next(source for source in datasources if source.get("uid") == "prometheus")
    require(prometheus_source.get("isDefault") is True, "Prometheus is not the default Grafana datasource")

    provider_config = load_yaml(grafana / "provisioning/dashboards/dashboards.yaml")
    providers = provider_config.get("providers", [])
    require(len(providers) == 1, "Grafana dashboard provider inventory drift")
    provider = providers[0]
    require(provider.get("disableDeletion") is True, "Grafana dashboard deletion is not disabled")
    require(provider.get("allowUiUpdates") is False, "Grafana dashboard UI mutation is enabled")
    require(
        provider.get("options", {}).get("path") == "/var/lib/grafana/dashboards",
        "Grafana dashboard provider path drift",
    )

    alert_classification = inventory.get("alerts")
    require(isinstance(alert_classification, dict), "alert operational classification is missing")
    require(
        set(alert_classification).issubset({"active", "planned"})
        and alert_classification.get("active") == ACTIVE_ALERT_RULES,
        "alert active/planned classification drift",
    )
    planned_alert_reference = alert_classification.get("planned")
    require(
        planned_alert_reference in (None, "", [])
        or planned_alert_reference == PLANNED_ALERT_RULES,
        "planned alert rule reference drift",
    )
    prometheus_dir = ROOT / "deploy/compose/config/prometheus"
    active_alert_path = prometheus_dir / ACTIVE_ALERT_RULES
    planned_alert_path = prometheus_dir / PLANNED_ALERT_RULES
    require(active_alert_path.is_file(), "active Prometheus alert rules are missing")
    require(
        sorted(active_alert_path.parent.glob("*.yaml")) == [active_alert_path],
        "Prometheus active rule directory contains an unclassified rule file",
    )

    active_config = load_yaml(active_alert_path)
    active_groups = active_config.get("groups", [])
    require(isinstance(active_groups, list) and active_groups, "active Prometheus alert groups are empty")
    active_alerts = [rule for group in active_groups for rule in group.get("rules", [])]
    require(active_alerts, "active Prometheus alert inventory is empty")
    non_operational_loaded_alerts = validate_alert_metric_sources(
        active_alerts,
        producer_metrics,
        active=True,
        missing_source_by_rule=missing_source_by_rule,
    )

    planned_alerts: list[dict[str, Any]] = []
    if planned_alert_reference == PLANNED_ALERT_RULES:
        require(planned_alert_path.is_file(), "classified planned Prometheus alert rules are missing")
        planned_config = load_yaml(planned_alert_path)
        planned_groups = planned_config.get("groups", [])
        require(
            isinstance(planned_groups, list) and planned_groups,
            "planned Prometheus alert groups are empty",
        )
        planned_alerts = [rule for group in planned_groups for rule in group.get("rules", [])]
        require(planned_alerts, "planned Prometheus alert inventory is empty")
        validate_alert_metric_sources(planned_alerts, producer_metrics, active=False)
    else:
        require(
            not planned_alert_path.exists(),
            "unclassified planned Prometheus alert file is present",
        )

    all_alerts = active_alerts + planned_alerts
    names = [rule.get("alert") for rule in all_alerts]
    active_alert_names = {str(rule["alert"]) for rule in active_alerts}
    require(names and all(names), "Prometheus contains a rule without an alert name")
    require(len(names) == len(set(names)), "Prometheus alert names are not unique across active and planned rules")
    severities: set[str] = set()
    for rule in all_alerts:
        name = str(rule["alert"])
        require(bool(str(rule.get("expr", "")).strip()), f"{name} has an empty expression")
        labels = rule.get("labels", {})
        severity = labels.get("severity")
        require(severity in {"P0", "P1", "P2", "P3"}, f"{name} has an invalid severity")
        severities.add(severity)
        require(bool(str(labels.get("owner", "")).strip()), f"{name} has no owner")
        annotations = rule.get("annotations", {})
        require(
            REQUIRED_ALERT_ANNOTATIONS.issubset(annotations),
            f"{name} lacks required incident annotations",
        )
        dashboard_ref = str(annotations["dashboard"])
        require(dashboard_ref.startswith("/d/"), f"{name} dashboard reference is not canonical")
        require(dashboard_ref.removeprefix("/d/") in dashboard_uids, f"{name} references an unknown dashboard")
        if name in active_alert_names and name not in non_operational_loaded_alerts:
            require(
                dashboard_ref.removeprefix("/d/") in operational_dashboard_uids,
                f"producer-backed active alert {name} references a planned non-operational dashboard",
            )
        runbook_ref = str(annotations["runbook"])
        require(runbook_ref.startswith("docs/runbooks/"), f"{name} runbook is outside the runbook directory")
        require((ROOT / runbook_ref).is_file(), f"{name} references a missing runbook")
    require(
        severities == {"P0", "P1", "P2", "P3"},
        "loaded/declared P0-P3 alert severity coverage is incomplete",
    )
    validate_production_observability(non_operational_loaded_alerts, production_ready)

    prometheus_config = load_yaml(ROOT / "deploy/compose/config/prometheus.yaml")
    require(
        prometheus_config.get("rule_files") == ["/etc/prometheus/rules/*.yaml"],
        "Prometheus rule file binding drift",
    )
    alert_targets = (
        prometheus_config.get("alerting", {})
        .get("alertmanagers", [{}])[0]
        .get("static_configs", [{}])[0]
        .get("targets", [])
    )
    require(alert_targets == ["alertmanager:9093"], "Prometheus Alertmanager target drift")

    alertmanager = load_yaml(ROOT / "deploy/compose/config/alertmanager.yaml")
    route = alertmanager.get("route", {})
    require(route.get("receiver") == "local-observability-only", "Alertmanager root receiver drift")
    require(
        set(route.get("group_by", []))
        == {"alertname", "severity", "owner", "site_id", "provider_id", "tenant_token"},
        "Alertmanager incident grouping dimensions drift",
    )
    require(route.get("group_wait") == "30s", "Alertmanager group_wait drift")
    require(route.get("group_interval") == "5m", "Alertmanager group_interval drift")
    require(route.get("repeat_interval") == "4h", "Alertmanager repeat_interval drift")
    require(
        {receiver.get("name") for receiver in alertmanager.get("receivers", [])}
        == {"local-observability-only"},
        "Alertmanager receiver inventory drift",
    )
    require(bool(alertmanager.get("inhibit_rules")), "Alertmanager lacks a severity inhibition rule")

    compose = (ROOT / "deploy/compose/compose.yaml").read_text(encoding="utf-8")
    for mount in (
        "../config/alertmanager.yaml:/etc/alertmanager/alertmanager.yml:ro",
        "../config/prometheus/rules:/etc/prometheus/rules:ro",
        "../config/grafana/provisioning:/etc/grafana/provisioning:ro",
        "../config/grafana/dashboards:/var/lib/grafana/dashboards:ro",
    ):
        require(mount in compose, f"Compose lacks observability mount: {mount}")
    require("prom/alertmanager:v0.33.1" in compose, "Compose Alertmanager version drift")


def validate_telemetry_runtime_contract() -> None:
    values = load_yaml(CHART / "values.yaml")
    require(values["global"]["telemetryTraceSampleRatio"] == 0.1, "production trace sample policy drift")
    require(
        values["global"]["telemetryMetricExportIntervalMilliseconds"] == 15000,
        "production metric export interval drift",
    )
    require(
        values["network"]["externalDependencies"]["otel"]["ports"] == [4318],
        "production OTLP dependency must expose only OTLP/HTTP port 4318",
    )
    for name, component in values["components"].items():
        if component["image"] != "web":
            require("otel" in component["dependencies"], f"backend component {name} lacks its OTel dependency")

    require_tokens(
        CHART / "templates/configmap.tpl",
        ("OTEL_TRACES_SAMPLER_ARG:", "OTEL_METRIC_EXPORT_INTERVAL:"),
    )
    require_tokens(
        CHART / "templates/validate.tpl",
        (
            "global.telemetryTraceSampleRatio must be between 0 and 1",
            "global.telemetryMetricExportIntervalMilliseconds must be between 1000 and 300000",
        ),
    )

    collector = load_yaml(ROOT / "deploy/compose/config/otel-collector.yaml")
    protocols = collector.get("receivers", {}).get("otlp", {}).get("protocols", {})
    require(set(protocols) == {"grpc", "http"}, "collector OTLP receiver protocol inventory drift")
    require(
        protocols["http"].get("endpoint") == "0.0.0.0:4318",
        "collector OTLP/HTTP receiver endpoint drift",
    )
    processors = collector.get("processors", {})
    memory = processors.get("memory_limiter", {})
    require(
        memory.get("check_interval") == "1s"
        and memory.get("spike_limit_mib") == 64
        and memory.get("limit_mib") == 256,
        "collector memory limiter is not the reviewed bounded policy",
    )
    batch = processors.get("batch", {})
    require(
        batch.get("send_batch_size") == 512
        and batch.get("send_batch_max_size") == 1024
        and batch.get("timeout") == "5s",
        "collector batch policy drift",
    )
    exporters = collector.get("exporters", {})
    require(set(exporters) == {"prometheus", "otlphttp/tempo"}, "collector exporter inventory drift")
    prometheus_exporter = exporters["prometheus"]
    require(prometheus_exporter.get("endpoint") == "0.0.0.0:8889", "collector Prometheus endpoint drift")
    require(
        prometheus_exporter.get("resource_to_telemetry_conversion", {}).get("enabled") is True,
        "collector does not project bounded resource labels to Prometheus",
    )
    tempo_exporter = exporters["otlphttp/tempo"]
    require(
        tempo_exporter.get("endpoint") == "http://tempo:4318"
        and tempo_exporter.get("tls", {}).get("insecure") is True,
        "local collector-to-Tempo transport drift",
    )
    pipelines = collector.get("service", {}).get("pipelines", {})
    require(set(pipelines) == {"metrics", "traces"}, "collector must not ingest unredacted application logs")
    require(
        pipelines["metrics"]
        == {"receivers": ["otlp"], "processors": ["memory_limiter", "batch"], "exporters": ["prometheus"]},
        "collector metrics pipeline drift",
    )
    require(
        pipelines["traces"]
        == {"receivers": ["otlp"], "processors": ["memory_limiter", "batch"], "exporters": ["otlphttp/tempo"]},
        "collector traces pipeline drift",
    )

    prometheus = load_yaml(ROOT / "deploy/compose/config/prometheus.yaml")
    scrape_jobs = {job.get("job_name"): job for job in prometheus.get("scrape_configs", [])}
    collector_targets = scrape_jobs.get("otel-collector", {}).get("static_configs", [{}])[0].get("targets", [])
    require(collector_targets == ["otel-collector:8889"], "Prometheus collector scrape target drift")

    compose = (ROOT / "deploy/compose/compose.yaml").read_text(encoding="utf-8")
    for token in (
        "OTEL_EXPORTER_OTLP_ENDPOINT: ${OTEL_EXPORTER_OTLP_ENDPOINT:-}",
        "OTEL_TRACES_SAMPLER_ARG: ${OTEL_TRACES_SAMPLER_ARG:-1}",
        "OTEL_METRIC_EXPORT_INTERVAL: ${OTEL_METRIC_EXPORT_INTERVAL:-5000}",
        "otel/opentelemetry-collector-contrib:0.157.0",
        "../config/otel-collector.yaml:/etc/otelcol-contrib/config.yaml:ro",
        "/tmp:rw,noexec,nosuid,size=32m",
    ):
        require(token in compose, f"Compose telemetry contract missing: {token}")
    compose_script = (ROOT / "deploy/compose/bin/compose.sh").read_text(encoding="utf-8")
    require(
        "export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318" in compose_script,
        "observability profile does not select the local OTLP/HTTP collector",
    )

    go_mod = (ROOT / "go.mod").read_text(encoding="utf-8")
    direct_otel_modules = {
        "go.opentelemetry.io/otel",
        "go.opentelemetry.io/otel/metric",
        "go.opentelemetry.io/otel/trace",
        "go.opentelemetry.io/otel/sdk",
        "go.opentelemetry.io/otel/sdk/metric",
        "go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp",
        "go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp",
    }
    for module in direct_otel_modules:
        require(f"\t{module} v1.45.0\n" in go_mod, f"Go OTel module is not pinned exactly: {module}")
    require(
        "go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp" not in go_mod,
        "generic otelhttp would expose raw URL paths at the privacy boundary",
    )
    vendor_manifest = (ROOT / "vendor/modules.txt").read_text(encoding="utf-8")
    require(
        "go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp" not in vendor_manifest,
        "removed raw-path HTTP instrumentation remains in vendor",
    )
    for module in direct_otel_modules:
        require(f"# {module} v1.45.0\n## explicit;" in vendor_manifest, f"vendored OTel pin drift: {module}")
    locked_versions = load_yaml(ROOT / "versions.lock")
    locked_otel = locked_versions.get("go_dependencies", {}).get("opentelemetry", {})
    require(locked_otel.get("version") == "v1.45.0", "versions.lock OTel version drift")
    require(set(locked_otel.get("modules", [])) == direct_otel_modules, "versions.lock OTel module inventory drift")
    require(
        locked_versions.get("local_compose", {}).get("observability", {}).get("otel_collector")
        == "otel/opentelemetry-collector-contrib:0.157.0",
        "versions.lock Collector version drift",
    )

    require_tokens(
        ROOT / "internal/platform/telemetry/runtime.go",
        (
            "otlptracehttp.WithEndpoint(parsedEndpoint.Host)",
            "otlpmetrichttp.WithEndpoint(parsedEndpoint.Host)",
            'otlptracehttp.WithURLPath("/v1/traces")',
            'otlpmetrichttp.WithURLPath("/v1/metrics")',
            "otlptracehttp.WithHeaders(map[string]string{})",
            "otlpmetrichttp.WithHeaders(map[string]string{})",
            "otlptracehttp.WithInsecure()",
            'attribute.String("service.name", config.ServiceName)',
            "sdktrace.ParentBased(sdktrace.TraceIDRatioBased(config.TraceSampleRatio))",
            "sdktrace.WithMaxQueueSize(2048)",
            "sdktrace.WithMaxExportBatchSize(512)",
        ),
    )
    require_tokens(
        ROOT / "internal/platform/telemetry/http.go",
        (
            'probePath(request.URL.Path)',
            'routeLabel(request.Pattern)',
            '"sms.http.requests"',
            '"sms.http.request.duration"',
        ),
    )
    require_tokens(
        ROOT / "internal/platform/telemetry/business.go",
        (
            '"sms.message.acceptance"',
            '"sms.segments.processed"',
            '"sms.provider.submit"',
            '"sms.provider.duplicate_risk"',
        ),
    )
    require_tokens(
        ROOT / "internal/platform/app/app.go",
        ("telemetry.New(", "telemetry.NewReadiness(", "telemetry.HTTPHandler(", "runtime.Shutdown(ctx)"),
    )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--site-values", help="absolute local site values file")
    result.add_argument("--site-role", choices=("primary", "dr"), help="authoritative overlay for --site-values")
    result.add_argument(
        "--snapshot-output",
        help="absolute non-existent path for an immutable owned mode-0400 site-values snapshot",
    )
    result.add_argument(
        "--expected-deployment-epoch",
        help="exact requested promotion epoch required in the merged site values",
    )
    return result


def main() -> int:
    try:
        args = parser().parse_args()
        require(bool(args.site_values) == bool(args.site_role), "--site-values and --site-role must be supplied together")
        require(
            not args.snapshot_output or bool(args.site_values),
            "--snapshot-output requires --site-values and --site-role",
        )
        require(
            not args.expected_deployment_epoch or bool(args.site_values),
            "--expected-deployment-epoch requires --site-values and --site-role",
        )
        site_values_path = args.site_values
        snapshot_digest = ""
        if args.snapshot_output:
            snapshot_digest = snapshot_site_values(args.site_values, args.snapshot_output)
            site_values_path = args.snapshot_output
        validate_value_models()
        validate_templates()
        validate_baseline_and_contract()
        if site_values_path:
            validate_site_file(
                site_values_path,
                args.site_role,
                args.expected_deployment_epoch,
            )
        validate_observability_assets(production_ready=bool(args.site_values))
        validate_telemetry_runtime_contract()
    except (DeploymentValidationError, OSError, ValueError, yaml.YAMLError, jsonschema.ValidationError) as exc:
        print(f"Phase 8 deployment validation failed: {exc}", file=sys.stderr)
        return 2
    print("Phase 8 deployment values, schemas and static security invariants are valid.")
    if args.site_values:
        print(f"The exact {args.site_role} site values file is structurally valid and fail-closed.")
    if args.snapshot_output:
        print(f"Validated immutable site values snapshot sha256:{snapshot_digest}")
    print("A Helm render, Kubernetes server dry-run and real dependency readiness check remain external gates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
