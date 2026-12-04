#!/usr/bin/env python3
"""Validate the immutable inputs required for a manually staged DR promotion.

This validator deliberately performs no cluster or provider calls.  A successful
result proves only that the evidence envelope is structurally complete and
internally consistent; it is never RPO/RTO or promotion-success evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import stat
import sys
from pathlib import Path
from typing import Any


SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
STAGES = ("database", "api", "provider-canary", "provider", "async")
DEPENDENCIES = (
    "postgres",
    "redis",
    "redpanda",
    "clickhouse",
    "s3",
    "otel",
    "epoch-authority",
    "allowed-gateway",
)
STAGE_GATES = {
    "database": (
        "database_promoted",
        "object_storage_promoted",
        "epoch_advanced",
        "stale_epoch_rejected",
    ),
    "api": ("database_ready", "epoch_distributed", "stale_epoch_rejected"),
    "provider-canary": ("api_verified", "canary_route_authorized"),
    "provider": ("canary_submit_verified", "canary_dlr_verified"),
    "async": (
        "provider_egress_verified",
        "outbox_reconciliation_ready",
        "nonterminal_review_ready",
    ),
}
PREVIOUS_STAGE = {
    "database": "standby",
    "api": "database",
    "provider-canary": "api",
    "provider": "provider-canary",
    "async": "provider",
}


class EvidenceError(ValueError):
    """Evidence failed a fail-closed validation rule."""


def fail(message: str) -> None:
    raise EvidenceError(message)


def read_regular_json(root: Path, name: str) -> tuple[dict[str, Any], bytes]:
    path = root / name
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        fail(f"missing evidence file: {name}")
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        fail(f"evidence must be a regular non-symlink file: {name}")
    raw = path.read_bytes()
    if not raw or len(raw) > 1_048_576:
        fail(f"evidence file has invalid size: {name}")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        fail(f"invalid JSON in {name}: {exc}")
    if not isinstance(value, dict):
        fail(f"top-level JSON value must be an object: {name}")
    return value, raw


def require_exact_keys(value: dict[str, Any], required: set[str], name: str) -> None:
    missing = required - value.keys()
    extra = value.keys() - required
    if missing or extra:
        fail(f"{name} keys mismatch; missing={sorted(missing)}, extra={sorted(extra)}")


def safe_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value) or ".." in value:
        fail(f"{field} must be a non-placeholder safe identifier")
    lowered = value.lower()
    if any(marker in lowered for marker in ("todo", "tbd", "example", "placeholder", "unknown", "replace")):
        fail(f"{field} contains a placeholder")
    return value


def timestamp(value: Any, field: str) -> dt.datetime:
    if not isinstance(value, str) or not value.endswith(("Z", "+00:00")):
        fail(f"{field} must be an RFC3339 UTC timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        fail(f"{field} must be an RFC3339 UTC timestamp")
    if parsed.tzinfo is None:
        fail(f"{field} must include a timezone")
    if parsed.year < 2020:
        fail(f"{field} contains a sentinel or unsupported historical timestamp")
    return parsed


def digest_is_placeholder(value: str, prefix: str = "") -> bool:
    body = value[len(prefix) :]
    return len(set(body)) == 1


def common_match(
    value: dict[str, Any], incident: dict[str, Any], name: str, source_required: bool = True
) -> None:
    if value.get("incident_id") != incident["incident_id"]:
        fail(f"{name}.incident_id does not match incident.json")
    if value.get("deployment_id") != incident["deployment_id"]:
        fail(f"{name}.deployment_id does not match incident.json")
    if source_required and value.get("source_site") != incident["source_site"]:
        fail(f"{name}.source_site does not match incident.json")
    if value.get("target_site") != incident["target_site"]:
        fail(f"{name}.target_site does not match incident.json")


def validate_incident(
    root: Path,
    expected_deployment: str,
    expected_source: str,
    expected_target: str,
    expected_requester: str | None,
    expected_approver: str | None,
    expected_current_epoch: int,
    expected_requested_epoch: int,
) -> dict[str, Any]:
    incident, _ = read_regular_json(root, "incident.json")
    require_exact_keys(
        incident,
        {
            "format_version",
            "incident_id",
            "deployment_id",
            "source_site",
            "target_site",
            "requester_id",
            "approver_id",
            "current_epoch",
            "requested_epoch",
            "declared_at",
            "reason",
        },
        "incident.json",
    )
    if incident["format_version"] != 1:
        fail("incident.json.format_version must be 1")
    for field in (
        "incident_id",
        "deployment_id",
        "source_site",
        "target_site",
        "requester_id",
        "approver_id",
    ):
        safe_id(incident[field], f"incident.json.{field}")
    if incident["deployment_id"] != expected_deployment:
        fail("deployment_id does not match the exact requested deployment")
    if not UUID.fullmatch(incident["deployment_id"]):
        fail("deployment_id must be a canonical UUID")
    if incident["source_site"] != expected_source or incident["target_site"] != expected_target:
        fail("source_site or target_site does not match the exact requested sites")
    if expected_source == expected_target:
        fail("source and target sites must differ")
    if incident["requester_id"] == incident["approver_id"]:
        fail("requester and approver must be distinct people")
    if expected_requester and incident["requester_id"] != expected_requester:
        fail("requester does not match PHASE8_REQUESTER_ID")
    if expected_approver and incident["approver_id"] != expected_approver:
        fail("approver does not match PHASE8_APPROVER_ID")
    if not isinstance(incident["current_epoch"], int) or incident["current_epoch"] < 1:
        fail("current_epoch must be a positive integer")
    if incident["requested_epoch"] != incident["current_epoch"] + 1:
        fail("requested_epoch must be exactly current_epoch + 1")
    if incident["current_epoch"] != expected_current_epoch:
        fail("incident current_epoch does not match the exact requested current epoch")
    if incident["requested_epoch"] != expected_requested_epoch:
        fail("incident requested_epoch does not match the exact requested promotion epoch")
    timestamp(incident["declared_at"], "incident.json.declared_at")
    if (
        not isinstance(incident["reason"], str)
        or len(incident["reason"].strip()) < 20
        or "replace" in incident["reason"].lower()
    ):
        fail("incident reason must be a concrete description of at least 20 characters")
    return incident


def validate_fences(root: Path, incident: dict[str, Any]) -> None:
    fences: list[dict[str, Any]] = []
    keys = {
        "format_version",
        "incident_id",
        "deployment_id",
        "source_site",
        "target_site",
        "mechanism",
        "control_domain",
        "observer_id",
        "evidence_ref",
        "observed_at",
        "verified",
    }
    for filename in ("fence-1.json", "fence-2.json"):
        fence, _ = read_regular_json(root, filename)
        require_exact_keys(fence, keys, filename)
        if fence["format_version"] != 1:
            fail(f"{filename}.format_version must be 1")
        common_match(fence, incident, filename)
        for field in ("mechanism", "control_domain", "observer_id", "evidence_ref"):
            safe_id(fence[field], f"{filename}.{field}")
        timestamp(fence["observed_at"], f"{filename}.observed_at")
        if fence["verified"] is not True:
            fail(f"{filename}.verified must be true")
        fences.append(fence)
    if fences[0]["mechanism"] == fences[1]["mechanism"]:
        fail("the two fences must use independent mechanisms")
    if fences[0]["control_domain"] == fences[1]["control_domain"]:
        fail("the two fences must be controlled by independent domains")


def validate_lag(root: Path, incident: dict[str, Any]) -> None:
    lag, _ = read_regular_json(root, "lag.json")
    require_exact_keys(
        lag,
        {
            "format_version",
            "incident_id",
            "deployment_id",
            "source_site",
            "target_site",
            "lag_seconds",
            "primary_lsn",
            "standby_lsn",
            "measured_at",
            "evidence_ref",
        },
        "lag.json",
    )
    common_match(lag, incident, "lag.json")
    if lag["format_version"] != 1:
        fail("lag.json.format_version must be 1")
    if isinstance(lag["lag_seconds"], bool) or not isinstance(lag["lag_seconds"], (int, float)):
        fail("lag_seconds must be a number")
    if lag["lag_seconds"] < 0 or lag["lag_seconds"] > 60:
        fail("measured pre-promotion lag must be between 0 and 60 seconds")
    for field in ("primary_lsn", "standby_lsn", "evidence_ref"):
        safe_id(lag[field], f"lag.json.{field}")
    timestamp(lag["measured_at"], "lag.json.measured_at")


def validate_snapshot(root: Path, incident: dict[str, Any]) -> None:
    snapshot, raw = read_regular_json(root, "snapshot.json")
    require_exact_keys(
        snapshot,
        {
            "format_version",
            "incident_id",
            "deployment_id",
            "source_site",
            "target_site",
            "snapshot_id",
            "data_checksum",
            "object_lock_verified",
            "encryption_key_evidence_ref",
            "created_at",
        },
        "snapshot.json",
    )
    common_match(snapshot, incident, "snapshot.json")
    if snapshot["format_version"] != 1:
        fail("snapshot.json.format_version must be 1")
    safe_id(snapshot["snapshot_id"], "snapshot.json.snapshot_id")
    if (
        not isinstance(snapshot["data_checksum"], str)
        or not HEX64.fullmatch(snapshot["data_checksum"])
        or digest_is_placeholder(snapshot["data_checksum"])
    ):
        fail("snapshot data_checksum must be a lowercase SHA-256")
    if snapshot["object_lock_verified"] is not True:
        fail("snapshot object-lock evidence must be verified")
    safe_id(snapshot["encryption_key_evidence_ref"], "snapshot.json.encryption_key_evidence_ref")
    timestamp(snapshot["created_at"], "snapshot.json.created_at")

    checksum_path = root / "snapshot.sha256"
    metadata = checksum_path.lstat() if checksum_path.exists() else None
    if metadata is None or stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        fail("snapshot.sha256 must be a regular non-symlink file")
    expected_line = f"{hashlib.sha256(raw).hexdigest()}  snapshot.json\n"
    if checksum_path.read_text(encoding="ascii") != expected_line:
        fail("snapshot.sha256 does not exactly match snapshot.json")


def validate_dependencies(root: Path, incident: dict[str, Any]) -> None:
    evidence, _ = read_regular_json(root, "dependency-readiness.json")
    require_exact_keys(
        evidence,
        {
            "format_version",
            "incident_id",
            "deployment_id",
            "target_site",
            "observed_at",
            "dependencies",
        },
        "dependency-readiness.json",
    )
    common_match(evidence, incident, "dependency-readiness.json", source_required=False)
    if evidence["format_version"] != 1:
        fail("dependency-readiness.json.format_version must be 1")
    timestamp(evidence["observed_at"], "dependency-readiness.json.observed_at")
    dependencies = evidence["dependencies"]
    if not isinstance(dependencies, dict) or set(dependencies) != set(DEPENDENCIES):
        fail(f"dependency-readiness.json must contain exactly: {', '.join(DEPENDENCIES)}")
    for name, value in dependencies.items():
        if not isinstance(value, dict):
            fail(f"dependency {name} must be an object")
        require_exact_keys(
            value,
            {"ready", "release", "artifact_digest", "configuration_checksum", "evidence_ref"},
            f"dependency {name}",
        )
        if value["ready"] is not True:
            fail(f"dependency {name} is not ready")
        safe_id(value["release"], f"dependency {name}.release")
        if (
            not isinstance(value["artifact_digest"], str)
            or not DIGEST.fullmatch(value["artifact_digest"])
            or digest_is_placeholder(value["artifact_digest"], "sha256:")
        ):
            fail(f"dependency {name}.artifact_digest must be digest-pinned")
        if (
            not isinstance(value["configuration_checksum"], str)
            or not HEX64.fullmatch(value["configuration_checksum"])
            or digest_is_placeholder(value["configuration_checksum"])
        ):
            fail(f"dependency {name}.configuration_checksum must be a SHA-256")
        safe_id(value["evidence_ref"], f"dependency {name}.evidence_ref")


def validate_stage(root: Path, incident: dict[str, Any], stage: str) -> None:
    readiness, _ = read_regular_json(root, "stage-readiness.json")
    require_exact_keys(
        readiness,
        {
            "format_version",
            "incident_id",
            "deployment_id",
            "target_site",
            "previous_stage",
            "previous_stage_evidence_ref",
            "authorized_stage",
            "observed_at",
            "checks",
        },
        "stage-readiness.json",
    )
    common_match(readiness, incident, "stage-readiness.json", source_required=False)
    if readiness["format_version"] != 1 or readiness["authorized_stage"] != stage:
        fail("stage-readiness authorization does not match the exact requested stage")
    if readiness["previous_stage"] != PREVIOUS_STAGE[stage]:
        fail("stage-readiness previous_stage does not preserve the activation sequence")
    safe_id(readiness["previous_stage_evidence_ref"], "stage-readiness.json.previous_stage_evidence_ref")
    timestamp(readiness["observed_at"], "stage-readiness.json.observed_at")
    checks = readiness["checks"]
    expected = set(STAGE_GATES[stage])
    if not isinstance(checks, dict) or set(checks) != expected:
        fail(f"stage checks for {stage} must contain exactly: {', '.join(sorted(expected))}")
    if any(value is not True for value in checks.values()):
        fail(f"every stage readiness check for {stage} must be true")


def validate(args: argparse.Namespace) -> None:
    root = Path(args.evidence_dir)
    if not root.is_absolute():
        fail("--evidence-dir must be an absolute path")
    current = Path(root.anchor)
    for part in root.parts[1:]:
        current /= part
        try:
            if stat.S_ISLNK(current.lstat().st_mode):
                fail("evidence directory contains a symlink path component")
        except FileNotFoundError:
            fail("evidence directory does not exist")
    try:
        metadata = root.lstat()
    except FileNotFoundError:
        fail("evidence directory does not exist")
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        fail("evidence directory must be a real directory, not a symlink")
    for value, field in (
        (args.expected_deployment, "expected deployment"),
        (args.expected_source_site, "expected source site"),
        (args.expected_target_site, "expected target site"),
    ):
        safe_id(value, field)
    if args.stage not in STAGES:
        fail(f"stage must be one of {', '.join(STAGES)}")
    if (
        isinstance(args.expected_current_epoch, bool)
        or not isinstance(args.expected_current_epoch, int)
        or args.expected_current_epoch < 1
    ):
        fail("expected current epoch must be a positive integer")
    if args.expected_requested_epoch != args.expected_current_epoch + 1:
        fail("expected requested epoch must be exactly expected current epoch + 1")
    incident = validate_incident(
        root,
        args.expected_deployment,
        args.expected_source_site,
        args.expected_target_site,
        args.expected_requester,
        args.expected_approver,
        args.expected_current_epoch,
        args.expected_requested_epoch,
    )
    validate_fences(root, incident)
    validate_lag(root, incident)
    validate_snapshot(root, incident)
    validate_dependencies(root, incident)
    validate_stage(root, incident, args.stage)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--evidence-dir", required=True)
    result.add_argument("--expected-deployment", required=True)
    result.add_argument("--expected-source-site", required=True)
    result.add_argument("--expected-target-site", required=True)
    result.add_argument("--expected-requester")
    result.add_argument("--expected-approver")
    result.add_argument("--expected-current-epoch", required=True, type=int)
    result.add_argument("--expected-requested-epoch", required=True, type=int)
    result.add_argument("--stage", required=True, choices=STAGES)
    return result


def main() -> int:
    try:
        validate(parser().parse_args())
    except (EvidenceError, OSError, UnicodeError) as exc:
        print(f"DR evidence rejected: {exc}", file=sys.stderr)
        return 2
    print(
        "DR evidence is structurally valid for the requested stage; "
        "this does not prove cluster mutation success, RPO, or RTO."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
