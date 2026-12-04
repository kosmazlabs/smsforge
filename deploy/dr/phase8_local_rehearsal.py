#!/usr/bin/env python3
"""Deterministic local-only rehearsal of the warm-standby safety state machine.

This executable never calls Docker, Kubernetes, Helm, a database, a provider,
or a network endpoint. It proves only the modeled control invariants in a
disposable local work directory; it is not production failover, RPO, or RTO
evidence.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable


PRIMARY_SITE = "local-primary"
STANDBY_SITE = "local-warm-standby"
DEPLOYMENT_ID = "00000000-0000-4000-8000-000000000008"
INITIAL_EPOCH = 7
STAGES = ("standby", "database", "api", "provider-canary", "provider", "async")
NEXT_STAGE = dict(zip(STAGES, STAGES[1:]))
SIDE_EFFECT_STAGES = frozenset(("provider-canary", "provider", "async"))
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")


class RehearsalRejected(ValueError):
    """A modeled operation violated a fail-closed rehearsal invariant."""


def _safe_id(value: str, field: str) -> str:
    if not isinstance(value, str) or not SAFE_ID.fullmatch(value) or ".." in value:
        raise RehearsalRejected(f"{field} must be a safe non-placeholder identifier")
    lowered = value.lower()
    if any(marker in lowered for marker in ("todo", "tbd", "example", "placeholder", "unknown")):
        raise RehearsalRejected(f"{field} must be a safe non-placeholder identifier")
    return value


class LocalWarmStandbyRehearsal:
    """File-backed deterministic model of one primary and one fenced standby."""

    def __init__(self, work_dir: Path) -> None:
        self.work_dir = work_dir.resolve(strict=True)
        if not self.work_dir.is_dir() or self.work_dir.is_symlink():
            raise RehearsalRejected("work directory must be a real directory")
        self.state_path = self.work_dir / "state.json"
        self.state: dict[str, Any] = {
            "format_version": 1,
            "deployment_id": DEPLOYMENT_ID,
            "deployment_epoch": INITIAL_EPOCH,
            "active_site": PRIMARY_SITE,
            "incident": None,
            "fences": [],
            "stage_history": ["standby"],
            "sites": {
                PRIMARY_SITE: {
                    "role": "primary",
                    "stage": "async",
                    "epoch": INITIAL_EPOCH,
                    "fenced": False,
                    "side_effects_enabled": True,
                },
                STANDBY_SITE: {
                    "role": "warm_standby",
                    "stage": "standby",
                    "epoch": INITIAL_EPOCH,
                    "fenced": False,
                    "side_effects_enabled": False,
                },
            },
            "outbox": [
                {"event_id": "event-001", "reconciled": False},
                {"event_id": "event-002", "reconciled": False},
                {"event_id": "event-003", "reconciled": False},
            ],
            "broker_event_ids": ["event-001"],
            "applied_effect_ids": ["event-001"],
            "external_effect_ids": [],
        }
        self._persist()

    def _persist(self) -> None:
        self._assert_invariants()
        encoded = json.dumps(self.state, indent=2, sort_keys=True) + "\n"
        temporary = self.work_dir / ".state.json.tmp"
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        os.replace(temporary, self.state_path)

    def _assert_invariants(self) -> None:
        epoch = self.state["deployment_epoch"]
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < INITIAL_EPOCH:
            raise RehearsalRejected("deployment epoch regressed")
        active_site = self.state["active_site"]
        sites = self.state["sites"]
        enabled = [name for name, site in sites.items() if site["side_effects_enabled"]]
        if len(enabled) > 1:
            raise RehearsalRejected("two sites cannot own external side effects")
        if active_site is None:
            if not sites[PRIMARY_SITE]["fenced"] or enabled:
                raise RehearsalRejected("fencing transition must have no active side-effect owner")
        else:
            if active_site not in sites or sites[active_site]["role"] != "primary":
                raise RehearsalRejected("active site must be the only primary role")
            if sites[active_site]["epoch"] != epoch or sites[active_site]["fenced"]:
                raise RehearsalRejected("active site must hold the current unfenced epoch")
        if enabled:
            owner = enabled[0]
            site = sites[owner]
            if (
                owner != active_site
                or site["role"] != "primary"
                or site["stage"] not in SIDE_EFFECT_STAGES
                or site["epoch"] != epoch
                or site["fenced"]
            ):
                raise RehearsalRejected("external side effects require the active primary epoch")
        for name, site in sites.items():
            if site["role"] == "warm_standby" and site["side_effects_enabled"]:
                raise RehearsalRejected(f"warm standby {name} owns external side effects")

        history = self.state["stage_history"]
        if history != list(STAGES[: len(history)]):
            raise RehearsalRejected("standby activation sequence was skipped or reordered")
        for key in ("broker_event_ids", "applied_effect_ids", "external_effect_ids"):
            values = self.state[key]
            if len(values) != len(set(values)):
                raise RehearsalRejected(f"{key} contains a duplicate durable identity")

    def declare_incident(
        self,
        incident_id: str,
        requester_id: str,
        approver_id: str,
        requested_epoch: int,
    ) -> None:
        if self.state["incident"] is not None:
            raise RehearsalRejected("incident evidence cannot be replaced")
        for value, field in (
            (incident_id, "incident_id"),
            (requester_id, "requester_id"),
            (approver_id, "approver_id"),
        ):
            _safe_id(value, field)
        if requester_id == approver_id:
            raise RehearsalRejected("requester and approver must be distinct people")
        if isinstance(requested_epoch, bool) or requested_epoch != self.state["deployment_epoch"] + 1:
            raise RehearsalRejected("requested epoch must be exactly current epoch plus one")
        self.state["incident"] = {
            "incident_id": incident_id,
            "requester_id": requester_id,
            "approver_id": approver_id,
            "current_epoch": self.state["deployment_epoch"],
            "requested_epoch": requested_epoch,
        }
        self._persist()

    def record_fence(
        self,
        mechanism: str,
        control_domain: str,
        observer_id: str,
        verified: bool = True,
    ) -> None:
        if self.state["incident"] is None:
            raise RehearsalRejected("fence evidence requires an authorized incident")
        if verified is not True:
            raise RehearsalRejected("unverified fence evidence is rejected")
        for value, field in (
            (mechanism, "fence mechanism"),
            (control_domain, "fence control domain"),
            (observer_id, "fence observer"),
        ):
            _safe_id(value, field)
        fences = self.state["fences"]
        if len(fences) >= 2:
            raise RehearsalRejected("exactly two independent fences are accepted")
        if any(item["mechanism"] == mechanism for item in fences):
            raise RehearsalRejected("fences must use independent mechanisms")
        if any(item["control_domain"] == control_domain for item in fences):
            raise RehearsalRejected("fences must use independent control domains")
        fences.append(
            {
                "mechanism": mechanism,
                "control_domain": control_domain,
                "observer_id": observer_id,
                "verified": True,
            }
        )
        primary = self.state["sites"][PRIMARY_SITE]
        primary["fenced"] = True
        primary["side_effects_enabled"] = False
        self.state["active_site"] = None
        self._persist()

    def promote_database(self) -> None:
        incident = self.state["incident"]
        if incident is None:
            raise RehearsalRejected("database promotion requires incident evidence")
        if len(self.state["fences"]) != 2:
            raise RehearsalRejected("database promotion requires two independent fences")
        if incident["current_epoch"] != self.state["deployment_epoch"]:
            raise RehearsalRejected("incident epoch is stale")
        if incident["requested_epoch"] != self.state["deployment_epoch"] + 1:
            raise RehearsalRejected("deployment epoch must advance monotonically by one")
        primary = self.state["sites"][PRIMARY_SITE]
        standby = self.state["sites"][STANDBY_SITE]
        if (
            self.state["active_site"] is not None
            or not primary["fenced"]
            or primary["side_effects_enabled"]
        ):
            raise RehearsalRejected("old primary is not fenced")
        if standby["role"] != "warm_standby" or standby["stage"] != "standby":
            raise RehearsalRejected("target is not a fenced warm standby")

        new_epoch = incident["requested_epoch"]
        primary["role"] = "warm_standby"
        primary["stage"] = "standby"
        standby.update(
            {
                "role": "primary",
                "stage": "database",
                "epoch": new_epoch,
                "fenced": False,
                "side_effects_enabled": False,
            }
        )
        self.state["deployment_epoch"] = new_epoch
        self.state["active_site"] = STANDBY_SITE
        self.state["stage_history"].append("database")
        self._persist()

    def activate_stage(self, stage: str, requester_id: str, approver_id: str) -> None:
        _safe_id(requester_id, "stage requester")
        _safe_id(approver_id, "stage approver")
        if requester_id == approver_id:
            raise RehearsalRejected("stage requester and approver must be distinct people")
        target = self.state["sites"][STANDBY_SITE]
        expected = NEXT_STAGE.get(target["stage"])
        if stage != expected:
            raise RehearsalRejected("activation must advance exactly one reviewed stage")
        if (
            self.state["active_site"] != STANDBY_SITE
            or target["role"] != "primary"
            or target["epoch"] != self.state["deployment_epoch"]
        ):
            raise RehearsalRejected("only the promoted current-epoch site may activate")
        if not self.state["sites"][PRIMARY_SITE]["fenced"]:
            raise RehearsalRejected("old primary must remain fenced during activation")
        target["stage"] = stage
        target["side_effects_enabled"] = stage in SIDE_EFFECT_STAGES
        self.state["stage_history"].append(stage)
        self._persist()

    def emit_external_effect(self, site_name: str, effect_id: str) -> None:
        _safe_id(effect_id, "external effect id")
        site = self.state["sites"].get(site_name)
        if (
            site is None
            or site_name != self.state["active_site"]
            or not site["side_effects_enabled"]
            or site["role"] != "primary"
            or site["epoch"] != self.state["deployment_epoch"]
            or site["fenced"]
        ):
            raise RehearsalRejected("external side effects are owned only by the active primary epoch")
        if effect_id in self.state["external_effect_ids"]:
            raise RehearsalRejected("external effect identity already exists")
        self.state["external_effect_ids"].append(effect_id)
        self._persist()

    def reconcile_outbox(self) -> dict[str, int]:
        target = self.state["sites"][STANDBY_SITE]
        if (
            self.state["active_site"] != STANDBY_SITE
            or target["role"] != "primary"
            or target["stage"] != "async"
            or target["epoch"] != self.state["deployment_epoch"]
        ):
            raise RehearsalRejected("outbox reconciliation requires the promoted async primary")
        published = set(self.state["broker_event_ids"])
        applied = set(self.state["applied_effect_ids"])
        new_publications = 0
        new_applications = 0
        deduplicated = 0
        for event in self.state["outbox"]:
            identity = event["event_id"]
            if identity in published:
                deduplicated += 1
            else:
                self.state["broker_event_ids"].append(identity)
                published.add(identity)
                new_publications += 1
            if identity not in applied:
                self.state["applied_effect_ids"].append(identity)
                applied.add(identity)
                new_applications += 1
            event["reconciled"] = True
        self._persist()
        return {
            "new_publications": new_publications,
            "new_applications": new_applications,
            "deduplicated": deduplicated,
        }

    def open_old_primary_directly(self) -> None:
        raise RehearsalRejected(
            "direct failback is forbidden; rebuild, reverse replication, fresh fencing, "
            "incident authorization and staged activation are required"
        )


def _expect_rejected(action: Callable[[], None], label: str) -> None:
    try:
        action()
    except RehearsalRejected:
        return
    raise AssertionError(f"unsafe rehearsal action was accepted: {label}")


def run_rehearsal(work_dir: Path) -> dict[str, Any]:
    model = LocalWarmStandbyRehearsal(work_dir)
    checks: dict[str, bool] = {}

    _expect_rejected(
        lambda: model.emit_external_effect(STANDBY_SITE, "standby-before-promotion"),
        "standby external side effect",
    )
    checks["standby_side_effect_rejected"] = True
    _expect_rejected(model.promote_database, "promotion without incident")
    checks["missing_incident_rejected"] = True
    _expect_rejected(
        lambda: model.declare_incident("INC-LOCAL-0008", "operator-a", "operator-a", INITIAL_EPOCH + 1),
        "single-person authorization",
    )
    checks["two_person_authorization_required"] = True
    _expect_rejected(
        lambda: model.declare_incident("INC-LOCAL-0008", "operator-a", "operator-b", INITIAL_EPOCH),
        "non-monotonic epoch",
    )
    checks["non_monotonic_epoch_rejected"] = True

    model.declare_incident("INC-LOCAL-0008", "operator-a", "operator-b", INITIAL_EPOCH + 1)
    _expect_rejected(model.promote_database, "promotion without fence evidence")
    checks["missing_fence_evidence_rejected"] = True
    model.record_fence("provider-egress-block", "network-control", "observer-a")
    _expect_rejected(model.promote_database, "promotion with one fence")
    checks["two_independent_fences_required"] = True
    _expect_rejected(
        lambda: model.record_fence("provider-egress-block", "host-control", "observer-b"),
        "duplicate fence mechanism",
    )
    checks["duplicate_fence_mechanism_rejected"] = True
    model.record_fence("worker-namespace-stop", "cluster-control", "observer-b")
    model.promote_database()
    checks["deployment_epoch_advanced_by_one"] = model.state["deployment_epoch"] == INITIAL_EPOCH + 1

    _expect_rejected(
        lambda: model.activate_stage("provider", "operator-a", "operator-b"),
        "activation stage skip",
    )
    checks["activation_stage_skip_rejected"] = True
    model.activate_stage("api", "operator-a", "operator-b")
    _expect_rejected(model.reconcile_outbox, "outbox replay before async activation")
    checks["early_outbox_replay_rejected"] = True
    model.activate_stage("provider-canary", "operator-a", "operator-b")
    model.emit_external_effect(STANDBY_SITE, "post-promotion-canary")
    _expect_rejected(
        lambda: model.emit_external_effect(PRIMARY_SITE, "old-primary-send"),
        "old primary external side effect",
    )
    checks["old_primary_side_effect_rejected"] = True
    model.activate_stage("provider", "operator-a", "operator-b")
    model.activate_stage("async", "operator-a", "operator-b")
    checks["activation_sequence_exact"] = model.state["stage_history"] == list(STAGES)

    first = model.reconcile_outbox()
    second = model.reconcile_outbox()
    checks["outbox_replay_deduplicated"] = (
        first == {"new_publications": 2, "new_applications": 2, "deduplicated": 1}
        and second == {"new_publications": 0, "new_applications": 0, "deduplicated": 3}
        and len(model.state["broker_event_ids"]) == 3
        and len(model.state["applied_effect_ids"]) == 3
        and all(event["reconciled"] for event in model.state["outbox"])
    )
    _expect_rejected(model.open_old_primary_directly, "direct failback")
    checks["direct_failback_rejected"] = True

    model._assert_invariants()
    persisted = json.loads(model.state_path.read_text(encoding="utf-8"))
    checks["state_persisted_atomically"] = persisted == model.state
    if not all(checks.values()):
        failed = ", ".join(sorted(name for name, passed in checks.items() if not passed))
        raise AssertionError(f"local rehearsal invariant failed: {failed}")
    return {
        "format_version": 1,
        "result": "passed",
        "mode": "local-only-model",
        "production_mutation_attempted": False,
        "rpo_rto_measured": False,
        "site_acceptance_proven": False,
        "final_epoch": model.state["deployment_epoch"],
        "stage_history": model.state["stage_history"],
        "checks": checks,
    }


def main(arguments: list[str]) -> int:
    if arguments:
        print("usage: phase8_local_rehearsal.py", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory(prefix="sms-phase8-local-rehearsal-", dir="/tmp") as raw:
            result = run_rehearsal(Path(raw))
    except (AssertionError, OSError, RehearsalRejected) as exc:
        print(f"local DR rehearsal failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
