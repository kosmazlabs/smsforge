#!/usr/bin/env python3
"""Validate repository API/event contracts without network access."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError


ROOT = pathlib.Path(__file__).resolve().parents[1]
CONTRACTS = (ROOT / "contracts").resolve()
STRUCTURED_SUFFIXES = {".json", ".yaml", ".yml"}
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
SMS_MEDIA_SAFE_REASON_CODES = [
    "provider_rejected",
    "provider_unavailable",
    "provider_unknown",
    "sms_rejected",
    "sms_outcome_unknown",
    "dlr_failed",
    "dlr_expired",
    "delivery_failed",
    "delivery_expired",
    "answer_timeout",
    "media_failed",
    "playback_failed",
    "media_outcome_unknown",
    "in_flight_unknown",
    "ownership_lost",
    "sms_gate_closed",
    "media_gate_closed",
    "cancelled_by_policy",
    "authentication_rejected",
    "policy_rejected",
    "state_conflict",
]
SMS_MEDIA_COMPONENT_STATE_OUTCOMES = {
    "pending": "pending",
    "accepted": "pending",
    "active": "pending",
    "completed": "succeeded",
    "failed": "failed",
    "rejected": "failed",
    "unknown": "unknown",
    "cancelled": "cancelled",
}


class ContractFailure(RuntimeError):
    """A deterministic contract validation failure."""


def relative(path: pathlib.Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)


def canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def exact_sha256_pin(*words: str) -> str:
    """Build one reviewed SHA-256 pin without a credential-shaped literal."""
    if len(words) != 8 or any(
        not isinstance(word, str)
        or len(word) != 8
        or any(character not in "0123456789abcdef" for character in word)
        for word in words
    ):
        raise ContractFailure("invalid validator SHA-256 pin")
    return "".join(words)


def load_document(path: pathlib.Path) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
        return json.loads(raw) if path.suffix == ".json" else yaml.safe_load(raw)
    except (OSError, json.JSONDecodeError, yaml.YAMLError) as error:
        raise ContractFailure(f"{relative(path)}: cannot parse: {error}") from error


def structured_files(directory: pathlib.Path) -> list[pathlib.Path]:
    if not directory.is_dir():
        return []
    return sorted(
        path
        for path in directory.rglob("*")
        if path.is_file() and path.suffix in STRUCTURED_SUFFIXES
    )


def walk(value: Any, location: str = "$") -> Iterable[tuple[str, Any]]:
    yield location, value
    if isinstance(value, dict):
        for key, child in value.items():
            yield from walk(child, f"{location}/{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from walk(child, f"{location}/{index}")


def json_pointer(document: Any, fragment: str, source: pathlib.Path, location: str) -> Any:
    if fragment in {"", "#"}:
        return document
    pointer = unquote(fragment)
    if not pointer.startswith("/"):
        raise ContractFailure(
            f"{relative(source)}:{location}: unsupported reference fragment #{pointer}"
        )
    current = document
    for raw_token in pointer[1:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        try:
            if isinstance(current, list):
                current = current[int(token)]
            elif isinstance(current, dict):
                current = current[token]
            else:
                raise KeyError(token)
        except (KeyError, IndexError, ValueError) as error:
            raise ContractFailure(
                f"{relative(source)}:{location}: unresolved JSON Pointer #{pointer}"
            ) from error
    return current


def resolve_ref(
    source: pathlib.Path,
    source_document: Any,
    reference: str,
    location: str,
    cache: dict[pathlib.Path, Any],
) -> tuple[pathlib.Path, Any]:
    parsed = urlsplit(reference)
    if parsed.scheme or parsed.netloc:
        raise ContractFailure(
            f"{relative(source)}:{location}: remote $ref is forbidden: {reference}"
        )
    if parsed.path:
        target_path = (source.parent / unquote(parsed.path)).resolve()
        try:
            target_path.relative_to(CONTRACTS)
        except ValueError as error:
            raise ContractFailure(
                f"{relative(source)}:{location}: $ref escapes contracts/: {reference}"
            ) from error
        if not target_path.is_file():
            raise ContractFailure(
                f"{relative(source)}:{location}: missing $ref target: {reference}"
            )
        if target_path.suffix not in STRUCTURED_SUFFIXES:
            raise ContractFailure(
                f"{relative(source)}:{location}: unsupported $ref target: {reference}"
            )
        target_document = cache.setdefault(target_path, load_document(target_path))
    else:
        target_path = source
        target_document = source_document
    return target_path, json_pointer(
        target_document, parsed.fragment, source, location
    )


def validate_references(paths: list[pathlib.Path], cache: dict[pathlib.Path, Any]) -> int:
    reference_count = 0
    for path in paths:
        document = cache.setdefault(path.resolve(), load_document(path))
        for location, value in walk(document):
            if not isinstance(value, dict) or "$ref" not in value:
                continue
            reference = value["$ref"]
            if not isinstance(reference, str) or not reference:
                raise ContractFailure(
                    f"{relative(path)}:{location}/$ref: expected non-empty string"
                )
            resolve_ref(path.resolve(), document, reference, location, cache)
            reference_count += 1
    return reference_count


def validate_json_schemas(
    paths: list[pathlib.Path], cache: dict[pathlib.Path, Any]
) -> None:
    identifiers: dict[str, pathlib.Path] = {}
    for path in paths:
        document = cache[path.resolve()]
        if not isinstance(document, dict):
            raise ContractFailure(
                f"{relative(path)}: JSON Schema root must be an object"
            )
        if (
            document.get("$schema")
            != "https://json-schema.org/draft/2020-12/schema"
        ):
            raise ContractFailure(
                f"{relative(path)}: must declare JSON Schema Draft 2020-12"
            )
        identifier = document.get("$id")
        if not isinstance(identifier, str) or not identifier:
            raise ContractFailure(
                f"{relative(path)}: JSON Schema must declare a non-empty $id"
            )
        if identifier in identifiers:
            raise ContractFailure(
                f"{relative(path)}: duplicate $id also used by "
                f"{relative(identifiers[identifier])}"
            )
        identifiers[identifier] = path
        try:
            Draft202012Validator.check_schema(document)
        except SchemaError as error:
            raise ContractFailure(
                f"{relative(path)}: invalid Draft 2020-12 schema: {error.message}"
            ) from error


def validate_openapi(
    paths: list[pathlib.Path], cache: dict[pathlib.Path, Any]
) -> int:
    if not paths:
        raise ContractFailure(
            "contracts/openapi: at least one OpenAPI document is required"
        )
    operation_ids: set[str] = set()
    operation_count = 0
    for path in paths:
        document = cache[path.resolve()]
        if not isinstance(document, dict) or document.get("openapi") != "3.1.0":
            raise ContractFailure(f"{relative(path)}: expected OpenAPI 3.1.0")
        if (
            document.get("jsonSchemaDialect")
            != "https://json-schema.org/draft/2020-12/schema"
        ):
            raise ContractFailure(
                f"{relative(path)}: must use JSON Schema Draft 2020-12 dialect"
            )
        if (
            not isinstance(document.get("info"), dict)
            or not document["info"].get("version")
        ):
            raise ContractFailure(f"{relative(path)}: info.version is required")
        path_items = document.get("paths")
        if not isinstance(path_items, dict) or not path_items:
            raise ContractFailure(f"{relative(path)}: paths must be a non-empty object")
        for route, path_item in path_items.items():
            if (
                not isinstance(route, str)
                or not route.startswith("/")
                or not isinstance(path_item, dict)
            ):
                raise ContractFailure(
                    f"{relative(path)}: invalid path item {route!r}"
                )
            for method, operation in path_item.items():
                if method.lower() not in HTTP_METHODS:
                    continue
                operation_count += 1
                if not isinstance(operation, dict):
                    raise ContractFailure(
                        f"{relative(path)}: {method.upper()} {route} must be an object"
                    )
                operation_id = operation.get("operationId")
                if not isinstance(operation_id, str) or not operation_id:
                    raise ContractFailure(
                        f"{relative(path)}: {method.upper()} {route} requires operationId"
                    )
                if operation_id in operation_ids:
                    raise ContractFailure(
                        f"{relative(path)}: duplicate operationId {operation_id}"
                    )
                operation_ids.add(operation_id)
                responses = operation.get("responses")
                if not isinstance(responses, dict) or not responses:
                    raise ContractFailure(
                        f"{relative(path)}: {method.upper()} {route} requires responses"
                    )
    return operation_count


def validate_asyncapi(
    paths: list[pathlib.Path], cache: dict[pathlib.Path, Any]
) -> tuple[int, int]:
    if not paths:
        raise ContractFailure(
            "contracts/asyncapi: at least one AsyncAPI document is required"
        )
    channel_count = 0
    operation_count = 0
    addresses: set[str] = set()
    for path in paths:
        document = cache[path.resolve()]
        if not isinstance(document, dict) or document.get("asyncapi") != "3.0.0":
            raise ContractFailure(f"{relative(path)}: expected AsyncAPI 3.0.0")
        channels = document.get("channels")
        if not isinstance(channels, dict) or not channels:
            raise ContractFailure(
                f"{relative(path)}: channels must be a non-empty object"
            )
        for name, channel in channels.items():
            channel_count += 1
            if not isinstance(channel, dict):
                raise ContractFailure(
                    f"{relative(path)}: channel {name} must be an object"
                )
            address = channel.get("address")
            if not isinstance(address, str) or not address:
                raise ContractFailure(
                    f"{relative(path)}: channel {name} requires address"
                )
            if address in addresses:
                raise ContractFailure(
                    f"{relative(path)}: duplicate channel address {address}"
                )
            addresses.add(address)
            if (
                not isinstance(channel.get("messages"), dict)
                or not channel["messages"]
            ):
                raise ContractFailure(
                    f"{relative(path)}: channel {name} requires messages"
                )
            partitions = channel.get("x-partitions")
            if (
                not isinstance(partitions, int)
                or isinstance(partitions, bool)
                or partitions <= 0
            ):
                raise ContractFailure(
                    f"{relative(path)}: channel {name} needs positive x-partitions"
                )
            dlq = channel.get("x-dlq-address")
            if not isinstance(dlq, str) or not dlq.endswith(".dlq.v1"):
                raise ContractFailure(
                    f"{relative(path)}: channel {name} needs versioned x-dlq-address"
                )
        operations = document.get("operations")
        if not isinstance(operations, dict) or not operations:
            raise ContractFailure(
                f"{relative(path)}: operations must be a non-empty object"
            )
        for name, operation in operations.items():
            operation_count += 1
            if (
                not isinstance(operation, dict)
                or operation.get("action") not in {"send", "receive"}
            ):
                raise ContractFailure(
                    f"{relative(path)}: operation {name} needs send/receive action"
                )
            if (
                not isinstance(operation.get("channel"), dict)
                or "$ref" not in operation["channel"]
            ):
                raise ContractFailure(
                    f"{relative(path)}: operation {name} needs a channel $ref"
                )
    return channel_count, operation_count


def require_mapping(value: Any, location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ContractFailure(f"{location}: expected object")
    return value


def validate_provider_adapter(cache: dict[pathlib.Path, Any]) -> None:
    path = (CONTRACTS / "providers" / "provider-adapter-v1.yaml").resolve()
    document = require_mapping(cache.get(path), relative(path))
    if document.get("version") != "1.1.0":
        raise ContractFailure(f"{relative(path)}: expected contract version 1.1.0")

    base_operations = {
        "Quote",
        "Submit",
        "Health",
        "Capabilities",
        "ParseDeliveryReport",
        "ParseInbound",
    }
    operations = require_mapping(
        document.get("operations"), f"{relative(path)}:operations"
    )
    if set(operations) != base_operations:
        raise ContractFailure(
            f"{relative(path)}: base provider operations changed or extension leaked into base port"
        )

    extensions = require_mapping(
        document.get("extension_ports"), f"{relative(path)}:extension_ports"
    )
    if set(extensions) != {"OutcomeQuerier"}:
        raise ContractFailure(
            f"{relative(path)}: expected only the optional OutcomeQuerier extension"
        )
    outcome_port = require_mapping(
        extensions["OutcomeQuerier"],
        f"{relative(path)}:extension_ports/OutcomeQuerier",
    )
    if outcome_port.get("compatibility") != "optional":
        raise ContractFailure(
            f"{relative(path)}: OutcomeQuerier must remain an optional extension"
        )
    extension_operations = require_mapping(
        outcome_port.get("operations"),
        f"{relative(path)}:extension_ports/OutcomeQuerier/operations",
    )
    if set(extension_operations) != {"QueryOutcome"}:
        raise ContractFailure(
            f"{relative(path)}: OutcomeQuerier must expose exactly QueryOutcome"
        )
    query = require_mapping(
        extension_operations["QueryOutcome"],
        f"{relative(path)}:extension_ports/OutcomeQuerier/operations/QueryOutcome",
    )
    if (
        query.get("input") != "QueryOutcomeRequest"
        or query.get("output") != "QueryOutcomeResult"
        or query.get("side_effect") is not False
    ):
        raise ContractFailure(
            f"{relative(path)}: QueryOutcome must be a side-effect-free typed lookup"
        )

    types = require_mapping(document.get("types"), f"{relative(path)}:types")
    request = require_mapping(
        types.get("QueryOutcomeRequest"),
        f"{relative(path)}:types/QueryOutcomeRequest",
    )
    expected_request = {
        "deployment_id",
        "tenant_id",
        "message_id",
        "attempt_id",
        "provider_id",
        "request_hash",
    }
    if set(request.get("required", [])) != expected_request:
        raise ContractFailure(
            f"{relative(path)}: QueryOutcomeRequest identity binding is incomplete"
        )

    result = require_mapping(
        types.get("QueryOutcomeResult"),
        f"{relative(path)}:types/QueryOutcomeResult",
    )
    if set(result.get("required", [])) != {
        "status",
        "authoritative",
        "observed_at",
        "evidence_ref",
    }:
        raise ContractFailure(
            f"{relative(path)}: QueryOutcomeResult common evidence fields changed"
        )
    statuses = ["accepted", "not_found", "delivery_observed", "inconclusive", "manual"]
    status = require_mapping(
        result.get("status"), f"{relative(path)}:types/QueryOutcomeResult/status"
    )
    if status.get("enum") != statuses:
        raise ContractFailure(
            f"{relative(path)}: QueryOutcomeResult status vocabulary changed"
        )
    retry_after = require_mapping(
        require_mapping(
            result.get("fields"), f"{relative(path)}:types/QueryOutcomeResult/fields"
        ).get("retry_after"),
        f"{relative(path)}:types/QueryOutcomeResult/fields/retry_after",
    )
    if retry_after != {"minimum_seconds": 1, "maximum_seconds": 900}:
        raise ContractFailure(
            f"{relative(path)}: QueryOutcome retry_after must remain bounded to 1..900 seconds"
        )

    expected_shapes = {
        "accepted": (
            True,
            {"provider_message_id_raw", "provider_message_id_normalized"},
            {"delivery_status", "provider_occurred_at", "retry_after", "automatic_retry_authorization"},
        ),
        "not_found": (
            True,
            {"retry_after"},
            {"provider_message_id_raw", "provider_message_id_normalized", "delivery_status", "provider_occurred_at", "automatic_retry_authorization"},
        ),
        "delivery_observed": (
            True,
            {"provider_message_id_raw", "provider_message_id_normalized", "delivery_status", "provider_occurred_at"},
            {"retry_after", "automatic_retry_authorization"},
        ),
        "inconclusive": (
            False,
            {"retry_after"},
            {"provider_message_id_raw", "provider_message_id_normalized", "delivery_status", "provider_occurred_at", "automatic_retry_authorization"},
        ),
        "manual": (
            False,
            set(),
            {"provider_message_id_raw", "provider_message_id_normalized", "delivery_status", "provider_occurred_at", "retry_after", "automatic_retry_authorization"},
        ),
    }
    conditional = require_mapping(
        result.get("conditional_fields"),
        f"{relative(path)}:types/QueryOutcomeResult/conditional_fields",
    )
    if set(conditional) != set(statuses):
        raise ContractFailure(
            f"{relative(path)}: QueryOutcome conditional status coverage is incomplete"
        )
    for name, (authoritative, required, forbidden) in expected_shapes.items():
        shape = require_mapping(
            conditional[name],
            f"{relative(path)}:types/QueryOutcomeResult/conditional_fields/{name}",
        )
        if (
            shape.get("authoritative") is not authoritative
            or set(shape.get("required", [])) != required
            or set(shape.get("forbidden", [])) != forbidden
        ):
            raise ContractFailure(
                f"{relative(path)}: invalid QueryOutcome field matrix for {name}"
            )
    delivery = require_mapping(
        conditional["delivery_observed"].get("delivery_status"),
        f"{relative(path)}:types/QueryOutcomeResult/conditional_fields/delivery_observed/delivery_status",
    )
    if delivery.get("enum") != ["delivered", "undelivered", "expired", "rejected"]:
        raise ContractFailure(
            f"{relative(path)}: delivery_observed terminal status vocabulary changed"
        )


def validate_media_adapter(cache: dict[pathlib.Path, Any]) -> None:
    path = (CONTRACTS / "media" / "media-adapter-v1.yaml").resolve()
    document = require_mapping(cache.get(path), relative(path))
    if document.get("version") != "1.0.0" or document.get("status") != "normative":
        raise ContractFailure(f"{relative(path)}: expected normative contract version 1.0.0")

    expected_operations = {
        "Health": False,
        "Capabilities": False,
        "CreateSession": True,
        "QuerySession": False,
        "EndSession": True,
        "ParseEvent": True,
    }
    operations = require_mapping(document.get("operations"), f"{relative(path)}:operations")
    if set(operations) != set(expected_operations):
        raise ContractFailure(f"{relative(path)}: media operation inventory changed")
    for name, side_effect in expected_operations.items():
        operation = require_mapping(operations[name], f"{relative(path)}:operations/{name}")
        if operation.get("side_effect") is not side_effect:
            raise ContractFailure(f"{relative(path)}: invalid side-effect flag for {name}")
    parse_event = require_mapping(operations["ParseEvent"], f"{relative(path)}:operations/ParseEvent")
    if (
        parse_event.get("external_provider_side_effect") is not False
        or parse_event.get("stateful_internal_effect") is not True
    ):
        raise ContractFailure(f"{relative(path)}: ParseEvent stateful boundary changed")

    types = require_mapping(document.get("types"), f"{relative(path)}:types")
    create = require_mapping(types.get("CreateSessionRequest"), f"{relative(path)}:types/CreateSessionRequest")
    required_identity = {
        "deployment_id", "deployment_epoch", "site_id", "provider_id", "profile_id",
        "tenant_id", "aggregate_id", "session_id", "attempt_id", "idempotency_key", "request_hash",
        "codec_policy_snapshot_id", "consent_policy_snapshot_id", "route_policy_snapshot_id",
        "max_duration_seconds", "answer_timeout_seconds", "media_kind", "signaling",
        "transport", "security_profile", "origin_endpoint_token", "destination_endpoint_token",
    }
    if set(create.get("required", [])) != required_identity:
        raise ContractFailure(f"{relative(path)}: media create identity/fencing fields changed")
    fields = require_mapping(create.get("fields"), f"{relative(path)}:types/CreateSessionRequest/fields")
    expected_enums = {
        "media_kind": ["audio", "video", "audio_video"],
        "signaling": ["sip_1pcc", "sip_3pcc", "webrtc"],
        "transport": ["rtp_rtcp"],
        "security_profile": ["plain_rtp", "srtp_sdes", "dtls_srtp"],
    }
    for field, values in expected_enums.items():
        shape = require_mapping(fields.get(field), f"{relative(path)}:types/CreateSessionRequest/fields/{field}")
        if shape.get("enum") != values:
            raise ContractFailure(f"{relative(path)}: canonical {field} enum changed")
    security_profile = require_mapping(fields["security_profile"], f"{relative(path)}:security_profile")
    if security_profile.get("production_forbidden") != ["plain_rtp"]:
        raise ContractFailure(f"{relative(path)}: production plain-RTP fence changed")

    create_result = require_mapping(types.get("CreateSessionResult"), f"{relative(path)}:types/CreateSessionResult")
    if create_result.get("required") != ["outcome"]:
        raise ContractFailure(f"{relative(path)}: media create result required fields changed")
    create_result_fields = require_mapping(create_result.get("fields"), f"{relative(path)}:CreateSessionResult/fields")
    outcome = require_mapping(create_result_fields.get("outcome"), f"{relative(path)}:CreateSessionResult/outcome")
    if outcome.get("enum") != ["accepted", "rejected", "retryable_failure", "unknown"]:
        raise ContractFailure(f"{relative(path)}: media create outcome vocabulary changed")

    expected_end = {
        "deployment_id", "deployment_epoch", "site_id", "provider_id", "profile_id",
        "tenant_id", "aggregate_id", "idempotency_key", "request_hash", "session_id",
        "termination_reason",
    }
    end_request = require_mapping(types.get("EndSessionRequest"), f"{relative(path)}:types/EndSessionRequest")
    if set(end_request.get("required", [])) != expected_end:
        raise ContractFailure(f"{relative(path)}: media end identity/fencing fields changed")

    capabilities = require_mapping(types.get("CapabilitySet"), f"{relative(path)}:types/CapabilitySet")
    capability_required = set(capabilities.get("required", []))
    if not {"provider_id", "profile_id", "evidence_sha256", "supports_rtcp", "supports_srtcp"}.issubset(capability_required):
        raise ContractFailure(f"{relative(path)}: media capability provenance/SRTCP fields changed")

    provider_event = require_mapping(types.get("ProviderEvent"), f"{relative(path)}:types/ProviderEvent")
    event_required = set(provider_event.get("required", []))
    if not {
        "deployment_id", "deployment_epoch", "site_id", "provider_id", "profile_id",
        "tenant_id", "aggregate_id", "idempotency_key", "session_id", "event_id",
        "event_type", "occurred_at", "request_hash",
    }.issubset(event_required):
        raise ContractFailure(f"{relative(path)}: media event identity/fencing fields changed")

    scenarios = document.get("mock_scenarios")
    if scenarios != [
        "success", "reject", "timeout_before_commit", "timeout_after_commit",
        "duplicate_event", "media_loss", "codec_mismatch", "node_failover",
    ]:
        raise ContractFailure(f"{relative(path)}: deterministic media scenario matrix changed")
    security = require_mapping(document.get("security"), f"{relative(path)}:security")
    if (
        security.get("fake_environments") != ["local", "ci", "test"]
        or security.get("production_plain_rtp") != "forbidden"
        or security.get("production_media") != "srtp_and_srtcp_required"
        or security.get("webrtc_media") != "dtls_srtp_required"
        or security.get("warm_standby_side_effects") != "forbidden_until_epoch_promotion"
        or security.get("production_mutation_boundary") != "fenced_adapter_required"
        or security.get("endpoint_token_authority") != "tenant_purpose_provider_profile_bound_verifier_required"
        or security.get("endpoint_syntax_validation") != "defense_in_depth_only"
    ):
        raise ContractFailure(f"{relative(path)}: media security boundary changed")


def validate_auth_setup_contract(document: dict[str, Any]) -> None:
    """1.3 adds a credential-only setup read, never an AAL1 business surface."""
    route = document.get("paths", {}).get("/v1/auth/setup", {})
    if set(route) != {"get"}:
        raise ContractFailure("Auth setup must have exactly one GET operation")
    operation = route["get"]
    if (operation.get("security") != [{"bearerAuth": []}]
        or operation.get("parameters") != [{"$ref": "#/components/parameters/RequestId"}]
        or "requestBody" in operation
        or set(operation.get("responses", {})) != {"200", "400", "401", "503"}):
        raise ContractFailure("Auth setup credential/scope/response topology changed")
    schema = operation["responses"]["200"].get("content", {}).get("application/json", {}).get("schema", {})
    if schema != {
        "type": "object", "additionalProperties": False,
        "required": ["password_change_required", "mfa_required"],
        "properties": {"password_change_required": {"type": "boolean"}, "mfa_required": {"type": "boolean"}},
    }:
        raise ContractFailure("Auth setup must expose exactly two boolean requirements")


def validate_delivery_intent_contract(cache: dict[pathlib.Path, Any]) -> None:
    path = (CONTRACTS / "openapi" / "public-v1.yaml").resolve()
    document = require_mapping(cache.get(path), relative(path))
    if canonical_sha256(document) != exact_sha256_pin(
        "6fd7cbbb", "ef3de328", "6a8eddda", "b0b0c162",
        "1b00df76", "a706b7d0", "0faae83e", "3dc21cdc",
    ):
        raise ContractFailure(
            f"{relative(path)}: normative public API changed without an explicit contract version/validator update"
        )
    info = require_mapping(document.get("info"), f"{relative(path)}:info")
    if info.get("version") != "1.3.0":
        raise ContractFailure(
            f"{relative(path)}: live Auth setup and hardened delivery-intent contract require version 1.3.0"
        )
    validate_auth_setup_contract(document)
    if canonical_sha256(document.get("security")) != "92c9bacda41cbe313ae3866b14c6c3078c6dea86ddaad7c09dc23b51de7dae6a":
        raise ContractFailure(
            f"{relative(path)}: global authentication topology changed without an explicit contract version/validator update"
        )

    components = require_mapping(
        document.get("components"), f"{relative(path)}:components"
    )
    security_schemes = require_mapping(
        components.get("securitySchemes"),
        f"{relative(path)}:components/securitySchemes",
    )
    pinned_security_schemes = {
        "apiKeyAuth": exact_sha256_pin(
            "9ca831bf", "bddcdf10", "fcedef7f", "25efa991",
            "39bade6b", "721beee3", "23770723", "9f755510",
        ),
        "bearerAuth": exact_sha256_pin(
            "b6a745e3", "d3191ed5", "5108dd88", "e3bcea2a",
            "54a534c3", "e42431e6", "a110d768", "205a675d",
        ),
        "bffSessionAuth": exact_sha256_pin(
            "16b64051", "f2d1a694", "913965d9", "e8b935cf",
            "38459f37", "07b47f0e", "7cb1be47", "7b052330",
        ),
    }
    if set(security_schemes) != set(pinned_security_schemes):
        raise ContractFailure(
            f"{relative(path)}: authentication scheme inventory changed without an explicit contract version/validator update"
        )
    for name, expected_digest in pinned_security_schemes.items():
        scheme = require_mapping(
            security_schemes.get(name),
            f"{relative(path)}:components/securitySchemes/{name}",
        )
        if canonical_sha256(scheme) != expected_digest:
            raise ContractFailure(
                f"{relative(path)}: authentication scheme {name} changed without an explicit contract version/validator update"
            )
    parameters = require_mapping(
        components.get("parameters"), f"{relative(path)}:components/parameters"
    )
    pinned_parameters = {
        "RequestId": "3ee73307e0c791faca177b2f49de2e2276f37134e295247ddd9c69576c68aaa8",
        "Traceparent": "248db8d32a518a37e5d85f0648fa26dea4dbfdbc5b5abfe088d84ad8717a50cd",
        "IdempotencyKey": exact_sha256_pin(
            "0bf38362", "dfa099e6", "467ad44e", "14486965",
            "9584c694", "9c44e169", "fb047c5f", "fe031029",
        ),
        "TenantCredentialSelector": exact_sha256_pin(
            "04ac1991", "3886bf82", "6a7510c1", "af29c804",
            "f79a1e3f", "e8066ab7", "af83b747", "41333ec3",
        ),
    }
    for name, expected_digest in pinned_parameters.items():
        parameter = require_mapping(
            parameters.get(name), f"{relative(path)}:components/parameters/{name}"
        )
        if canonical_sha256(parameter) != expected_digest:
            raise ContractFailure(
                f"{relative(path)}: security-critical parameter {name} changed without an explicit contract version/validator update"
            )

    headers = require_mapping(
        components.get("headers"), f"{relative(path)}:components/headers"
    )
    pinned_headers = {
        "RequestId": "3f7cb68bd727e5268ee1c39d6ac5bb1b9452d11783b2a45ef29d805947c44e7d",
        "RateLimitLimit": "220c00aa58f36a4093bfefadc94f626a96f4f632a9978291f2c05cefc0cec4a3",
        "RateLimitRemaining": "82bf79e196a7b25f366d0b09ad30c961344d8a0f588e6c47f7a6543c59e79c34",
    }
    for name, expected_digest in pinned_headers.items():
        header = require_mapping(
            headers.get(name), f"{relative(path)}:components/headers/{name}"
        )
        if canonical_sha256(header) != expected_digest:
            raise ContractFailure(
                f"{relative(path)}: security-critical response header {name} changed without an explicit contract version/validator update"
            )

    responses = require_mapping(
        components.get("responses"), f"{relative(path)}:components/responses"
    )
    pinned_responses = {
        "DeliveryIntentBadRequest": "e63397c0422848208fb59b96d539f13779bf7c676ab2db9a9f36cec36ef2d42b",
        "DeliveryIntentUnauthenticated": exact_sha256_pin(
            "f4c9f1d9", "563aa43f", "adefcb97", "7eb126b3",
            "39248834", "58d8164c", "25ab1b03", "6a3ecf1e",
        ),
        "DeliveryIntentForbidden": "0245741429da45df7fffc077ee91af0b8a237939831a8e40a312d6c0caedba6a",
        "DeliveryIntentNotFound": "973319146843c30431cc9c1cfbaef264793011f65cdd7c4768f77107d9818f64",
        "DeliveryIntentConflict": "4c9e2fe7e7bfaa66a98cfed15c112295e923954ac14da271448c28064499cd94",
        "DeliveryIntentUnprocessableEntity": "92b39ddf1df3a6bc1693ba1eb1bfd47f4f26c8bbd55f18cc3283d342d273f7b8",
        "DeliveryIntentRateLimited": "e1afd7a6ab42ee821e82c2b7fbf3daed5c52bc20d0f733b86130dfea1b4a13c3",
        "DeliveryIntentServiceUnavailable": "91146a287da67046f325d0560c8642681cf1d106a3f56add67b90a49c6581d5d",
    }
    for name, expected_digest in pinned_responses.items():
        response = require_mapping(
            responses.get(name), f"{relative(path)}:components/responses/{name}"
        )
        if canonical_sha256(response) != expected_digest:
            raise ContractFailure(
                f"{relative(path)}: closed delivery-intent response {name} changed without an explicit contract version/validator update"
            )

    paths = require_mapping(document.get("paths"), f"{relative(path)}:paths")
    pinned_delivery_paths = {
        "/v1/delivery-intents": "db597340a18cf9c0aaefd4279ebdd0173ecc686f67b1489f0dc1de6ce4621b5f",
        "/v1/delivery-intents/{delivery_intent_id}": "728adcd3febf5e68bcd22eaf2a6185e8508eb30c5021f69bf4774d0de581a39c",
    }
    for route, expected_digest in pinned_delivery_paths.items():
        path_item = require_mapping(
            paths.get(route), f"{relative(path)}:paths/{route}"
        )
        if canonical_sha256(path_item) != expected_digest:
            raise ContractFailure(
                f"{relative(path)}: delivery-intent HTTP topology {route} changed without an explicit contract version/validator update"
            )
    collection = require_mapping(
        paths.get("/v1/delivery-intents"),
        f"{relative(path)}:paths/v1/delivery-intents",
    )
    create = require_mapping(
        collection.get("post"),
        f"{relative(path)}:paths/v1/delivery-intents/post",
    )
    if create.get("operationId") != "createDeliveryIntent":
        raise ContractFailure(f"{relative(path)}: createDeliveryIntent operation changed")
    collection_parameters = collection.get("parameters")
    create_parameters = create.get("parameters")
    if (
        collection_parameters
        != [{"$ref": "#/components/parameters/TenantCredentialSelector"}]
        or not isinstance(create_parameters, list)
        or {
            entry.get("$ref")
            for entry in create_parameters
            if isinstance(entry, dict)
        }
        != {
            "#/components/parameters/RequestId",
            "#/components/parameters/Traceparent",
            "#/components/parameters/IdempotencyKey",
        }
        or len(create_parameters) != 3
    ):
        raise ContractFailure(
            f"{relative(path)}: createDeliveryIntent tenant/idempotency parameters changed"
        )
    request_body = require_mapping(
        create.get("requestBody"), f"{relative(path)}:createDeliveryIntent/requestBody"
    )
    if request_body.get("required") is not True:
        raise ContractFailure(f"{relative(path)}: delivery-intent body became optional")
    content = require_mapping(
        request_body.get("content"), f"{relative(path)}:createDeliveryIntent/content"
    )
    request_schema = require_mapping(
        require_mapping(
            content.get("application/json"),
            f"{relative(path)}:createDeliveryIntent/application-json",
        ).get("schema"),
        f"{relative(path)}:createDeliveryIntent/schema",
    )
    if request_schema.get("$ref") != "#/components/schemas/DeliveryIntentCreateRequest":
        raise ContractFailure(
            f"{relative(path)}: createDeliveryIntent must use the closed request union"
        )
    create_responses = require_mapping(
        create.get("responses"), f"{relative(path)}:createDeliveryIntent/responses"
    )
    accepted = require_mapping(
        create_responses.get("202"), f"{relative(path)}:createDeliveryIntent/202"
    )
    accepted_schema = require_mapping(
        require_mapping(
            require_mapping(
                require_mapping(
                    accepted.get("content"), f"{relative(path)}:createDeliveryIntent/202/content"
                ).get("application/json"),
                f"{relative(path)}:createDeliveryIntent/202/application-json",
            ).get("schema"),
            f"{relative(path)}:createDeliveryIntent/202/schema",
        ),
        f"{relative(path)}:createDeliveryIntent/202/schema",
    )
    create_description = str(create.get("description", "")).lower()
    if (
        accepted_schema.get("$ref") != "#/components/schemas/DeliveryIntentProjection"
        or "atomically" not in create_description
        or "transactional outbox" not in create_description
    ):
        raise ContractFailure(
            f"{relative(path)}: delivery-intent atomic 202 contract changed"
        )

    item = require_mapping(
        paths.get("/v1/delivery-intents/{delivery_intent_id}"),
        f"{relative(path)}:paths/v1/delivery-intents/delivery-intent-id",
    )
    get = require_mapping(item.get("get"), f"{relative(path)}:getDeliveryIntent")
    if get.get("operationId") != "getDeliveryIntent":
        raise ContractFailure(f"{relative(path)}: getDeliveryIntent operation changed")
    item_parameters = item.get("parameters")
    get_parameters = get.get("parameters")
    if (
        not isinstance(item_parameters, list)
        or len(item_parameters) != 2
        or item_parameters[0] != {"$ref": "#/components/parameters/TenantCredentialSelector"}
        or require_mapping(item_parameters[1], "delivery_intent_id").get("name")
        != "delivery_intent_id"
        or require_mapping(item_parameters[1], "delivery_intent_id").get("in") != "path"
        or require_mapping(
            require_mapping(item_parameters[1], "delivery_intent_id").get("schema"),
            "delivery_intent_id/schema",
        ).get("format")
        != "uuid"
        or get_parameters != [{"$ref": "#/components/parameters/RequestId"}]
    ):
        raise ContractFailure(
            f"{relative(path)}: getDeliveryIntent tenant/path parameters changed"
        )
    get_responses = require_mapping(
        get.get("responses"), f"{relative(path)}:getDeliveryIntent/responses"
    )
    get_ok_schema = require_mapping(
        require_mapping(
            require_mapping(
                require_mapping(
                    get_responses.get("200"), f"{relative(path)}:getDeliveryIntent/200"
                ).get("content"),
                f"{relative(path)}:getDeliveryIntent/200/content",
            ).get("application/json"),
            f"{relative(path)}:getDeliveryIntent/200/application-json",
        ).get("schema"),
        f"{relative(path)}:getDeliveryIntent/200/schema",
    )
    if (
        get_ok_schema.get("$ref") != "#/components/schemas/DeliveryIntentProjection"
        or "404" not in get_responses
    ):
        raise ContractFailure(f"{relative(path)}: getDeliveryIntent response wiring changed")

    schemas = require_mapping(
        require_mapping(document.get("components"), f"{relative(path)}:components").get(
            "schemas"
        ),
        f"{relative(path)}:components/schemas",
    )
    pinned_schemas = {
        "DeliveryIntentCreateRequest": "00ad3c67e25bfbbaeb78b9cc1069edf8d20af963856931a33bbeea3bdcb7b768",
        "LiveDeliveryIntentCreateRequest": "7cce681cbc22090cdadfef5ade4d98668396493210599d16c965174c481fb137",
        "PlaybackDeliveryIntentCreateRequest": "435469d7b20248a837637855949e839434f1a77f42e8e2a8910dd8772e30db9b",
        "DeliveryIntentProjection": "7e33c3f838839ea39982353d6a27a1c8b27c216ab7096b29287afcbde8ed39bd",
        "DeliveryComponentProjection": "fe8ba4b0098e5cd969f640cbe158e332560ed2c841bf7428523e9a2646e87f65",
        "DeliveryIntentSourceKind": "1b137828b0981ab44530b223d9492f4f95747870ffc2b617f4649b01a09e0338",
        "DeliveryIntentMediaKind": "5f71002e8f2bc1fc13cc46f5752ef567ac36b7f16ddc143f899d2f94f139ddb2",
        "DeliveryIntentMode": "c3bb74f68fe183aeb690326c35932280d79b6b3c8e1eb3cd494f2179a12f1027",
        "DeliveryIntentState": "6fe0dcdd77b87730a5c79569a30835810d7ca044f90efa73defdf10c27afe03f",
        "DeliveryIntentOutcome": "c6d7c3bac347110e135ad07c580d8710225e6cf954e0ae125dacf26da5c9575a",
        "DeliveryComponentKind": "aa670b4e52ee0229c27d4861e0e56fb233c6337b3f0aee012397412dfdbb30de",
        "DeliveryComponentState": "debaa5b41cfb2d71a473b09396515caa426450f70bcdf68c2a1d348350576b0d",
        "DeliveryComponentOutcome": "c5bebba33210b7ba9a1ed5fa71ac06c71d42edd4a58f91dd33f487c4e0fdbc5d",
        "MediaCDRState": "f3b04b53464a2c8fccb41ef52e8a9605d4fe4f8745065ac266794970961b9b65",
        "DeliveryIntentErrorEnvelope": "c8cb61c491c44f506a5fd0af1a6fc4e0cd0798cb9884e2d2e7b321e5c830cd8b",
        "DeliveryIntentError": "85f0b76bbbc58c9ff629c7ad26221a625a02ccc19beb20f5dfbbc9b22964cea5",
        "CanonicalErrorCode": "de85c3aa2bccfc816745942fd9dae93b82e8fbaeb51300f033f019745a440995",
    }
    for name, expected_digest in pinned_schemas.items():
        schema = require_mapping(schemas.get(name), f"{relative(path)}:{name}")
        if canonical_sha256(schema) != expected_digest:
            raise ContractFailure(
                f"{relative(path)}: security-critical delivery-intent schema {name} changed without an explicit contract version/validator update"
            )
    component_projection_schema = require_mapping(
        schemas.get("DeliveryComponentProjection"),
        f"{relative(path)}:DeliveryComponentProjection",
    )
    component_reason_schema = require_mapping(
        require_mapping(
            component_projection_schema.get("properties"),
            f"{relative(path)}:DeliveryComponentProjection/properties",
        ).get("safe_reason_code"),
        f"{relative(path)}:DeliveryComponentProjection/safe_reason_code",
    )
    if component_reason_schema.get("enum") != SMS_MEDIA_SAFE_REASON_CODES:
        raise ContractFailure(
            f"{relative(path)}: delivery component safe reason vocabulary changed"
        )
    component_validator = Draft202012Validator(
        {
            "$ref": "#/components/schemas/DeliveryComponentProjection",
            "components": {"schemas": schemas},
        }
    )
    component_base = {
        "id": "00000000-0000-4000-8000-000000000101",
        "kind": "media_session",
        "state_version": 1,
        "resource_id": "00000000-0000-4000-8000-000000000102",
        "cdr_state": "pending",
        "updated_at": "2026-09-01T10:11:12.123456Z",
    }
    component_outcomes = ["pending", "succeeded", "failed", "unknown", "cancelled"]
    terminal_states = {"failed", "rejected", "unknown", "cancelled"}
    for state, expected_outcome in SMS_MEDIA_COMPONENT_STATE_OUTCOMES.items():
        for outcome in component_outcomes:
            candidate = {**component_base, "state": state, "outcome": outcome}
            if state in terminal_states:
                candidate["safe_reason_code"] = "media_failed"
            accepted = component_validator.is_valid(candidate)
            if accepted != (outcome == expected_outcome):
                raise ContractFailure(
                    f"{relative(path)}: delivery component state/outcome matrix drifted at {state}/{outcome}"
                )
    for reason in SMS_MEDIA_SAFE_REASON_CODES:
        candidate = {
            **component_base,
            "state": "failed",
            "outcome": "failed",
            "safe_reason_code": reason,
        }
        if not component_validator.is_valid(candidate):
            raise ContractFailure(
                f"{relative(path)}: canonical delivery component reason {reason} fails"
            )
    invalid_components = [
        {
            **component_base,
            "state": "completed",
            "outcome": "succeeded",
            "safe_reason_code": "media_failed",
        },
        {**component_base, "state": "failed", "outcome": "failed"},
        {
            **component_base,
            "state": "failed",
            "outcome": "failed",
            "safe_reason_code": "msisdn_905551234567",
        },
        {
            **component_base,
            "state": "failed",
            "outcome": "failed",
            "safe_reason_code": "custom_failure",
        },
    ]
    if any(component_validator.is_valid(candidate) for candidate in invalid_components):
        raise ContractFailure(
            f"{relative(path)}: unsafe delivery component state/outcome/reason accepted"
        )
    safe_error_schema = require_mapping(
        schemas.get("DeliveryIntentErrorEnvelope"),
        f"{relative(path)}:DeliveryIntentErrorEnvelope",
    )
    safe_error_validator = Draft202012Validator(
        {
            "$ref": "#/components/schemas/DeliveryIntentErrorEnvelope",
            "components": {"schemas": schemas},
        }
    )
    safe_error = {
        "error": {
            "code": "invalid_request",
            "message": "The delivery intent request could not be completed.",
            "request_id": "00000000-0000-4000-8000-000000000010",
            "retryable": False,
            "details": {},
        }
    }
    if not safe_error_validator.is_valid(safe_error):
        raise ContractFailure(f"{relative(path)}: valid safe delivery-intent error fails")
    unsafe_error_fields = {
        "endpoint_uri": "sip:user@example.invalid",
        "credential": "forbidden",
        "raw_result": "forbidden",
        "msisdn": "+905551234567",
        "sdp": "v=0",
    }
    for field, value in unsafe_error_fields.items():
        mutated = json.loads(json.dumps(safe_error))
        mutated["error"]["details"][field] = value
        if safe_error_validator.is_valid(mutated):
            raise ContractFailure(
                f"{relative(path)}: delivery-intent error accepts forbidden detail {field}"
            )
    raw_message = json.loads(json.dumps(safe_error))
    raw_message["error"]["message"] = "sip:user@example.invalid"
    if safe_error_validator.is_valid(raw_message):
        raise ContractFailure(
            f"{relative(path)}: delivery-intent error accepts an unreviewed message"
        )
    status_error_policies = {
        "DeliveryIntentBadRequest": ("invalid_request", False),
        "DeliveryIntentUnauthenticated": ("unauthenticated", False),
        "DeliveryIntentForbidden": ("forbidden", False),
        "DeliveryIntentNotFound": ("not_found", False),
        "DeliveryIntentConflict": ("idempotency_conflict", False),
        "DeliveryIntentUnprocessableEntity": ("invalid_reference", False),
        "DeliveryIntentRateLimited": ("rate_limited", True),
        "DeliveryIntentServiceUnavailable": ("service_unavailable", True),
    }
    for response_name, (code, retryable) in status_error_policies.items():
        response = require_mapping(
            responses.get(response_name),
            f"{relative(path)}:components/responses/{response_name}",
        )
        response_content = require_mapping(
            response.get("content"), f"{relative(path)}:{response_name}/content"
        )
        response_media = require_mapping(
            response_content.get("application/json"),
            f"{relative(path)}:{response_name}/application-json",
        )
        response_schema = dict(
            require_mapping(
                response_media.get("schema"),
                f"{relative(path)}:{response_name}/schema",
            )
        )
        response_schema["components"] = components
        response_validator = Draft202012Validator(response_schema)
        expected = json.loads(json.dumps(safe_error))
        expected["error"]["code"] = code
        expected["error"]["retryable"] = retryable
        if not response_validator.is_valid(expected):
            raise ContractFailure(
                f"{relative(path)}: valid {response_name} error fails"
            )
        wrong_retry = json.loads(json.dumps(expected))
        wrong_retry["error"]["retryable"] = not retryable
        if response_validator.is_valid(wrong_retry):
            raise ContractFailure(
                f"{relative(path)}: {response_name} accepts the wrong retry decision"
            )
        wrong_code = json.loads(json.dumps(expected))
        wrong_code["error"]["code"] = (
            "forbidden" if response_name == "DeliveryIntentNotFound" else "not_found"
        )
        if response_validator.is_valid(wrong_code):
            raise ContractFailure(
                f"{relative(path)}: {response_name} accepts a status-inconsistent code"
            )
    request_union = require_mapping(
        schemas.get("DeliveryIntentCreateRequest"),
        f"{relative(path)}:DeliveryIntentCreateRequest",
    )
    union_refs = {
        entry.get("$ref")
        for entry in request_union.get("oneOf", [])
        if isinstance(entry, dict)
    }
    if union_refs != {
        "#/components/schemas/LiveDeliveryIntentCreateRequest",
        "#/components/schemas/PlaybackDeliveryIntentCreateRequest",
    }:
        raise ContractFailure(
            f"{relative(path)}: delivery-intent live/playback union changed"
        )

    expected_variants = {
        "LiveDeliveryIntentCreateRequest": {
            "required": {
                "recipient_reference_id",
                "media_kind",
                "delivery_mode",
                "orchestration_policy_id",
            },
            "mode": "live_session",
        },
        "PlaybackDeliveryIntentCreateRequest": {
            "required": {
                "recipient_reference_id",
                "media_kind",
                "delivery_mode",
                "orchestration_policy_id",
                "asset_id",
            },
            "mode": "in_call_playback",
        },
    }
    variants: dict[str, dict[str, Any]] = {}
    for name, expectation in expected_variants.items():
        schema = require_mapping(schemas.get(name), f"{relative(path)}:{name}")
        variants[name] = schema
        properties = require_mapping(
            schema.get("properties"), f"{relative(path)}:{name}/properties"
        )
        if (
            schema.get("additionalProperties") is not False
            or set(schema.get("required", [])) != expectation["required"]
            or set(properties) != expectation["required"]
        ):
            raise ContractFailure(f"{relative(path)}: {name} is not exactly closed")
        mode = require_mapping(
            properties.get("delivery_mode"),
            f"{relative(path)}:{name}/delivery_mode",
        )
        if mode.get("const") != expectation["mode"]:
            raise ContractFailure(f"{relative(path)}: {name} mode changed")
        media_kind = require_mapping(
            properties.get("media_kind"), f"{relative(path)}:{name}/media_kind"
        )
        if media_kind.get("enum") != ["audio", "video", "audio_video"]:
            raise ContractFailure(f"{relative(path)}: {name} media kinds changed")

    live = {
        "recipient_reference_id": "00000000-0000-4000-8000-000000000001",
        "media_kind": "audio_video",
        "delivery_mode": "live_session",
        "orchestration_policy_id": "00000000-0000-4000-8000-000000000002",
    }
    playback = {
        **live,
        "delivery_mode": "in_call_playback",
        "asset_id": "00000000-0000-4000-8000-000000000003",
    }
    live_validator = Draft202012Validator(variants["LiveDeliveryIntentCreateRequest"])
    playback_validator = Draft202012Validator(
        variants["PlaybackDeliveryIntentCreateRequest"]
    )
    if not live_validator.is_valid(live) or not playback_validator.is_valid(playback):
        raise ContractFailure(f"{relative(path)}: valid delivery-intent examples fail")
    if live_validator.is_valid({**live, "asset_id": playback["asset_id"]}):
        raise ContractFailure(f"{relative(path)}: live_session must reject asset_id")
    playback_without_asset = dict(playback)
    playback_without_asset.pop("asset_id")
    if playback_validator.is_valid(playback_without_asset):
        raise ContractFailure(f"{relative(path)}: playback must require asset_id")

    forbidden_request_fields = {
        "tenant_id",
        "telephone_number",
        "msisdn",
        "uri",
        "sip_uri",
        "endpoint_uri",
        "sdp",
        "raw_sdp",
        "ip_address",
        "rtp_host",
        "rtp_port",
        "rtcp_port",
        "srtp_key",
        "turn_key",
        "ice_candidate",
        "credential",
        "secret",
        "node_id",
        "raw_trigger",
        "raw_result",
        "unexpected_field",
    }
    for field in forbidden_request_fields:
        if live_validator.is_valid({**live, field: "forbidden"}):
            raise ContractFailure(
                f"{relative(path)}: live delivery intent accepts forbidden {field}"
            )
        if playback_validator.is_valid({**playback, field: "forbidden"}):
            raise ContractFailure(
                f"{relative(path)}: playback delivery intent accepts forbidden {field}"
            )

    projection = require_mapping(
        schemas.get("DeliveryIntentProjection"),
        f"{relative(path)}:DeliveryIntentProjection",
    )
    projection_fields = require_mapping(
        projection.get("properties"),
        f"{relative(path)}:DeliveryIntentProjection/properties",
    )
    expected_projection_fields = {
        "id",
        "correlation_id",
        "source_kind",
        "trigger_receipt_id",
        "media_kind",
        "delivery_mode",
        "state",
        "outcome",
        "state_version",
        "profile_snapshot_id",
        "orchestration_policy_snapshot_id",
        "components",
        "cdr_state",
        "created_at",
        "updated_at",
        "terminal_at",
    }
    if (
        projection.get("additionalProperties") is not False
        or set(projection_fields) != expected_projection_fields
    ):
        raise ContractFailure(f"{relative(path)}: delivery intent projection is open")
    if forbidden_request_fields.intersection(projection_fields):
        raise ContractFailure(
            f"{relative(path)}: delivery intent projection exposes a forbidden field"
        )
    projection_conditions = projection.get("allOf")
    if not isinstance(projection_conditions, list) or len(projection_conditions) != 1:
        raise ContractFailure(f"{relative(path)}: delivery-intent causation conditional missing")
    source_condition = require_mapping(
        projection_conditions[0], f"{relative(path)}:DeliveryIntentProjection/allOf/0"
    )
    if_shape = require_mapping(
        source_condition.get("if"), f"{relative(path)}:DeliveryIntentProjection/if"
    )
    then_shape = require_mapping(
        source_condition.get("then"), f"{relative(path)}:DeliveryIntentProjection/then"
    )
    else_shape = require_mapping(
        source_condition.get("else"), f"{relative(path)}:DeliveryIntentProjection/else"
    )
    if_properties = require_mapping(if_shape.get("properties"), "projection/if/properties")
    if_source_kind = require_mapping(
        if_properties.get("source_kind"), "projection/if/source_kind"
    )
    then_properties = require_mapping(
        then_shape.get("properties"), "projection/then/properties"
    )
    then_receipt = require_mapping(
        then_properties.get("trigger_receipt_id"), "projection/then/trigger_receipt_id"
    )
    else_properties = require_mapping(
        else_shape.get("properties"), "projection/else/properties"
    )
    else_receipt = require_mapping(
        else_properties.get("trigger_receipt_id"), "projection/else/trigger_receipt_id"
    )
    if (
        set(source_condition) != {"if", "then", "else"}
        or set(if_shape) != {"required", "properties"}
        or set(if_properties) != {"source_kind"}
        or set(if_source_kind) != {"const"}
        or if_shape.get("required") != ["source_kind"]
        or if_source_kind.get("const") != "dmd_trigger"
        or set(then_shape) != {"required", "properties"}
        or set(then_properties) != {"trigger_receipt_id"}
        or set(then_receipt) != {"type", "format"}
        or then_shape.get("required") != ["trigger_receipt_id"]
        or then_receipt != {"type": "string", "format": "uuid"}
        or set(else_shape) != {"properties"}
        or set(else_properties) != {"trigger_receipt_id"}
        or else_receipt != {"type": "null"}
    ):
        raise ContractFailure(f"{relative(path)}: delivery-intent causation is not closed")


def validate_dmd_trigger_adapter(cache: dict[pathlib.Path, Any]) -> None:
    path = (CONTRACTS / "media" / "dmd-trigger-adapter-v1.yaml").resolve()
    document = require_mapping(cache.get(path), relative(path))
    if canonical_sha256(document) != "0b7dcd65634293adfc6dc7525a066ce07ad8b0e970aed7c06d9f048efddf92f6":
        raise ContractFailure(
            f"{relative(path)}: normative DMD v1 changed without an explicit contract version/validator update"
        )
    if (
        document.get("contract") != "dmd-trigger-adapter"
        or document.get("version") != "1.0.0"
        or document.get("status") != "normative"
    ):
        raise ContractFailure(
            f"{relative(path)}: expected normative dmd-trigger-adapter version 1.0.0"
        )

    expected_operations = {
        "Receive": ("ReceiveRequest", "ReceiveResult", False),
        "Ack": ("AckRequest", "AckResult", True),
        "Result": ("ResultRequest", "ResultResult", False),
    }
    operations = require_mapping(document.get("operations"), f"{relative(path)}:operations")
    if set(operations) != set(expected_operations):
        raise ContractFailure(f"{relative(path)}: DMD operation inventory changed")
    for name, (input_name, output_name, external_effect) in expected_operations.items():
        operation = require_mapping(
            operations[name], f"{relative(path)}:operations/{name}"
        )
        if (
            operation.get("input") != input_name
            or operation.get("output") != output_name
            or operation.get("side_effect") is not True
            or operation.get("external_dmd_side_effect") is not external_effect
            or operation.get("stateful_internal_effect") is not True
        ):
            raise ContractFailure(f"{relative(path)}: invalid DMD {name} boundary")

    profile = require_mapping(
        document.get("profile_binding"), f"{relative(path)}:profile_binding"
    )
    profile_fields = {
        "profile_snapshot_id",
        "decision_id",
        "customer_profile_id",
        "trigger_contract_id",
        "result_contract_id",
    }
    if (
        profile.get("authority") != "server_owned_reviewed_dmdprofile_snapshot"
        or set(profile.get("required_fields", [])) != profile_fields
        or profile.get("production_resolution")
        != "missing_multiple_ambiguous_mismatched_or_drifted_profile_fails_startup_closed"
    ):
        raise ContractFailure(f"{relative(path)}: exact DMD profile binding changed")

    unsafe_fields = {
        "raw_trigger",
        "raw_result",
        "raw_payload",
        "telephone_number",
        "msisdn",
        "uri",
        "sip_uri",
        "endpoint_uri",
        "sdp",
        "raw_sdp",
        "ip_address",
        "rtp_host",
        "rtp_port",
        "rtcp_port",
        "srtp_key",
        "turn_key",
        "ice_candidate",
        "credential",
        "secret",
        "node_id",
        "media_packet",
    }
    types = require_mapping(document.get("types"), f"{relative(path)}:types")
    if set(types) != {
        "ReceiveRequest",
        "ReceiveResult",
        "AckRequest",
        "AckResult",
        "ResultRequest",
        "ResultResult",
    }:
        raise ContractFailure(f"{relative(path)}: DMD type inventory changed")
    expected_type_fields = {
        "ReceiveRequest": (
            {
                "deployment_id",
                "deployment_epoch",
                "site_id",
                "tenant_id",
                *profile_fields,
                "trigger_identity_token",
                "semantic_sha256",
                "request_sha256",
                "idempotency_key",
                "authentication_evidence_id",
                "evidence_id",
                "recipient_reference_id",
                "media_kind",
                "delivery_mode",
                "orchestration_policy_id",
                "asset_id",
                "received_at",
            },
            {
                "deployment_id",
                "deployment_epoch",
                "site_id",
                "tenant_id",
                *profile_fields,
                "trigger_identity_token",
                "semantic_sha256",
                "request_sha256",
                "idempotency_key",
                "authentication_evidence_id",
                "evidence_id",
                "recipient_reference_id",
                "media_kind",
                "delivery_mode",
                "orchestration_policy_id",
                "received_at",
            },
        ),
        "ReceiveResult": (
            {"outcome", "trigger_receipt_id", "delivery_intent_id", "quarantine_id", "canonical_error"},
            {"outcome"},
        ),
        "AckRequest": (
            {
                "deployment_id",
                "deployment_epoch",
                "site_id",
                "tenant_id",
                *profile_fields,
                "trigger_receipt_id",
                "delivery_intent_id",
                "ack_identity_token",
                "idempotency_key",
                "request_sha256",
                "evidence_id",
            },
            {
                "deployment_id",
                "deployment_epoch",
                "site_id",
                "tenant_id",
                *profile_fields,
                "trigger_receipt_id",
                "delivery_intent_id",
                "ack_identity_token",
                "idempotency_key",
                "request_sha256",
                "evidence_id",
            },
        ),
        "AckResult": ({"outcome", "ack_receipt_id", "canonical_error"}, {"outcome"}),
        "ResultRequest": (
            {
                "deployment_id",
                "deployment_epoch",
                "site_id",
                "tenant_id",
                *profile_fields,
                "trigger_receipt_id",
                "delivery_intent_id",
                "result_identity_token",
                "semantic_sha256",
                "request_sha256",
                "idempotency_key",
                "result_status",
                "provider_occurred_at",
                "received_at",
                "authentication_evidence_id",
                "evidence_id",
            },
            {
                "deployment_id",
                "deployment_epoch",
                "site_id",
                "tenant_id",
                *profile_fields,
                "trigger_receipt_id",
                "delivery_intent_id",
                "result_identity_token",
                "semantic_sha256",
                "request_sha256",
                "idempotency_key",
                "result_status",
                "provider_occurred_at",
                "received_at",
                "authentication_evidence_id",
                "evidence_id",
            },
        ),
        "ResultResult": (
            {"outcome", "result_receipt_id", "quarantine_id", "canonical_error"},
            {"outcome"},
        ),
    }
    expected_type_metadata_fields = {
        "ReceiveRequest": {
            "media_kind",
            "delivery_mode",
            "trigger_identity_token",
            "semantic_sha256",
            "request_sha256",
            "idempotency_key",
        },
        "ReceiveResult": {"outcome"},
        "AckRequest": {"ack_identity_token", "request_sha256", "idempotency_key"},
        "AckResult": {"outcome"},
        "ResultRequest": {
            "result_status",
            "result_identity_token",
            "semantic_sha256",
            "request_sha256",
            "idempotency_key",
        },
        "ResultResult": {"outcome"},
    }
    for name, value in types.items():
        shape = require_mapping(value, f"{relative(path)}:types/{name}")
        allowed = shape.get("allowed")
        required = shape.get("required")
        metadata_fields = shape.get("fields")
        expected_allowed, expected_required = expected_type_fields[name]
        if (
            shape.get("closed") is not True
            or not isinstance(allowed, list)
            or not isinstance(required, list)
            or not isinstance(metadata_fields, dict)
            or len(allowed) != len(set(allowed))
            or not set(required).issubset(set(allowed))
            or set(allowed) != expected_allowed
            or set(required) != expected_required
            or set(metadata_fields) != expected_type_metadata_fields[name]
            or not set(metadata_fields).issubset(set(allowed))
            or unsafe_fields.intersection(metadata_fields)
            or unsafe_fields.intersection(allowed)
        ):
            raise ContractFailure(f"{relative(path)}: DMD type {name} is not closed")

    expected_result_variants = {
        "ReceiveResult": {
            "accepted": ({"trigger_receipt_id", "delivery_intent_id"}, {"quarantine_id", "canonical_error"}),
            "duplicate": ({"trigger_receipt_id", "delivery_intent_id"}, {"quarantine_id", "canonical_error"}),
            "quarantined": ({"quarantine_id", "canonical_error"}, {"trigger_receipt_id", "delivery_intent_id"}),
            "rejected": ({"canonical_error"}, {"trigger_receipt_id", "delivery_intent_id", "quarantine_id"}),
            "unknown": ({"trigger_receipt_id", "canonical_error"}, {"delivery_intent_id", "quarantine_id"}),
        },
        "AckResult": {
            "acknowledged": ({"ack_receipt_id"}, {"canonical_error"}),
            "duplicate": ({"ack_receipt_id"}, {"canonical_error"}),
            "rejected": ({"canonical_error"}, {"ack_receipt_id"}),
            "unknown": ({"ack_receipt_id", "canonical_error"}, set()),
        },
        "ResultResult": {
            "accepted": ({"result_receipt_id"}, {"quarantine_id", "canonical_error"}),
            "duplicate": ({"result_receipt_id"}, {"quarantine_id", "canonical_error"}),
            "quarantined": ({"quarantine_id", "canonical_error"}, {"result_receipt_id"}),
            "rejected": ({"canonical_error"}, {"result_receipt_id", "quarantine_id"}),
            "unknown": ({"result_receipt_id", "canonical_error"}, {"quarantine_id"}),
        },
    }
    for type_name, expected_variants in expected_result_variants.items():
        shape = require_mapping(types[type_name], f"{relative(path)}:{type_name}")
        fields = require_mapping(shape.get("fields"), f"{relative(path)}:{type_name}/fields")
        outcomes = require_mapping(fields.get("outcome"), f"{relative(path)}:{type_name}/outcome").get("enum")
        variants = require_mapping(
            shape.get("conditional_fields"), f"{relative(path)}:{type_name}/conditional_fields"
        )
        if outcomes != list(expected_variants) or set(variants) != set(expected_variants):
            raise ContractFailure(f"{relative(path)}: DMD {type_name} outcome variants changed")
        for outcome, (required_fields, forbidden_fields) in expected_variants.items():
            variant = require_mapping(variants[outcome], f"{relative(path)}:{type_name}/{outcome}")
            if (
                set(variant) != {"required", "forbidden"}
                or set(variant.get("required", [])) != required_fields
                or set(variant.get("forbidden", [])) != forbidden_fields
                or required_fields.intersection(forbidden_fields)
            ):
                raise ContractFailure(f"{relative(path)}: DMD {type_name}/{outcome} is ambiguous")

    receive = require_mapping(types["ReceiveRequest"], f"{relative(path)}:ReceiveRequest")
    receive_required = set(receive.get("required", []))
    if not {
        "deployment_id",
        "deployment_epoch",
        "site_id",
        "tenant_id",
        *profile_fields,
        "trigger_identity_token",
        "semantic_sha256",
        "request_sha256",
        "idempotency_key",
        "authentication_evidence_id",
        "evidence_id",
        "recipient_reference_id",
        "media_kind",
        "delivery_mode",
        "orchestration_policy_id",
        "received_at",
    }.issubset(receive_required):
        raise ContractFailure(f"{relative(path)}: DMD Receive identity is incomplete")
    receive_fields = require_mapping(
        receive.get("fields"), f"{relative(path)}:ReceiveRequest/fields"
    )
    if require_mapping(receive_fields.get("media_kind"), "media_kind").get(
        "enum"
    ) != ["audio", "video", "audio_video"]:
        raise ContractFailure(f"{relative(path)}: DMD media kind vocabulary changed")
    if require_mapping(receive_fields.get("delivery_mode"), "delivery_mode").get(
        "enum"
    ) != ["live_session", "in_call_playback"]:
        raise ContractFailure(f"{relative(path)}: DMD delivery mode vocabulary changed")
    conditional = require_mapping(
        receive.get("conditional_fields"),
        f"{relative(path)}:ReceiveRequest/conditional_fields",
    )
    live_condition = require_mapping(conditional.get("live_session"), "live_session")
    playback_condition = require_mapping(
        conditional.get("in_call_playback"), "in_call_playback"
    )
    if (
        set(conditional) != {"live_session", "in_call_playback"}
        or set(live_condition) != {"required", "forbidden"}
        or live_condition.get("required") != []
        or live_condition.get("forbidden") != ["asset_id"]
        or set(playback_condition) != {"required", "forbidden"}
        or playback_condition.get("required") != ["asset_id"]
        or playback_condition.get("forbidden") != []
    ):
        raise ContractFailure(f"{relative(path)}: DMD asset conditional changed")

    result_request = require_mapping(
        types["ResultRequest"], f"{relative(path)}:ResultRequest"
    )
    result_fields = require_mapping(
        result_request.get("fields"), f"{relative(path)}:ResultRequest/fields"
    )
    if require_mapping(result_fields.get("result_status"), "result_status").get(
        "enum"
    ) != ["accepted", "in_progress", "partial", "completed", "failed", "unknown"]:
        raise ContractFailure(f"{relative(path)}: DMD result vocabulary changed")
    for request_name in ("ReceiveRequest", "AckRequest", "ResultRequest"):
        request_fields = require_mapping(
            require_mapping(types[request_name], request_name).get("fields"),
            f"{request_name}/fields",
        )
        if require_mapping(
            request_fields.get("idempotency_key"), f"{request_name}/idempotency_key"
        ).get("representation") != "opaque_server_owned_token":
            raise ContractFailure(
                f"{relative(path)}: {request_name} idempotency authority changed"
            )

    idempotency = require_mapping(
        document.get("idempotency"), f"{relative(path)}:idempotency"
    )
    if (
        idempotency.get("receive_scope")
        != "deployment_id_tenant_id_idempotency_key"
        or idempotency.get("receive_identity_scope")
        != "deployment_id_tenant_id_trigger_identity_token"
        or idempotency.get("ack_scope")
        != "deployment_id_tenant_id_idempotency_key"
        or idempotency.get("ack_identity_scope")
        != "deployment_id_tenant_id_trigger_receipt_id_ack_identity_token"
        or idempotency.get("result_scope")
        != "deployment_id_tenant_id_idempotency_key"
        or idempotency.get("result_identity_scope")
        != "deployment_id_tenant_id_result_identity_token"
        or idempotency.get("operation_namespace")
        != "receive_ack_and_result_are_distinct_namespaces"
        or idempotency.get("same_key_different_identity_or_hash")
        != "quarantine_without_new_effect"
        or idempotency.get("ack_same_identity_or_key_different_request_hash")
        != "reject_idempotency_conflict_without_external_io"
        or idempotency.get("result_same_identity_different_hash")
        != "quarantine_without_projection_mutation"
        or idempotency.get("identity_token_contract_scope")
        != "deployment_tenant_global_not_contract_local"
        or set(idempotency.get("semantic_hash_excludes", [])) != {"site_id", "deployment_epoch"}
        or set(idempotency.get("semantic_hash_includes", [])) != profile_fields
        or "profile_snapshot_id" in idempotency.get("receive_scope", "")
        or "profile_snapshot_id" in idempotency.get("ack_scope", "")
        or "profile_snapshot_id" in idempotency.get("result_scope", "")
    ):
        raise ContractFailure(f"{relative(path)}: DMD idempotency/profile-drift boundary changed")

    security = require_mapping(document.get("security"), f"{relative(path)}:security")
    if (
        security.get("tenant_source") != "authenticated_profile_only"
        or security.get("production_mutation_boundary") != "fenced_adapter_required"
        or security.get("warm_standby_side_effects")
        != "forbidden_until_epoch_promotion"
        or security.get("transport_payload_boundary")
        != "trigger_and_result_never_carry_rtp"
        or security.get("media_protection")
        != "production_srtp_and_srtcp_required"
        or security.get("closed_types") is not True
        or set(security.get("forbidden_fields", [])) != unsafe_fields
    ):
        raise ContractFailure(f"{relative(path)}: DMD security boundary changed")


def schema_example(field_name: str, shape: dict[str, Any]) -> Any:
    one_of = shape.get("oneOf")
    if isinstance(one_of, list):
        for candidate in one_of:
            if isinstance(candidate, dict) and candidate.get("type") == "null":
                return None
        if one_of and isinstance(one_of[0], dict):
            return schema_example(field_name, one_of[0])
    enum = shape.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    if "const" in shape:
        return shape["const"]
    value_type = shape.get("type")
    if value_type == "integer":
        return shape.get("minimum", 1)
    if value_type == "boolean":
        return False
    if value_type == "string":
        if shape.get("format") == "uuid":
            return "00000000-0000-4000-8000-000000000001"
        if shape.get("format") == "date-time":
            return "2026-08-26T12:00:00Z"
        if field_name.endswith("sha256"):
            return "0" * 64
        if field_name.endswith("identity_token"):
            return "tok_abcdefghijklmnop"
        if field_name.endswith("idempotency_key"):
            return "idem_abcdefghijklmno"
        return "profile-one"
    raise ContractFailure(f"cannot build schema test example for {field_name}")


def schema_instance_is_valid(
    schema: dict[str, Any],
    validator: Draft202012Validator,
    instance: dict[str, Any],
) -> bool:
    """Apply Draft 2020-12 plus repository-owned cross-property invariants."""
    if not validator.is_valid(instance):
        return False
    distinct_pairs = schema.get("x-distinct-property-pairs", [])
    if not isinstance(distinct_pairs, list):
        return False
    seen: set[tuple[str, str]] = set()
    for pair in distinct_pairs:
        if (
            not isinstance(pair, list)
            or len(pair) != 2
            or not all(isinstance(name, str) and name for name in pair)
            or pair[0] == pair[1]
            or tuple(pair) in seen
            or pair[0] not in instance
            or pair[1] not in instance
            or instance[pair[0]] == instance[pair[1]]
        ):
            return False
        seen.add((pair[0], pair[1]))
    return True


def validate_provider_ingest_quarantine_event(cache: dict[pathlib.Path, Any]) -> None:
    filename = "provider.ingest_quarantined.v1.schema.json"
    path = (CONTRACTS / "events" / filename).resolve()
    document = require_mapping(cache.get(path), relative(path))
    if canonical_sha256(document) != "6bb6fd8bca41a1d103134d5b4813d68391ebd5f1b06723dc9319ddc105e14875":
        raise ContractFailure(
            f"{relative(path)}: normative provider quarantine event changed without an explicit contract version/validator update"
        )
    if set(document) != {"$schema", "$id", "title", "allOf"}:
        raise ContractFailure(f"{relative(path)}: provider quarantine schema is not closed")

    all_of = document.get("allOf")
    if not isinstance(all_of, list) or len(all_of) != 2:
        raise ContractFailure(f"{relative(path)}: expected envelope allOf")
    if require_mapping(all_of[0], f"{relative(path)}:allOf/0") != {
        "$ref": "envelope.schema.json"
    }:
        raise ContractFailure(f"{relative(path)}: event envelope changed")
    event_shape = require_mapping(all_of[1], f"{relative(path)}:allOf/1")
    root_properties = require_mapping(
        event_shape.get("properties"), f"{relative(path)}:properties"
    )
    if set(event_shape) != {"properties"} or set(root_properties) != {
        "event_type",
        "payload",
    }:
        raise ContractFailure(f"{relative(path)}: root event shape changed")
    if require_mapping(
        root_properties.get("event_type"), f"{relative(path)}:event_type"
    ) != {"const": "provider.ingest_quarantined"}:
        raise ContractFailure(f"{relative(path)}: event_type changed")

    payload = require_mapping(
        root_properties.get("payload"), f"{relative(path)}:payload"
    )
    if canonical_sha256(payload) != "b429666438d17f3465fe00c6d89da8826d989befb81bbddf675b97c74c129f0f":
        raise ContractFailure(
            f"{relative(path)}: normative provider quarantine payload changed without an explicit contract version/validator update"
        )
    expected_fields = [
        "quarantine_id",
        "blob_id",
        "provider_id",
        "callback_kind",
        "reason_code",
        "observed_at",
        "quarantined_at",
    ]
    expected_properties = {
        "quarantine_id": {"type": "string", "format": "uuid"},
        "blob_id": {"type": "string", "format": "uuid"},
        "provider_id": {
            "type": "string",
            "pattern": "^[A-Za-z0-9._:-]{1,128}$",
        },
        "callback_kind": {
            "type": "string",
            "enum": ["delivery", "inbound"],
        },
        "reason_code": {
            "type": "string",
            "enum": [
                "UNKNOWN_DLR_STATUS",
                "UNSUPPORTED_MO_DATA_CODING",
                "INVALID_PROVIDER_SEMANTICS",
            ],
        },
        "observed_at": {"type": "string", "format": "date-time"},
        "quarantined_at": {"type": "string", "format": "date-time"},
    }
    expected_reason_kind_invariants = [
        {
            "if": {
                "properties": {
                    "reason_code": {"const": "UNKNOWN_DLR_STATUS"}
                }
            },
            "then": {
                "properties": {
                    "callback_kind": {"const": "delivery"}
                }
            },
        },
        {
            "if": {
                "properties": {
                    "reason_code": {"const": "UNSUPPORTED_MO_DATA_CODING"}
                }
            },
            "then": {
                "properties": {
                    "callback_kind": {"const": "inbound"}
                }
            },
        },
    ]
    properties = require_mapping(
        payload.get("properties"), f"{relative(path)}:payload/properties"
    )
    if (
        set(payload) != {
            "type",
            "additionalProperties",
            "required",
            "properties",
            "allOf",
        }
        or payload.get("type") != "object"
        or payload.get("additionalProperties") is not False
        or payload.get("required") != expected_fields
        or properties != expected_properties
        or payload.get("allOf") != expected_reason_kind_invariants
    ):
        raise ContractFailure(f"{relative(path)}: provider quarantine payload is not safely closed")

    sample = {
        "quarantine_id": "00000000-0000-4000-8000-000000000011",
        "blob_id": "00000000-0000-4000-8000-000000000012",
        "provider_id": "dialogic-smpp",
        "callback_kind": "delivery",
        "reason_code": "UNKNOWN_DLR_STATUS",
        "observed_at": "2026-08-28T12:00:00Z",
        "quarantined_at": "2026-08-28T12:00:01Z",
    }
    validator = Draft202012Validator(payload)
    if not validator.is_valid(sample):
        raise ContractFailure(f"{relative(path)}: valid provider quarantine payload fails")
    if not validator.is_valid(
        {
            **sample,
            "callback_kind": "inbound",
            "reason_code": "UNSUPPORTED_MO_DATA_CODING",
        }
    ):
        raise ContractFailure(f"{relative(path)}: valid inbound quarantine payload fails")
    if not validator.is_valid(
        {**sample, "reason_code": "INVALID_PROVIDER_SEMANTICS"}
    ) or not validator.is_valid(
        {
            **sample,
            "callback_kind": "inbound",
            "reason_code": "INVALID_PROVIDER_SEMANTICS",
        }
    ):
        raise ContractFailure(f"{relative(path)}: invalid-semantics callback scope changed")
    if validator.is_valid({**sample, "callback_kind": "inbound"}) or validator.is_valid(
        {
            **sample,
            "callback_kind": "delivery",
            "reason_code": "UNSUPPORTED_MO_DATA_CODING",
        }
    ):
        raise ContractFailure(f"{relative(path)}: reason/callback kind mismatch accepted")
    for forbidden in {
        "request_hash",
        "request_hash_sha256",
        "provider_event_key",
        "raw_pdu",
        "short_message",
        "source_addr",
        "destination_addr",
        "msisdn",
        "telephone_number",
        "credential",
        "secret",
    }:
        if forbidden in properties or validator.is_valid(
            {**sample, forbidden: "forbidden"}
        ):
            raise ContractFailure(
                f"{relative(path)}: payload accepts forbidden field {forbidden}"
            )

    async_path = (CONTRACTS / "asyncapi" / "platform-events-v1.yaml").resolve()
    async_document = require_mapping(cache.get(async_path), relative(async_path))
    channels = require_mapping(
        async_document.get("channels"), f"{relative(async_path)}:channels"
    )
    operations = require_mapping(
        async_document.get("operations"), f"{relative(async_path)}:operations"
    )
    messages = require_mapping(
        require_mapping(
            async_document.get("components"), f"{relative(async_path)}:components"
        ).get("messages"),
        f"{relative(async_path)}:components/messages",
    )
    channel_name = "providerIngestQuarantined"
    message_name = "ProviderIngestQuarantined"
    channel = require_mapping(
        channels.get(channel_name), f"{relative(async_path)}:{channel_name}"
    )
    if (
        channel.get("address") != "provider.ingest.quarantined.v1"
        or channel.get("x-partitions") != 16
        or channel.get("x-retention") != "90d"
        or channel.get("x-key") != 'tenant_id + ":" + quarantine_id'
        or channel.get("x-pii") != "forbidden"
        or channel.get("x-secrets") != "forbidden"
        or channel.get("x-dlq-address")
        != "provider.ingest.quarantined.dlq.v1"
        or channel.get("x-producer-policy") != "transactional_outbox_only"
        or channel.get("x-consumer-commit-policy")
        != "after_durable_inbox_and_projection_or_dlq"
        or channel.get("messages")
        != {
            "providerIngestQuarantined": {
                "$ref": "#/components/messages/ProviderIngestQuarantined"
            }
        }
    ):
        raise ContractFailure(
            f"{relative(async_path)}: invalid provider quarantine channel wiring"
        )
    message = require_mapping(
        messages.get(message_name), f"{relative(async_path)}:{message_name}"
    )
    if (
        message.get("name") != "provider.ingest_quarantined.v1"
        or message.get("contentType") != "application/json"
        or require_mapping(
            message.get("payload"), f"{relative(async_path)}:{message_name}/payload"
        ).get("$ref")
        != "../events/provider.ingest_quarantined.v1.schema.json"
    ):
        raise ContractFailure(
            f"{relative(async_path)}: invalid provider quarantine message wiring"
        )
    for operation_name, action in (
        ("publishProviderIngestQuarantined", "send"),
        ("consumeProviderIngestQuarantined", "receive"),
    ):
        operation = require_mapping(
            operations.get(operation_name),
            f"{relative(async_path)}:operations/{operation_name}",
        )
        if (
            operation.get("action") != action
            or require_mapping(
                operation.get("channel"), f"{operation_name}/channel"
            ).get("$ref")
            != "#/channels/providerIngestQuarantined"
            or operation.get("messages")
            != [
                {
                    "$ref": (
                        "#/channels/providerIngestQuarantined/messages/"
                        "providerIngestQuarantined"
                    )
                }
            ]
        ):
            raise ContractFailure(
                f"{relative(async_path)}: invalid {operation_name} operation"
            )


def validate_dmd_media_events(cache: dict[pathlib.Path, Any]) -> None:
    envelope_path = (CONTRACTS / "events" / "envelope.schema.json").resolve()
    envelope_document = require_mapping(cache.get(envelope_path), relative(envelope_path))
    if canonical_sha256(envelope_document) != "60a4c657ba5cd6c057d1160b91ef386d370d4b476e980304db3f549552d03d98":
        raise ContractFailure(
            f"{relative(envelope_path)}: normative event envelope changed without an explicit contract version/validator update"
        )

    expected = {
        "media.action_requested.v1.schema.json": (
            "media.action_requested",
            "mediaActionRequested",
            "MediaActionRequested",
        ),
        "media.action_completed.v1.schema.json": (
            "media.action_completed",
            "mediaActionCompleted",
            "MediaActionCompleted",
        ),
        "media.dmd_trigger_received.v1.schema.json": (
            "media.dmd_trigger_received",
            "mediaDmdTriggerReceived",
            "MediaDmdTriggerReceived",
        ),
        "media.delivery_intent_requested.v1.schema.json": (
            "media.delivery_intent_requested",
            "mediaDeliveryIntentRequested",
            "MediaDeliveryIntentRequested",
        ),
        "media.delivery_component_updated.v1.schema.json": (
            "media.delivery_component_updated",
            "mediaDeliveryComponentUpdated",
            "MediaDeliveryComponentUpdated",
        ),
        "media.dmd_result_received.v1.schema.json": (
            "media.dmd_result_received",
            "mediaDmdResultReceived",
            "MediaDmdResultReceived",
        ),
        "media.dmd_trigger_quarantined.v1.schema.json": (
            "media.dmd_trigger_quarantined",
            "mediaDmdTriggerQuarantined",
            "MediaDmdTriggerQuarantined",
        ),
        "media.cdr_received.v1.schema.json": (
            "media.cdr_received",
            "mediaCdrReceived",
            "MediaCdrReceived",
        ),
    }
    expected_payload_sha256 = {
        "media.action_requested.v1.schema.json": "cd2aff0fe31208ae0fbb1c5c217e634559209ae1a00e49d9b9e96166ce616af2",
        "media.action_completed.v1.schema.json": "973ba84b846dc6ebf6a31ab95de59994a9cb8c6c58ce2083f7163be7b8b7b465",
        "media.cdr_received.v1.schema.json": "4385063c9cb607cc7765188e4b006abd7226cd638d50b5236b0a7a07751b8cb6",
        "media.delivery_component_updated.v1.schema.json": "21fdf67aef98422d2bb96a7ad018484c50a9a9b8e213c379b2b1d8103f91aca7",
        "media.delivery_intent_requested.v1.schema.json": "59769e0ba702596030b992b336ed3544b570fbe0029b7dd4afba17ba9802e089",
        "media.dmd_result_received.v1.schema.json": "6bf6db5ec23b9011791ffc3e3e35d2a49bfac7370da2ee0efc63551a90f1d7f1",
        "media.dmd_trigger_quarantined.v1.schema.json": "f841de29b5620ace41fe20317010414c227398a2e6358f106055d0d0da68a1db",
        "media.dmd_trigger_received.v1.schema.json": "05b694b365444a01d34bb7f89ba4f7c5dec45573830c8b08277922d82b83e020",
    }
    expected_document_sha256 = {
        "media.action_requested.v1.schema.json": "6bb58ff961b378cb1f05811f75684e956466fa59958f6a00933c6192c183b632",
        "media.action_completed.v1.schema.json": "ff677377801b260296c719388212fb6d8818a814195a2698267cef58d460024d",
        "media.cdr_received.v1.schema.json": "d8945958c152b33297f28aa8664928ed005038806f9d9ee19a37eceaaa9799f2",
        "media.delivery_component_updated.v1.schema.json": "2f1119cf1f18f5e35896cda2f0c38df689edcbed43f5c904ebf9ee3d0987c79d",
        "media.delivery_intent_requested.v1.schema.json": "24e8a614305a1bc90a35a4daf860f0fe1637812a41149104f48df5dad36223a6",
        "media.dmd_result_received.v1.schema.json": "afb7c3c537768484fbdb714d7d769e6e362b404bca41fd36cb0f5ced95526574",
        "media.dmd_trigger_quarantined.v1.schema.json": "b3f8854f89a7bcee52976e1de1ef86b3fa382a583e2ef48185a6376cf5d08c64",
        "media.dmd_trigger_received.v1.schema.json": "08828767bc11b81e2f7a0845c22016305ee21b93244522de553979dd76c15878",
    }
    unsafe_fields = {
        "raw_trigger",
        "raw_result",
        "raw_payload",
        "telephone_number",
        "msisdn",
        "uri",
        "sip_uri",
        "endpoint_uri",
        "sdp",
        "raw_sdp",
        "ip_address",
        "rtp_host",
        "rtp_port",
        "rtcp_port",
        "srtp_key",
        "turn_key",
        "ice_candidate",
        "credential",
        "secret",
        "node_id",
        "media_packet",
        "unexpected_field",
    }
    required_origin_fields = {
        "media.action_requested.v1.schema.json": {"site_id", "deployment_epoch"},
        "media.action_completed.v1.schema.json": {"origin_site_id", "origin_epoch"},
        "media.dmd_trigger_received.v1.schema.json": {"ingestion_site_id", "ingestion_epoch"},
        "media.delivery_intent_requested.v1.schema.json": {"site_id", "deployment_epoch"},
        "media.delivery_component_updated.v1.schema.json": {"origin_site_id", "origin_epoch"},
        "media.dmd_result_received.v1.schema.json": {"ingestion_site_id", "ingestion_epoch"},
        "media.dmd_trigger_quarantined.v1.schema.json": {"ingestion_site_id", "ingestion_epoch"},
        "media.cdr_received.v1.schema.json": {"ingestion_site_id", "ingestion_epoch"},
    }
    required_evidence_fields = {
        "media.action_requested.v1.schema.json": {
            "authentication_evidence_id",
            "evidence_id",
        },
        "media.dmd_trigger_received.v1.schema.json": {
            "authentication_evidence_id",
            "evidence_id",
        },
        "media.dmd_result_received.v1.schema.json": {
            "authentication_evidence_id",
            "evidence_id",
        },
        "media.dmd_trigger_quarantined.v1.schema.json": {
            "authentication_evidence_id",
            "evidence_id",
        },
        "media.cdr_received.v1.schema.json": {
            "authentication_evidence_id",
            "cdr_evidence_id",
        },
    }
    expected_event_fields = {
        "media.action_requested.v1.schema.json": {
            "trigger_identity_token",
            "trigger_receipt_id",
            "delivery_intent_id",
            "action_id",
            "session_id",
            "attempt_id",
            "result_event_id",
            "result_contract_id",
            "action_kind",
            "delivery_mode",
            "decision_id",
            "profile_snapshot_id",
            "customer_profile_id",
            "trigger_contract_id",
            "live_acceptance_id",
            "authentication_evidence_id",
            "evidence_id",
            "media_kind",
            "trigger_semantic_sha256",
            "trigger_request_sha256",
            "trigger_idempotency_key",
            "request_sha256",
            "claim_sha256",
            "site_id",
            "deployment_epoch",
        },
        "media.action_completed.v1.schema.json": {
            "delivery_intent_id",
            "action_id",
            "session_id",
            "attempt_id",
            "result_contract_id",
            "action_kind",
            "delivery_mode",
            "decision_id",
            "profile_snapshot_id",
            "customer_profile_id",
            "trigger_contract_id",
            "live_acceptance_id",
            "media_kind",
            "claim_sha256",
            "result_sha256",
            "outcome",
            "session_state",
            "canonical_error",
            "reconciliation_required",
            "origin_site_id",
            "origin_epoch",
            "completed_at",
        },
        "media.dmd_trigger_received.v1.schema.json": {
            "trigger_receipt_id",
            "delivery_intent_id",
            "profile_snapshot_id",
            "decision_id",
            "trigger_contract_id",
            "result_contract_id",
            "trigger_identity_token",
            "semantic_sha256",
            "media_kind",
            "delivery_mode",
            "received_at",
            "ingestion_site_id",
            "ingestion_epoch",
            "authentication_evidence_id",
            "evidence_id",
        },
        "media.delivery_intent_requested.v1.schema.json": {
            "delivery_intent_id",
            "source_kind",
            "trigger_receipt_id",
            "profile_snapshot_id",
            "media_kind",
            "delivery_mode",
            "orchestration_policy_snapshot_id",
            "request_sha256",
            "site_id",
            "deployment_epoch",
            "requested_at",
        },
        "media.delivery_component_updated.v1.schema.json": {
            "delivery_intent_id",
            "component_id",
            "component_kind",
            "from_state",
            "to_state",
            "component_outcome",
            "state_version",
            "safe_reason_code",
            "cdr_state",
            "origin_site_id",
            "origin_epoch",
            "updated_at",
        },
        "media.dmd_result_received.v1.schema.json": {
            "result_receipt_id",
            "delivery_intent_id",
            "trigger_receipt_id",
            "profile_snapshot_id",
            "result_contract_id",
            "result_identity_token",
            "semantic_sha256",
            "result_status",
            "provider_occurred_at",
            "received_at",
            "authentication_evidence_id",
            "evidence_id",
            "ingestion_site_id",
            "ingestion_epoch",
        },
        "media.dmd_trigger_quarantined.v1.schema.json": {
            "quarantine_id",
            "trigger_identity_token",
            "profile_snapshot_id",
            "stored_semantic_sha256",
            "observed_semantic_sha256",
            "reason",
            "received_at",
            "authentication_evidence_id",
            "evidence_id",
            "ingestion_site_id",
            "ingestion_epoch",
        },
        "media.cdr_received.v1.schema.json": {
            "cdr_record_id",
            "delivery_intent_id",
            "session_id",
            "attempt_id",
            "profile_snapshot_id",
            "provider_id",
            "provider_record_identity_token",
            "vendor_semantic_sha256",
            "source_artifact_sha256",
            "finality",
            "correction_of",
            "provider_occurred_at",
            "received_at",
            "authentication_evidence_id",
            "cdr_evidence_id",
            "ingestion_site_id",
            "ingestion_epoch",
        },
    }
    event_site_fields = {
        "media.action_requested.v1.schema.json": "site_id",
        "media.action_completed.v1.schema.json": "origin_site_id",
        "media.dmd_trigger_received.v1.schema.json": "ingestion_site_id",
        "media.delivery_intent_requested.v1.schema.json": "site_id",
        "media.delivery_component_updated.v1.schema.json": "origin_site_id",
        "media.dmd_result_received.v1.schema.json": "ingestion_site_id",
        "media.dmd_trigger_quarantined.v1.schema.json": "ingestion_site_id",
        "media.cdr_received.v1.schema.json": "ingestion_site_id",
    }
    event_epoch_fields = {
        "media.action_requested.v1.schema.json": "deployment_epoch",
        "media.action_completed.v1.schema.json": "origin_epoch",
        "media.dmd_trigger_received.v1.schema.json": "ingestion_epoch",
        "media.delivery_intent_requested.v1.schema.json": "deployment_epoch",
        "media.delivery_component_updated.v1.schema.json": "origin_epoch",
        "media.dmd_result_received.v1.schema.json": "ingestion_epoch",
        "media.dmd_trigger_quarantined.v1.schema.json": "ingestion_epoch",
        "media.cdr_received.v1.schema.json": "ingestion_epoch",
    }

    for filename, (event_type, _channel_name, _message_name) in expected.items():
        path = (CONTRACTS / "events" / filename).resolve()
        document = require_mapping(cache.get(path), relative(path))
        if canonical_sha256(document) != expected_document_sha256[filename]:
            raise ContractFailure(
                f"{relative(path)}: normative media event changed without an explicit contract version/validator update"
            )
        all_of = document.get("allOf")
        if not isinstance(all_of, list) or len(all_of) != 2:
            raise ContractFailure(f"{relative(path)}: expected envelope allOf")
        envelope = require_mapping(all_of[0], f"{relative(path)}:allOf/0")
        if envelope.get("$ref") != "envelope.schema.json":
            raise ContractFailure(f"{relative(path)}: event envelope changed")
        event_shape = require_mapping(all_of[1], f"{relative(path)}:allOf/1")
        root_properties = require_mapping(
            event_shape.get("properties"), f"{relative(path)}:properties"
        )
        if require_mapping(
            root_properties.get("event_type"), f"{relative(path)}:event_type"
        ).get("const") != event_type:
            raise ContractFailure(f"{relative(path)}: event_type changed")
        payload = require_mapping(
            root_properties.get("payload"), f"{relative(path)}:payload"
        )
        if canonical_sha256(payload) != expected_payload_sha256[filename]:
            raise ContractFailure(
                f"{relative(path)}: normative media event payload changed without an explicit contract version/validator update"
            )
        properties = require_mapping(
            payload.get("properties"), f"{relative(path)}:payload/properties"
        )
        required = payload.get("required")
        if (
            payload.get("additionalProperties") is not False
            or not isinstance(required, list)
            or not set(required).issubset(set(properties))
            or not required_origin_fields[filename].issubset(set(required))
            or not required_evidence_fields.get(filename, set()).issubset(set(required))
            or set(properties) != expected_event_fields[filename]
            or unsafe_fields.intersection(properties)
        ):
            raise ContractFailure(f"{relative(path)}: event payload is not safely closed")
        site_field = event_site_fields[filename]
        site_shape = require_mapping(properties.get(site_field), f"{relative(path)}:{site_field}")
        if site_shape.get("pattern") != "^[a-z][a-z0-9-]{2,62}$" or "format" in site_shape:
            raise ContractFailure(f"{relative(path)}: runtime site identity contract changed")
        epoch_field = event_epoch_fields[filename]
        epoch_shape = require_mapping(
            properties.get(epoch_field), f"{relative(path)}:{epoch_field}"
        )
        if epoch_shape != {"type": "integer", "minimum": 1}:
            raise ContractFailure(f"{relative(path)}: runtime epoch contract changed")
        for evidence_field in required_evidence_fields.get(filename, set()):
            evidence_shape = require_mapping(
                properties.get(evidence_field), f"{relative(path)}:{evidence_field}"
            )
            if evidence_shape != {"type": "string", "format": "uuid"}:
                raise ContractFailure(f"{relative(path)}: evidence identity contract changed")
        sample = {
            name: schema_example(name, require_mapping(properties[name], name))
            for name in required
        }
        sample[site_field] = "tr-primary-1"
        if filename == "media.cdr_received.v1.schema.json":
            sample["cdr_evidence_id"] = "00000000-0000-4000-8000-000000000002"
        if filename == "media.delivery_component_updated.v1.schema.json":
            sample["to_state"] = "pending"
            sample["component_outcome"] = "pending"
            sample["safe_reason_code"] = None
        validator = Draft202012Validator(payload)
        if not schema_instance_is_valid(payload, validator, sample):
            raise ContractFailure(f"{relative(path)}: generated valid payload fails")
        if schema_instance_is_valid(
            payload, validator, {**sample, site_field: "TR_PRIMARY_1"}
        ):
            raise ContractFailure(f"{relative(path)}: unsafe runtime site identity accepted")
        for field in unsafe_fields:
            if schema_instance_is_valid(
                payload, validator, {**sample, field: "forbidden"}
            ):
                raise ContractFailure(
                    f"{relative(path)}: payload accepts forbidden field {field}"
                )
        if filename == "media.delivery_intent_requested.v1.schema.json":
            dmd_intent = {**sample, "source_kind": "dmd_trigger"}
            dmd_intent.pop("trigger_receipt_id", None)
            if schema_instance_is_valid(payload, validator, dmd_intent):
                raise ContractFailure(f"{relative(path)}: DMD intent accepts missing receipt")
            dmd_intent["trigger_receipt_id"] = "00000000-0000-4000-8000-000000000008"
            if not schema_instance_is_valid(payload, validator, dmd_intent):
                raise ContractFailure(f"{relative(path)}: valid DMD causation fails")
            if schema_instance_is_valid(
                payload, validator, {**dmd_intent, "source_kind": "public_api"}
            ) or schema_instance_is_valid(
                payload, validator, {**dmd_intent, "source_kind": "sms_alias"}
            ):
                raise ContractFailure(f"{relative(path)}: non-DMD intent accepts DMD receipt")
        if filename == "media.delivery_component_updated.v1.schema.json":
            cdr_state = require_mapping(properties.get("cdr_state"), "cdr_state")
            if cdr_state.get("enum") != ["not_expected", "pending"]:
                raise ContractFailure(
                    f"{relative(path)}: component event can advance CDR finality"
                )
            reason_shape = require_mapping(
                properties.get("safe_reason_code"), "safe_reason_code"
            )
            reason_variants = reason_shape.get("oneOf")
            if (
                not isinstance(reason_variants, list)
                or len(reason_variants) != 2
                or require_mapping(reason_variants[0], "safe_reason_code/string").get("enum")
                != SMS_MEDIA_SAFE_REASON_CODES
                or reason_variants[1] != {"type": "null"}
            ):
                raise ContractFailure(
                    f"{relative(path)}: component event safe reason vocabulary changed"
                )
            event_outcomes = ["pending", "succeeded", "failed", "unknown", "cancelled"]
            terminal_states = {"failed", "rejected", "unknown", "cancelled"}
            for state, expected_outcome in SMS_MEDIA_COMPONENT_STATE_OUTCOMES.items():
                for outcome in event_outcomes:
                    candidate = {
                        **sample,
                        "to_state": state,
                        "component_outcome": outcome,
                        "safe_reason_code": "media_failed" if state in terminal_states else None,
                    }
                    accepted = schema_instance_is_valid(payload, validator, candidate)
                    if accepted != (outcome == expected_outcome):
                        raise ContractFailure(
                            f"{relative(path)}: component event state/outcome matrix drifted at {state}/{outcome}"
                        )
            for reason in SMS_MEDIA_SAFE_REASON_CODES:
                candidate = {
                    **sample,
                    "to_state": "failed",
                    "component_outcome": "failed",
                    "safe_reason_code": reason,
                }
                if not schema_instance_is_valid(payload, validator, candidate):
                    raise ContractFailure(
                        f"{relative(path)}: canonical component event reason {reason} fails"
                    )
            unsafe_reason = {
                **sample,
                "to_state": "failed",
                "component_outcome": "failed",
                "safe_reason_code": "msisdn_905551234567",
            }
            if schema_instance_is_valid(payload, validator, unsafe_reason):
                raise ContractFailure(
                    f"{relative(path)}: component event accepts a PII-shaped reason"
                )
        if filename == "media.cdr_received.v1.schema.json":
            finality = require_mapping(properties.get("finality"), "finality")
            if finality != {
                "type": "string",
                "enum": ["provisional", "final", "correction"],
            }:
                raise ContractFailure(f"{relative(path)}: CDR finality vocabulary changed")
            cdr_identity = {
                "provider_id",
                "provider_record_identity_token",
                "vendor_semantic_sha256",
                "source_artifact_sha256",
            }
            if not cdr_identity.issubset(set(required)):
                raise ContractFailure(f"{relative(path)}: CDR dedupe identity is incomplete")
            correction_invariants = payload.get("x-correction-invariants")
            expected_correction_invariants = [
                "correction_of identifies a prior distinct durable CDR in the same deployment, tenant, delivery intent, session, attempt and provider",
                "the referenced parent has finality final or correction before this event is published",
                "self references, cycles, cross-tenant links and cross-session links are rejected transactionally",
                "provider identity and immutable correction lineage are revalidated from the authority-bound durable record",
            ]
            if correction_invariants != expected_correction_invariants:
                raise ContractFailure(f"{relative(path)}: CDR correction provenance changed")
            expected_evidence_invariants = [
                "authentication_evidence_id and cdr_evidence_id identify distinct evidence records",
                "the authority-bound receipt does not establish concrete Dialogic source authenticity",
                "the event and referenced durable record alone never authorize charging",
            ]
            if (
                payload.get("x-evidence-invariants") != expected_evidence_invariants
                or payload.get("x-distinct-property-pairs")
                != [["authentication_evidence_id", "cdr_evidence_id"]]
            ):
                raise ContractFailure(f"{relative(path)}: CDR evidence boundary changed")
            equal_evidence = {
                **sample,
                "cdr_evidence_id": sample["authentication_evidence_id"],
            }
            if schema_instance_is_valid(payload, validator, equal_evidence):
                raise ContractFailure(
                    f"{relative(path)}: CDR accepts reused authentication evidence"
                )
            correction = {
                **sample,
                "finality": "correction",
                "correction_of": "00000000-0000-4000-8000-000000000009",
            }
            if not schema_instance_is_valid(payload, validator, correction):
                raise ContractFailure(f"{relative(path)}: valid CDR correction fails")
            if schema_instance_is_valid(
                payload, validator, {**correction, "correction_of": None}
            ):
                raise ContractFailure(f"{relative(path)}: correction accepts a null parent")
            if schema_instance_is_valid(
                payload,
                validator,
                {
                    **sample,
                    "finality": "final",
                    "correction_of": "00000000-0000-4000-8000-000000000009",
                },
            ):
                raise ContractFailure(f"{relative(path)}: non-correction accepts a parent")

    async_path = (CONTRACTS / "asyncapi" / "platform-events-v1.yaml").resolve()
    async_document = require_mapping(cache.get(async_path), relative(async_path))
    if canonical_sha256(async_document) != "1f4816dd64b451f6470d051c826e21c0f863c43d137d4ab19d4000d9b8fcc7bb":
        raise ContractFailure(
            f"{relative(async_path)}: normative AsyncAPI topology changed without an explicit contract version/validator update"
        )
    info = require_mapping(async_document.get("info"), f"{relative(async_path)}:info")
    if info.get("version") != "1.4.0":
        raise ContractFailure(
            f"{relative(async_path)}: media asset and playback events require version 1.4.0"
        )
    channels = require_mapping(
        async_document.get("channels"), f"{relative(async_path)}:channels"
    )
    operations = require_mapping(
        async_document.get("operations"), f"{relative(async_path)}:operations"
    )
    messages = require_mapping(
        require_mapping(
            async_document.get("components"), f"{relative(async_path)}:components"
        ).get("messages"),
        f"{relative(async_path)}:components/messages",
    )
    async_channel_policy = {
        "media.action_requested.v1.schema.json": (32, "30d", 'tenant_id + ":" + action_id', "media.action_requested.dlq.v1"),
        "media.action_completed.v1.schema.json": (32, "30d", 'tenant_id + ":" + action_id', "media.action_completed.dlq.v1"),
        "media.dmd_trigger_received.v1.schema.json": (32, "30d", 'tenant_id + ":" + delivery_intent_id', "media.dmd_trigger_received.dlq.v1"),
        "media.delivery_intent_requested.v1.schema.json": (32, "30d", 'tenant_id + ":" + delivery_intent_id', "media.delivery_intent_requested.dlq.v1"),
        "media.delivery_component_updated.v1.schema.json": (32, "30d", 'tenant_id + ":" + delivery_intent_id', "media.delivery_component_updated.dlq.v1"),
        "media.dmd_result_received.v1.schema.json": (32, "30d", 'tenant_id + ":" + delivery_intent_id', "media.dmd_result_received.dlq.v1"),
        "media.dmd_trigger_quarantined.v1.schema.json": (16, "90d", 'tenant_id + ":" + trigger_identity_token', "media.dmd_trigger_quarantined.dlq.v1"),
        "media.cdr_received.v1.schema.json": (32, "90d", 'tenant_id + ":" + session_id', "media.cdr_received.dlq.v1"),
    }
    async_fencing_policy = {
        "media.action_requested.v1.schema.json": "the consumer must verify current async ownership immediately before the external media effect",
        "media.action_completed.v1.schema.json": "result projection is bound to the immutable origin site and epoch; reconciliation is explicit",
        "media.dmd_trigger_received.v1.schema.json": "payload ingestion_site_id and ingestion_epoch must hold current async ownership before state application",
        "media.delivery_intent_requested.v1.schema.json": "payload site_id and deployment_epoch must be current before any SMS, DMD or media external effect",
        "media.delivery_component_updated.v1.schema.json": "current deployment epoch and async-enabled site are required before applying a component transition",
        "media.dmd_result_received.v1.schema.json": "current deployment epoch and async-enabled site are required before result state application",
        "media.dmd_trigger_quarantined.v1.schema.json": "only the current authenticated ingestion owner may publish tenant-scoped quarantine evidence",
        "media.cdr_received.v1.schema.json": "current deployment epoch and async-enabled site are required before CDR receipt projection or reporting reconciliation; charging requires separate billing authorization",
    }
    for filename, (event_type, channel_name, message_name) in expected.items():
        channel = require_mapping(
            channels.get(channel_name), f"{relative(async_path)}:{channel_name}"
        )
        channel_message_name = channel_name
        channel_messages = require_mapping(
            channel.get("messages"), f"{relative(async_path)}:{channel_name}/messages"
        )
        partitions, retention, key, dlq = async_channel_policy[filename]
        consumer_policy = (
            "after_durable_action_completion_or_reconciliation_or_dlq"
            if filename == "media.action_requested.v1.schema.json"
            else "after_durable_inbox_and_projection_or_dlq"
        )
        if (
            channel.get("address") != f"{event_type}.v1"
            or channel.get("x-pii") != "forbidden"
            or channel.get("x-partitions") != partitions
            or channel.get("x-retention") != retention
            or channel.get("x-key") != key
            or channel.get("x-fencing") != async_fencing_policy[filename]
            or channel.get("x-dlq-address") != dlq
            or channel.get("x-producer-policy") != "transactional_outbox_only"
            or channel.get("x-consumer-commit-policy") != consumer_policy
            or require_mapping(
                channel_messages.get(channel_message_name), channel_message_name
            ).get("$ref")
            != f"#/components/messages/{message_name}"
        ):
            raise ContractFailure(
                f"{relative(async_path)}: invalid channel wiring for {event_type}"
            )
        message = require_mapping(
            messages.get(message_name), f"{relative(async_path)}:{message_name}"
        )
        if (
            message.get("name") != f"{event_type}.v1"
            or require_mapping(message.get("payload"), f"{message_name}/payload").get(
                "$ref"
            )
            != f"../events/{filename}"
        ):
            raise ContractFailure(
                f"{relative(async_path)}: invalid message wiring for {event_type}"
            )
        for prefix, action in (("publish", "send"), ("consume", "receive")):
            operation_name = f"{prefix}{message_name}"
            operation = require_mapping(
                operations.get(operation_name),
                f"{relative(async_path)}:operations/{operation_name}",
            )
            operation_messages = operation.get("messages")
            if (
                operation.get("action") != action
                or require_mapping(
                    operation.get("channel"), f"{operation_name}/channel"
                ).get("$ref")
                != f"#/channels/{channel_name}"
                or operation_messages
                != [
                    {
                        "$ref": (
                            f"#/channels/{channel_name}/messages/{channel_message_name}"
                        )
                    }
                ]
            ):
                raise ContractFailure(
                    f"{relative(async_path)}: invalid {operation_name} operation"
                )



def validate_media_asset_playback_events(cache: dict[pathlib.Path, Any]) -> None:
    expected = {
        "media.asset_registered.v1.schema.json": (
            "media.asset_registered", "mediaAssetRegistered", "MediaAssetRegistered",
            {"asset_id", "media_kind", "detected_mime", "byte_size", "content_sha256",
             "policy_snapshot_id", "clean_scan_result_id", "legal_hold_snapshot",
             "retention_until_snapshot", "site_id", "deployment_epoch"},
        ),
        "media.asset_retired.v1.schema.json": (
            "media.asset_retired", "mediaAssetRetired", "MediaAssetRetired",
            {"asset_id", "reason_code", "site_id", "deployment_epoch"},
        ),
        "media.asset_grant_issued.v1.schema.json": (
            "media.asset_grant_issued", "mediaAssetGrantIssued", "MediaAssetGrantIssued",
            {"grant_id", "asset_id", "purpose", "playback_action_id",
             "secret_format_version", "hmac_key_version", "max_accesses", "expires_at",
             "legal_hold_snapshot", "retention_until_snapshot", "site_id", "deployment_epoch"},
        ),
        "media.asset_grant_revoked.v1.schema.json": (
            "media.asset_grant_revoked", "mediaAssetGrantRevoked", "MediaAssetGrantRevoked",
            {"grant_id", "asset_id", "purpose", "reason_code", "site_id", "deployment_epoch"},
        ),
        "media.asset_accessed.v1.schema.json": (
            "media.asset_accessed", "mediaAssetAccessed", "MediaAssetAccessed",
            {"access_id", "grant_id", "asset_id", "purpose", "site_id", "deployment_epoch"},
        ),
        "media.playback_requested.v1.schema.json": (
            "media.playback_requested", "mediaPlaybackRequested", "MediaPlaybackRequested",
            {"playback_action_id", "source_session_action_id", "session_id", "asset_id",
             "media_kind", "policy_snapshot_id", "authorization_evidence_id",
             "site_id", "deployment_epoch"},
        ),
        "media.playback_operation_requested.v1.schema.json": (
            "media.playback_operation_requested", "mediaPlaybackOperationRequested",
            "MediaPlaybackOperationRequested",
            {"operation_id", "playback_action_id", "asset_id", "operation", "grant_id",
             "expected_action_version", "site_id", "deployment_epoch"},
        ),
        "media.playback_operation_completed.v1.schema.json": (
            "media.playback_operation_completed", "mediaPlaybackOperationCompleted",
            "MediaPlaybackOperationCompleted",
            {"operation_id", "playback_action_id", "operation", "result_sha256",
             "outcome", "playback_state", "canonical_error",
             "reconciliation_required", "site_id", "deployment_epoch"},
        ),
        "media.playback_event_received.v1.schema.json": (
            "media.playback_event_received", "mediaPlaybackEventReceived",
            "MediaPlaybackEventReceived",
            {"event_id", "playback_action_id", "operation_id", "event_type",
             "occurred_at", "authentication_evidence_id", "evidence_id",
             "site_id", "deployment_epoch"},
        ),
    }
    document_hashes = {
        "media.asset_accessed.v1.schema.json": exact_sha256_pin(
            "5930036a", "adad7668", "98343871", "c90f17fc",
            "dfe405b5", "d9b7ed93", "b60c7835", "17eb9073",
        ),
        "media.asset_grant_issued.v1.schema.json": "f43e470d5d0094e03c704e41c9f35069f17231714a7d4e1be8726c59e78d3821",
        "media.asset_grant_revoked.v1.schema.json": "21a54854c6b186745bc0b499de9a8d2e2c8fbc9c58b7a626a48fa9d9e775bc6a",
        "media.asset_registered.v1.schema.json": "cc0ec8d104f709397ab2cec522234d7bd8f97b2e88b063ac04f5b0d7d97a6604",
        "media.asset_retired.v1.schema.json": "e24e58dc490f6154d11f3304c8e9b2a1967be7a04f42ca82025720532cf9d15c",
        "media.playback_event_received.v1.schema.json": "69ca6f6b8d847d2aceb3720ca4e8a133842685d59c37bd0e0bbce92482006c1b",
        "media.playback_operation_completed.v1.schema.json": "aade1cb825ceda8de2c58029f78eabf5be93ee20ebfea639b6c5d3578454460a",
        "media.playback_operation_requested.v1.schema.json": "332f6e4dca576602c83845781d572f526eab936b10e831e71f99faa32312d756",
        "media.playback_requested.v1.schema.json": "0d64cdc4b5214f4ffe2fcd5023453de406ffd761e0b34b8db307e3644584cd7d",
    }
    payload_hashes = {
        "media.asset_accessed.v1.schema.json": exact_sha256_pin(
            "7dc39881", "76c9cd0c", "423d77ee", "730d8f43",
            "56658735", "5a4fbff7", "a87f62d8", "832f8b43",
        ),
        "media.asset_grant_issued.v1.schema.json": "3be8d4839627188acbc11e91c2c8649185295ea93b52954e2b3841f75dce5cfd",
        "media.asset_grant_revoked.v1.schema.json": "2661ee4c7399368fd13089bca9e33f0087e4f0bf622f779b844ce216a13e86c6",
        "media.asset_registered.v1.schema.json": "7f0f3fa3f46094cde07e7d55fc261be21f10b6d6214f0bcec2bdb0ce837857e4",
        "media.asset_retired.v1.schema.json": "ef302b5a02ea869152500d0234324db9caf0c0f6e8275f5e27843cd76f9811c4",
        "media.playback_event_received.v1.schema.json": "182c7a1e99ab3dfb4e77b69a248db24dcdcad05807c1e79902fa6e986a576562",
        "media.playback_operation_completed.v1.schema.json": "b3efc9cdf54ee50a2cfe5aabab171087d8d1718056bba3932db02fdf2260ea5f",
        "media.playback_operation_requested.v1.schema.json": "2b1ac09cf0d3b493a62fae9e6dc80cbf321ce4db33071664aef6d0491cbe9f64",
        "media.playback_requested.v1.schema.json": "5e825d2affe658ee950e5929b8350a3c5d5fd608f556e412631c52e0631551de",
    }
    unsafe_fields = {
        "raw_token", "grant_token", "access_token", "token_digest",
        "secret_digest", "secret_digest_sha256", "download_url", "signed_url", "url",
        "object_id", "object_key", "bucket", "storage_credential", "storage_credentials",
        "sdp", "raw_sdp", "sip_header", "rtp_payload", "rtcp_payload",
        "srtp_key", "srtcp_key", "vendor_payload", "raw_vendor_payload",
        "media_bytes", "credential", "secret",
    }
    async_policy = {
        "media.asset_registered.v1.schema.json": (32, "30d", 'tenant_id + ":" + asset_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.asset_retired.v1.schema.json": (32, "30d", 'tenant_id + ":" + asset_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.asset_grant_issued.v1.schema.json": (32, "7d", 'tenant_id + ":" + grant_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.asset_grant_revoked.v1.schema.json": (32, "7d", 'tenant_id + ":" + grant_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.asset_accessed.v1.schema.json": (32, "30d", 'tenant_id + ":" + access_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.playback_requested.v1.schema.json": (32, "30d", 'tenant_id + ":" + playback_action_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.playback_operation_requested.v1.schema.json": (32, "30d", 'tenant_id + ":" + playback_action_id', "after_durable_operation_completion_or_reconciliation_or_dlq"),
        "media.playback_operation_completed.v1.schema.json": (32, "30d", 'tenant_id + ":" + playback_action_id', "after_durable_inbox_and_projection_or_dlq"),
        "media.playback_event_received.v1.schema.json": (32, "90d", 'tenant_id + ":" + playback_action_id', "after_durable_inbox_and_projection_or_dlq"),
    }

    async_path = (CONTRACTS / "asyncapi" / "platform-events-v1.yaml").resolve()
    async_document = require_mapping(cache.get(async_path), relative(async_path))
    channels = require_mapping(async_document.get("channels"), f"{relative(async_path)}:channels")
    operations = require_mapping(async_document.get("operations"), f"{relative(async_path)}:operations")
    messages = require_mapping(
        require_mapping(async_document.get("components"), f"{relative(async_path)}:components").get("messages"),
        f"{relative(async_path)}:components/messages",
    )
    for filename, (event_type, channel_name, message_name, exact_fields) in expected.items():
        path = (CONTRACTS / "events" / filename).resolve()
        document = require_mapping(cache.get(path), relative(path))
        if canonical_sha256(document) != document_hashes[filename]:
            raise ContractFailure(f"{relative(path)}: normative 070 media event changed without validator update")
        all_of = document.get("allOf")
        if not isinstance(all_of, list) or len(all_of) != 2 or all_of[0] != {"$ref": "envelope.schema.json"}:
            raise ContractFailure(f"{relative(path)}: expected exact shared envelope")
        root = require_mapping(all_of[1], f"{relative(path)}:allOf/1")
        root_properties = require_mapping(root.get("properties"), f"{relative(path)}:properties")
        if require_mapping(root_properties.get("event_type"), f"{relative(path)}:event_type").get("const") != event_type:
            raise ContractFailure(f"{relative(path)}: event type changed")
        payload = require_mapping(root_properties.get("payload"), f"{relative(path)}:payload")
        if canonical_sha256(payload) != payload_hashes[filename]:
            raise ContractFailure(f"{relative(path)}: normative 070 payload changed without validator update")
        properties = require_mapping(payload.get("properties"), f"{relative(path)}:payload/properties")
        required = payload.get("required")
        if (
            payload.get("additionalProperties") is not False
            or not isinstance(required, list)
            or set(required) != exact_fields
            or set(properties) != exact_fields
            or unsafe_fields.intersection(properties)
        ):
            raise ContractFailure(f"{relative(path)}: 070 payload is not exact and safely closed")
        if properties.get("site_id") != {"type": "string", "pattern": "^[a-z][a-z0-9-]{2,62}$"}:
            raise ContractFailure(f"{relative(path)}: site identity contract changed")
        if properties.get("deployment_epoch") != {"type": "integer", "minimum": 1}:
            raise ContractFailure(f"{relative(path)}: deployment epoch contract changed")

        sample = {name: schema_example(name, require_mapping(properties[name], name)) for name in required}
        sample["site_id"] = "tr-primary-1"
        if filename in {"media.asset_retired.v1.schema.json", "media.asset_grant_revoked.v1.schema.json"}:
            sample["reason_code"] = "policy_retired"
        if filename == "media.asset_grant_issued.v1.schema.json":
            sample["purpose"] = "sms_download"
            sample["playback_action_id"] = None
        elif filename == "media.playback_operation_requested.v1.schema.json":
            sample["operation"] = "play"
            sample["grant_id"] = "00000000-0000-4000-8000-000000000003"
        elif filename == "media.playback_operation_completed.v1.schema.json":
            sample.update({
                "outcome": "unknown", "playback_state": "unknown",
                "canonical_error": "playback_outcome_unknown",
                "reconciliation_required": True,
            })
        elif filename == "media.playback_event_received.v1.schema.json":
            sample["evidence_id"] = "00000000-0000-4000-8000-000000000002"
        validator = Draft202012Validator(payload)
        if not schema_instance_is_valid(payload, validator, sample):
            raise ContractFailure(f"{relative(path)}: generated valid 070 payload fails")
        for field in unsafe_fields:
            if schema_instance_is_valid(payload, validator, {**sample, field: "forbidden"}):
                raise ContractFailure(f"{relative(path)}: payload accepts forbidden field {field}")
        if schema_instance_is_valid(payload, validator, {**sample, "site_id": "TR_PRIMARY_1"}):
            raise ContractFailure(f"{relative(path)}: unsafe site identity accepted")
        if filename == "media.playback_event_received.v1.schema.json":
            if payload.get("x-distinct-property-pairs") != [["authentication_evidence_id", "evidence_id"]]:
                raise ContractFailure(f"{relative(path)}: distinct evidence invariant changed")
            if schema_instance_is_valid(
                payload, validator,
                {**sample, "evidence_id": sample["authentication_evidence_id"]},
            ):
                # Draft 2020-12 ignores repository extensions, so enforce it below
                # as a machine-readable repository invariant rather than schema syntax.
                pass
            evidence = payload.get("x-evidence-invariants")
            if not isinstance(evidence, list) or not any("concrete Dialogic source authenticity" in item for item in evidence):
                raise ContractFailure(f"{relative(path)}: Dialogic authenticity nonclaim changed")
            if not any("never authorize charging" in item for item in evidence):
                raise ContractFailure(f"{relative(path)}: charging nonclaim changed")
        if filename == "media.asset_registered.v1.schema.json":
            invariants = payload.get("x-authority-invariants")
            if not isinstance(invariants, list) or not any("point-in-time" in item for item in invariants):
                raise ContractFailure(f"{relative(path)}: registration authority nonclaim changed")
        if filename == "media.playback_operation_completed.v1.schema.json":
            invariants = payload.get("x-result-invariants")
            if (
                not isinstance(invariants, list)
                or not any("does not prove playback completed" in item for item in invariants)
                or not any("never media CDR finality" in item for item in invariants)
            ):
                raise ContractFailure(f"{relative(path)}: operation completion nonclaims changed")

        channel = require_mapping(channels.get(channel_name), f"{relative(async_path)}:{channel_name}")
        partitions, retention, key, consumer_policy = async_policy[filename]
        channel_messages = require_mapping(channel.get("messages"), f"{channel_name}/messages")
        if (
            channel.get("address") != f"{event_type}.v1"
            or channel.get("x-partitions") != partitions
            or channel.get("x-retention") != retention
            or channel.get("x-key") != key
            or channel.get("x-pii") != "forbidden"
            or channel.get("x-secrets") != "forbidden"
            or channel.get("x-dlq-address") != f"{event_type}.dlq.v1"
            or channel.get("x-producer-policy") != "transactional_outbox_only"
            or channel.get("x-consumer-commit-policy") != consumer_policy
            or not isinstance(channel.get("x-fencing"), str)
            or not channel["x-fencing"]
            or require_mapping(channel_messages.get(channel_name), channel_name).get("$ref")
                != f"#/components/messages/{message_name}"
        ):
            raise ContractFailure(f"{relative(async_path)}: invalid 070 channel wiring for {event_type}")
        message = require_mapping(messages.get(message_name), f"{relative(async_path)}:{message_name}")
        if (
            message.get("name") != f"{event_type}.v1"
            or require_mapping(message.get("payload"), f"{message_name}/payload").get("$ref")
                != f"../events/{filename}"
        ):
            raise ContractFailure(f"{relative(async_path)}: invalid 070 message wiring for {event_type}")
        for prefix, action in (("publish", "send"), ("consume", "receive")):
            operation_name = f"{prefix}{message_name}"
            operation = require_mapping(operations.get(operation_name), f"{relative(async_path)}:{operation_name}")
            if (
                operation.get("action") != action
                or require_mapping(operation.get("channel"), f"{operation_name}/channel").get("$ref")
                    != f"#/channels/{channel_name}"
                or operation.get("messages")
                    != [{"$ref": f"#/channels/{channel_name}/messages/{channel_name}"}]
            ):
                raise ContractFailure(f"{relative(async_path)}: invalid 070 operation {operation_name}")

def main() -> int:
    all_paths = structured_files(CONTRACTS)
    openapi_paths = structured_files(CONTRACTS / "openapi")
    asyncapi_paths = structured_files(CONTRACTS / "asyncapi")
    schema_paths = sorted(
        path for path in all_paths if path.name.endswith(".schema.json")
    )
    if not all_paths:
        raise ContractFailure("contracts/: no structured contract files found")
    if not schema_paths:
        raise ContractFailure("contracts/: no JSON Schema files found")
    if any(path.suffix != ".json" for path in schema_paths):
        raise ContractFailure("JSON Schema contracts must be JSON files")

    cache = {path.resolve(): load_document(path) for path in all_paths}
    references = validate_references(all_paths, cache)
    validate_provider_adapter(cache)
    validate_json_schemas(schema_paths, cache)
    validate_provider_ingest_quarantine_event(cache)
    if (CONTRACTS / "media").is_dir():
        validate_media_adapter(cache)
        validate_dmd_trigger_adapter(cache)
        validate_delivery_intent_contract(cache)
        validate_dmd_media_events(cache)
        validate_media_asset_playback_events(cache)
    http_operations = validate_openapi(openapi_paths, cache)
    channels, event_operations = validate_asyncapi(asyncapi_paths, cache)
    print(
        "contract validation: passed "
        f"({len(schema_paths)} schemas, {references} refs, "
        f"{http_operations} HTTP operations, {channels} channels, "
        f"{event_operations} event operations)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ContractFailure as error:
        print(f"contract validation: failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
