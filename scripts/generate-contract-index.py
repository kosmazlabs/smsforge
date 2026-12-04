#!/usr/bin/env python3
"""Generate deterministic, dependency-light API/event indexes from contracts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
from typing import Any

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
OPENAPI = ROOT / "contracts/openapi/public-v1.yaml"
ASYNCAPI = ROOT / "contracts/asyncapi/platform-events-v1.yaml"
TS_OUTPUT = ROOT / "apps/web/src/generated/contracts.ts"
GO_OUTPUT = ROOT / "internal/contracts/generated/contracts.go"
HTTP_METHODS = {"delete", "get", "head", "options", "patch", "post", "put", "trace"}
CANONICAL_ERROR_CODE_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")


class GenerationError(RuntimeError):
    """A source contract cannot produce the strict generated index."""


def load_yaml(path: pathlib.Path) -> dict[str, Any]:
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise GenerationError(f"cannot read {path.relative_to(ROOT)}: {error}") from error
    if not isinstance(document, dict):
        raise GenerationError(f"{path.relative_to(ROOT)} must contain an object")
    return document


def source_hashes() -> tuple[str, str]:
    return (
        hashlib.sha256(OPENAPI.read_bytes()).hexdigest(),
        hashlib.sha256(ASYNCAPI.read_bytes()).hexdigest(),
    )


def operations(document: dict[str, Any]) -> list[tuple[str, str, str]]:
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise GenerationError("OpenAPI paths must be an object")
    result: list[tuple[str, str, str]] = []
    seen_ids: set[str] = set()
    for path, path_item in paths.items():
        if not isinstance(path, str) or not path.startswith("/") or not isinstance(path_item, dict):
            raise GenerationError("OpenAPI contains an invalid path item")
        for method, operation in path_item.items():
            if method not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                raise GenerationError(f"{method.upper()} {path} must be an object")
            operation_id = operation.get("operationId")
            if not isinstance(operation_id, str) or not operation_id:
                raise GenerationError(f"{method.upper()} {path} has no operationId")
            if operation_id in seen_ids:
                raise GenerationError(f"duplicate operationId: {operation_id}")
            seen_ids.add(operation_id)
            result.append((method.upper(), path, operation_id))
    return sorted(result, key=lambda value: (value[1], value[0], value[2]))


def canonical_error_codes(document: dict[str, Any]) -> list[str]:
    components = document.get("components")
    schemas = components.get("schemas") if isinstance(components, dict) else None
    canonical = schemas.get("CanonicalErrorCode") if isinstance(schemas, dict) else None
    values = canonical.get("enum") if isinstance(canonical, dict) else None
    if not isinstance(values, list) or not values:
        raise GenerationError("OpenAPI CanonicalErrorCode must declare a non-empty enum")
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if (
            not isinstance(value, str)
            or CANONICAL_ERROR_CODE_PATTERN.fullmatch(value) is None
            or value in seen
        ):
            raise GenerationError(
                "OpenAPI CanonicalErrorCode values must be unique lower_snake_case strings"
            )
        seen.add(value)
        result.append(value)
    return result


def topics(document: dict[str, Any]) -> list[tuple[str, str, str]]:
    channels = document.get("channels")
    if not isinstance(channels, dict):
        raise GenerationError("AsyncAPI channels must be an object")
    result: list[tuple[str, str, str]] = []
    addresses: set[str] = set()
    for channel_name, channel in channels.items():
        if not isinstance(channel_name, str) or not isinstance(channel, dict):
            raise GenerationError("AsyncAPI contains an invalid channel")
        address = channel.get("address")
        dlq = channel.get("x-dlq-address")
        if not isinstance(address, str) or not address:
            raise GenerationError(f"channel {channel_name} has no address")
        if not isinstance(dlq, str) or not dlq:
            raise GenerationError(f"channel {channel_name} has no x-dlq-address")
        if address in addresses:
            raise GenerationError(f"duplicate channel address: {address}")
        addresses.add(address)
        result.append((channel_name, address, dlq))
    return sorted(result, key=lambda value: value[1])


def quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def render_typescript(
    api_version: str,
    async_version: str,
    api_hash: str,
    event_hash: str,
    api_operations: list[tuple[str, str, str]],
    event_topics: list[tuple[str, str, str]],
    error_codes: list[str],
) -> str:
    lines = [
        "// Code generated by scripts/generate-contract-index.py; DO NOT EDIT.",
        f"// OpenAPI SHA-256: {api_hash}",
        f"// AsyncAPI SHA-256: {event_hash}",
        "",
        "export interface PublicApiOperation {",
        "  readonly method: string;",
        "  readonly path: string;",
        "  readonly operationId: string;",
        "}",
        "",
        "export interface EventTopic {",
        "  readonly channel: string;",
        "  readonly address: string;",
        "  readonly dlqAddress: string;",
        "}",
        "",
        f"export const publicApiVersion = {quoted(api_version)} as const;",
        f"export const eventContractVersion = {quoted(async_version)} as const;",
        "",
        "export const canonicalErrorCodes = [",
    ]
    for code in error_codes:
        lines.append(f"  {quoted(code)},")
    lines.extend(
        [
            "] as const;",
            "export type CanonicalErrorCode = (typeof canonicalErrorCodes)[number];",
            "",
            "export const publicApiOperations = [",
        ]
    )
    for method, path, operation_id in api_operations:
        lines.append(
            "  { "
            f"method: {quoted(method)}, path: {quoted(path)}, operationId: {quoted(operation_id)}"
            " },"
        )
    lines.extend(["] as const satisfies readonly PublicApiOperation[];", "", "export const eventTopics = ["])
    for channel, address, dlq in event_topics:
        lines.append(
            "  { "
            f"channel: {quoted(channel)}, address: {quoted(address)}, dlqAddress: {quoted(dlq)}"
            " },"
        )
    lines.extend(["] as const satisfies readonly EventTopic[];", ""])
    return "\n".join(lines)


def render_go(
    api_version: str,
    async_version: str,
    api_hash: str,
    event_hash: str,
    api_operations: list[tuple[str, str, str]],
    event_topics: list[tuple[str, str, str]],
    error_codes: list[str],
) -> str:
    lines = [
        "// Code generated by scripts/generate-contract-index.py; DO NOT EDIT.",
        "package generated",
        "",
        "const (",
        f"\tPublicAPIVersion     = {quoted(api_version)}",
        f"\tEventContractVersion = {quoted(async_version)}",
        f"\tPublicAPISHA256      = {quoted(api_hash)}",
        f"\tEventContractSHA256  = {quoted(event_hash)}",
        ")",
        "",
        "type PublicAPIOperation struct {",
        "\tMethod      string",
        "\tPath        string",
        "\tOperationID string",
        "}",
        "",
        "type EventTopic struct {",
        "\tChannel    string",
        "\tAddress    string",
        "\tDLQAddress string",
        "}",
        "",
        "var CanonicalErrorCodes = [...]string{",
    ]
    for code in error_codes:
        lines.append(f"\t{quoted(code)},")
    lines.extend(["}", "", "var PublicAPIOperations = [...]PublicAPIOperation{"])
    for method, path, operation_id in api_operations:
        lines.append(f"\t{{{quoted(method)}, {quoted(path)}, {quoted(operation_id)}}},")
    lines.extend(["}", "", "var EventTopics = [...]EventTopic{"])
    for channel, address, dlq in event_topics:
        lines.append(f"\t{{{quoted(channel)}, {quoted(address)}, {quoted(dlq)}}},")
    lines.extend(["}", ""])
    return "\n".join(lines)


def atomic_write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_name, 0o644)
        os.replace(temporary_name, path)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def version(document: dict[str, Any], source: str) -> str:
    info = document.get("info")
    value = info.get("version") if isinstance(info, dict) else None
    if not isinstance(value, str) or not value:
        raise GenerationError(f"{source} info.version is required")
    return value


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail if generated files differ")
    args = parser.parse_args()
    try:
        openapi = load_yaml(OPENAPI)
        asyncapi = load_yaml(ASYNCAPI)
        api_hash, event_hash = source_hashes()
        api_operations = operations(openapi)
        event_topics = topics(asyncapi)
        error_codes = canonical_error_codes(openapi)
        outputs = {
            TS_OUTPUT: render_typescript(
                version(openapi, "OpenAPI"),
                version(asyncapi, "AsyncAPI"),
                api_hash,
                event_hash,
                api_operations,
                event_topics,
                error_codes,
            ),
            GO_OUTPUT: render_go(
                version(openapi, "OpenAPI"),
                version(asyncapi, "AsyncAPI"),
                api_hash,
                event_hash,
                api_operations,
                event_topics,
                error_codes,
            ),
        }
        stale: list[pathlib.Path] = []
        for path, content in outputs.items():
            if args.check:
                try:
                    current = path.read_text(encoding="utf-8")
                except FileNotFoundError:
                    current = ""
                if current != content:
                    stale.append(path)
            else:
                atomic_write(path, content)
                print(f"generated {path.relative_to(ROOT)}")
        if stale:
            for path in stale:
                print(f"stale generated file: {path.relative_to(ROOT)}", file=sys.stderr)
            print("run make generate", file=sys.stderr)
            return 1
    except GenerationError as error:
        print(f"contract generation failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
