#!/usr/bin/env python3
"""Validate the reviewed local Compose image contract without registry access."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[3]
MAX_SOURCE_BYTES = 4 * 1024 * 1024
EXPECTED_CLAMAV_IMAGE = "clamav/clamav-debian:1.5.4"
LEGACY_CLAMAV_PREFIX = "clamav/clamav:"
EXPECTED_CLAMAV_INDEX = (
    "sha256:967334b92d1782e4d1314ddf903ae537d26792d21c9a39adecb8ac9757980514"
)
EXPECTED_CLAMAV_ROW = (
    "| ClamAV | `clamav/clamav-debian:1.5.4` | "
    "<https://docs.clamav.net/manual/Installing/Docker.html>; registry manifest "
    "`sha256:967334b92d1782e4d1314ddf903ae537d26792d21c9a39adecb8ac9757980514` "
    "includes `linux/amd64` and `linux/arm64` |"
)
FULL_PROFILES = ["full", "test", "observability", "offline"]


class ImageContractError(ValueError):
    """A local image source does not match the reviewed offline contract."""


class ExactComposeLoader(yaml.SafeLoader):
    """Safe Compose loader that rejects explicit duplicate mapping keys."""

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise ImageContractError("image contract YAML mapping is invalid")
        explicit_keys: set[Any] = set()
        for key_node, _value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            key = self.construct_object(key_node, deep=False)
            try:
                if key in explicit_keys:
                    raise ImageContractError("image contract YAML contains a duplicate key")
                explicit_keys.add(key)
            except TypeError as error:
                raise ImageContractError("image contract YAML key is invalid") from error
        self.flatten_mapping(node)
        return super().construct_mapping(node, deep=deep)


def _construct_compose_tag(
    loader: ExactComposeLoader,
    tag_suffix: str,
    node: yaml.Node,
) -> object:
    if tag_suffix not in {"reset", "override"}:
        raise ImageContractError("image contract YAML tag is invalid")
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    raise ImageContractError("image contract YAML node is invalid")


ExactComposeLoader.add_multi_constructor("!", _construct_compose_tag)


def _mapping(value: Any, error: str) -> dict[str, Any]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ImageContractError(error)
    return value


def _read_bounded(root: Path, relative: str) -> str:
    path = root / relative
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ImageContractError("required image contract source is unavailable") from error
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_size < 1
        or metadata.st_size > MAX_SOURCE_BYTES
    ):
        raise ImageContractError("required image contract source is unsafe")
    try:
        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_dev != metadata.st_dev
                or opened.st_ino != metadata.st_ino
                or opened.st_size < 1
                or opened.st_size > MAX_SOURCE_BYTES
            ):
                raise ImageContractError("required image contract source changed during validation")
            payload = source.read(MAX_SOURCE_BYTES + 1)
        text = payload.decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ImageContractError("required image contract source is unreadable") from error
    if len(payload) != opened.st_size or len(payload) > MAX_SOURCE_BYTES or "\x00" in text:
        raise ImageContractError("required image contract source is invalid")
    return text


def _load_one_yaml(text: str) -> dict[str, Any]:
    try:
        documents = list(yaml.load_all(text, Loader=ExactComposeLoader))
    except (yaml.YAMLError, ImageContractError) as error:
        raise ImageContractError("image contract YAML is invalid") from error
    if len(documents) != 1:
        raise ImageContractError("image contract YAML document count is invalid")
    return _mapping(documents[0], "image contract YAML root is invalid")


def _validate_lock(document: dict[str, Any]) -> str:
    local_compose = _mapping(
        document.get("local_compose"), "versions.lock local Compose contract is missing"
    )
    development_services = _mapping(
        local_compose.get("development_services"),
        "versions.lock development service contract is missing",
    )
    image = development_services.get("clamav")
    if image != EXPECTED_CLAMAV_IMAGE:
        raise ImageContractError("versions.lock ClamAV image does not match")
    return image


def _validate_main_compose(document: dict[str, Any]) -> str:
    services = _mapping(document.get("services"), "Compose services are missing")
    clamav = _mapping(services.get("clamav"), "Compose ClamAV service is missing")
    image = clamav.get("image")
    if image != EXPECTED_CLAMAV_IMAGE:
        raise ImageContractError("Compose ClamAV image does not match")
    if clamav.get("profiles") != FULL_PROFILES:
        raise ImageContractError("Compose ClamAV profile binding does not match")
    if "platform" in clamav:
        raise ImageContractError("Compose ClamAV service must remain multi-platform")
    return image


def _validate_override(document: dict[str, Any]) -> None:
    services = _mapping(document.get("services"), "Compose override services are missing")
    raw_clamav = services.get("clamav")
    if raw_clamav is None:
        return
    clamav = _mapping(raw_clamav, "Compose override ClamAV service is invalid")
    if "image" in clamav or "platform" in clamav:
        raise ImageContractError("Compose override changes the ClamAV image platform contract")


def _validate_provenance(text: str) -> None:
    clamav_rows = [line.strip() for line in text.splitlines() if line.startswith("| ClamAV |")]
    if clamav_rows != [EXPECTED_CLAMAV_ROW]:
        raise ImageContractError("ClamAV provenance row does not match")
    if text.count(EXPECTED_CLAMAV_INDEX) != 1:
        raise ImageContractError("ClamAV multi-platform index evidence does not match")


def validate_contract(root: Path) -> None:
    sources = {
        "versions.lock": _read_bounded(root, "versions.lock"),
        "compose": _read_bounded(root, "deploy/compose/compose.yaml"),
        "test_override": _read_bounded(root, "deploy/compose/compose.test.yaml"),
        "offline_override": _read_bounded(root, "deploy/compose/compose.offline.yaml"),
        "provenance": _read_bounded(root, "deploy/compose/IMAGE_SOURCES.md"),
    }
    if any(LEGACY_CLAMAV_PREFIX in text for text in sources.values()):
        raise ImageContractError("legacy amd64-only ClamAV image name is forbidden")

    locked_image = _validate_lock(_load_one_yaml(sources["versions.lock"]))
    compose_image = _validate_main_compose(_load_one_yaml(sources["compose"]))
    if locked_image != compose_image or compose_image != EXPECTED_CLAMAV_IMAGE:
        raise ImageContractError("Compose and versions.lock ClamAV images differ")
    _validate_override(_load_one_yaml(sources["test_override"]))
    _validate_override(_load_one_yaml(sources["offline_override"]))
    _validate_provenance(sources["provenance"])


def main() -> int:
    try:
        validate_contract(ROOT)
    except ImageContractError:
        print("error: local Compose image contract validation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
