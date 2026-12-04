#!/usr/bin/env python3
from __future__ import annotations

import json
import pathlib
import sys

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP_PARTS = {
    "node_modules",
    ".git",
    ".cache",
    ".corepack",
    ".local",
    ".pnpm-bin",
    ".pnpm-store",
    "dist",
    "coverage",
}


class ComposeSafeLoader(yaml.SafeLoader):
    """Safe YAML loader that supports Docker Compose reset/override tags."""


def construct_compose_tag(
    loader: ComposeSafeLoader, tag_suffix: str, node: yaml.Node
) -> object:
    if tag_suffix not in {"reset", "override"}:
        raise yaml.constructor.ConstructorError(
            None, None, f"unsupported YAML tag !{tag_suffix}", node.start_mark
        )
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    raise yaml.constructor.ConstructorError(
        None, None, f"unsupported node for !{tag_suffix}", node.start_mark
    )


ComposeSafeLoader.add_multi_constructor("!", construct_compose_tag)

def candidates() -> list[pathlib.Path]:
    result: list[pathlib.Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in SKIP_PARTS for part in path.parts):
            continue
        if path.suffix in {".yaml", ".yml", ".json"}:
            result.append(path)
    version_lock = ROOT / "versions.lock"
    if version_lock.is_file():
        result.append(version_lock)
    return sorted(result)


def main() -> int:
    failed = False
    for path in candidates():
        relative = path.relative_to(ROOT)
        try:
            text = path.read_text(encoding="utf-8")
            if path.suffix == ".json":
                json.loads(text)
            else:
                list(yaml.load_all(text, Loader=ComposeSafeLoader))
        except Exception as exc:  # noqa: BLE001 - lint must report every parser failure
            failed = True
            print(f"invalid {relative}: {exc}", file=sys.stderr)
        else:
            print(f"ok {relative}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
