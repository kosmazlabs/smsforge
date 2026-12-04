#!/usr/bin/env python3
"""Fail closed on customer branding literals outside an exact local allowlist.

This is a deterministic repository invariant, not a semantic/NLP review and not
production acceptance.  It combines structured assignment detection with an
explicit set of deployment-specific protected literals.  Allowlist entries are
exact path/value/category/count records; globs and directory-wide exceptions are
not supported.
"""

from __future__ import annotations

import argparse
import bisect
import ipaddress
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable
from urllib.parse import urlsplit


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ALLOWLIST = REPOSITORY_ROOT / "scripts/branding-hardcode-allowlist.json"
CATEGORIES = frozenset({"company", "tenant", "domain", "sender_header"})
MAX_TEXT_BYTES = 2 * 1024 * 1024

TEXT_SUFFIXES = frozenset(
    {
        ".cjs",
        ".conf",
        ".css",
        ".env",
        ".go",
        ".html",
        ".ini",
        ".js",
        ".json",
        ".jsonc",
        ".jsx",
        ".md",
        ".mjs",
        ".properties",
        ".sh",
        ".sql",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
    }
)
STRUCTURED_SUFFIXES = TEXT_SUFFIXES - frozenset({".css", ".md", ".txt"})
SPECIAL_TEXT_NAMES = frozenset({"Dockerfile", "Makefile", ".env.example", ".env.sample"})
GENERATED_LOCK_NAMES = frozenset({"go.sum", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"})

EXCLUDED_DIRECTORY_NAMES = frozenset(
    {
        ".agents",
        ".cache",
        ".codex",
        ".git",
        ".pnpm-store",
        ".secrets",
        "__pycache__",
        "coverage",
        "dist",
        "generated",
        "node_modules",
        "secrets",
        "vendor",
    }
)
EXCLUDED_PREFIXES = (
    ("deploy", "compose", ".local"),
    ("deploy", "compose", "supabase"),
)
SECRET_SUFFIXES = frozenset({".jks", ".key", ".keystore", ".p12", ".pem", ".pfx"})

KEY_CATEGORIES = {
    "apibaseurl": "domain",
    "brand": "company",
    "brandid": "company",
    "brandname": "company",
    "branddomain": "domain",
    "businessname": "company",
    "company": "company",
    "companydomain": "domain",
    "companyname": "company",
    "cookiedomain": "domain",
    "defaultbrandid": "company",
    "defaultdomain": "domain",
    "defaultheaderid": "sender_header",
    "defaulttenantid": "tenant",
    "domain": "domain",
    "firmname": "company",
    "hostname": "domain",
    "insufficienttenantid": "tenant",
    "legalname": "company",
    "localapprovedheaderid": "sender_header",
    "localbrandid": "company",
    "localrejectedheaderid": "sender_header",
    "localtenantid": "tenant",
    "originationaddress": "sender_header",
    "publicbaseurl": "domain",
    "publicdomain": "domain",
    "senderheader": "sender_header",
    "senderheaderid": "sender_header",
    "senderid": "sender_header",
    "sendername": "sender_header",
    "sendertitle": "sender_header",
    "sourceaddress": "sender_header",
    "supabasepublicurl": "domain",
    "supabaseurl": "domain",
    "tenant": "tenant",
    "tenantcode": "tenant",
    "tenantid": "tenant",
    "tenantname": "tenant",
    "tenantslug": "tenant",
    "tradename": "company",
    "website": "domain",
    "websiteurl": "domain",
}

QUOTED_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?<![A-Za-z0-9_.-])
    (?P<key>[A-Za-z][A-Za-z0-9_-]{1,48})["']?
    \s*(?::=|=|:)\s*
    (?P<quote>["'`])
    (?P<value>[^"'`\r\n]{1,512})
    (?P=quote)
    """
)
UNQUOTED_ASSIGNMENT = re.compile(
    r"""(?ixm)
    ^[ \t]*(?P<key>[A-Z][A-Z0-9_]{1,48})[ \t]*=[ \t]*
    (?P<value>[A-Za-z0-9][A-Za-z0-9._:/-]{0,255})[ \t]*$
    """
)
BARE_DOMAIN = re.compile(
    r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
DYNAMIC_MARKERS = ("${", "{{", "}}", "<%", "%>", "REPLACE_", "CHANGE_ME")
SYNTHETIC_MARKERS = ("dummy", "example", "fake", "fixture", "placeholder", "synthetic")


class PolicyError(ValueError):
    """The exact allowlist is malformed, stale, unsafe, or over-broad."""


@dataclass(frozen=True)
class ProtectedLiteral:
    category: str
    value: str


@dataclass(frozen=True)
class AllowEntry:
    category: str
    value: str
    path: str
    occurrences: int
    reason: str


@dataclass(frozen=True)
class Policy:
    protected_literals: tuple[ProtectedLiteral, ...]
    allowed_occurrences: tuple[AllowEntry, ...]


@dataclass(frozen=True)
class Finding:
    category: str
    value: str
    path: str
    line: int
    column: int
    rule: str

    @property
    def comparison_value(self) -> str:
        return comparison_value(self.category, self.value)


@dataclass(frozen=True)
class ScanReport:
    scanned_files: int
    excluded_files: int
    candidates: tuple[Finding, ...]
    allowed: tuple[Finding, ...]
    violations: tuple[Finding, ...]


def comparison_value(category: str, value: str) -> str:
    stripped = value.strip()
    return stripped.lower() if category == "domain" else stripped.casefold()


def exact_keys(value: dict[str, Any], expected: set[str], context: str) -> None:
    actual = set(value)
    if actual != expected:
        raise PolicyError(
            f"{context} keys mismatch; missing={sorted(expected - actual)}, "
            f"extra={sorted(actual - expected)}"
        )


def policy_string(value: Any, context: str, *, minimum: int = 1, maximum: int = 512) -> str:
    if not isinstance(value, str) or not (minimum <= len(value) <= maximum):
        raise PolicyError(f"{context} must be a string of length {minimum}..{maximum}")
    if value != value.strip() or any(character in value for character in "\x00\r\n"):
        raise PolicyError(f"{context} must be trimmed and single-line")
    return value


def safe_relative_path(value: Any, context: str) -> str:
    raw = policy_string(value, context, maximum=512)
    candidate = PurePosixPath(raw)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise PolicyError(f"{context} must be an exact safe repository-relative path")
    if any(character in raw for character in "*?[]{}"):
        raise PolicyError(f"{context} must not contain a glob or template expression")
    return candidate.as_posix()


def load_policy(path: Path) -> Policy:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise PolicyError(f"cannot read allowlist: {exc}") from exc
    if len(raw) > 256 * 1024 or b"\x00" in raw:
        raise PolicyError("allowlist is unexpectedly large or binary")
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"allowlist is not canonical UTF-8 JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise PolicyError("allowlist root must be an object")
    exact_keys(document, {"format_version", "protected_literals", "allowed_occurrences"}, "allowlist")
    if document["format_version"] != 1:
        raise PolicyError("allowlist format_version must be 1")
    if not isinstance(document["protected_literals"], list):
        raise PolicyError("protected_literals must be an array")
    if not isinstance(document["allowed_occurrences"], list):
        raise PolicyError("allowed_occurrences must be an array")

    protected: list[ProtectedLiteral] = []
    protected_keys: set[tuple[str, str]] = set()
    for index, item in enumerate(document["protected_literals"]):
        context = f"protected_literals[{index}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{context} must be an object")
        exact_keys(item, {"category", "value"}, context)
        category = policy_string(item["category"], f"{context}.category", maximum=32)
        if category not in CATEGORIES:
            raise PolicyError(f"{context}.category is unsupported")
        value = policy_string(item["value"], f"{context}.value", minimum=2, maximum=256)
        key = (category, comparison_value(category, value))
        if key in protected_keys:
            raise PolicyError(f"duplicate protected literal: {category}={value!r}")
        protected_keys.add(key)
        protected.append(ProtectedLiteral(category, value))

    allowed: list[AllowEntry] = []
    allowed_keys: set[tuple[str, str, str]] = set()
    for index, item in enumerate(document["allowed_occurrences"]):
        context = f"allowed_occurrences[{index}]"
        if not isinstance(item, dict):
            raise PolicyError(f"{context} must be an object")
        exact_keys(item, {"category", "value", "path", "occurrences", "reason"}, context)
        category = policy_string(item["category"], f"{context}.category", maximum=32)
        if category not in CATEGORIES:
            raise PolicyError(f"{context}.category is unsupported")
        value = policy_string(item["value"], f"{context}.value", minimum=2, maximum=256)
        relative = safe_relative_path(item["path"], f"{context}.path")
        occurrences = item["occurrences"]
        if isinstance(occurrences, bool) or not isinstance(occurrences, int) or not 1 <= occurrences <= 32:
            raise PolicyError(f"{context}.occurrences must be an integer in 1..32")
        reason = policy_string(item["reason"], f"{context}.reason", minimum=20, maximum=240)
        key = (category, comparison_value(category, value), relative)
        if key in allowed_keys:
            raise PolicyError(f"duplicate allowlist entry: {category}={value!r} at {relative}")
        allowed_keys.add(key)
        allowed.append(AllowEntry(category, value, relative, occurrences, reason))

    return Policy(tuple(protected), tuple(allowed))


def has_prefix(parts: tuple[str, ...], prefix: tuple[str, ...]) -> bool:
    return len(parts) >= len(prefix) and parts[: len(prefix)] == prefix


def excluded_directory(relative: PurePosixPath) -> bool:
    parts = relative.parts
    return bool(parts) and (
        parts[-1] in EXCLUDED_DIRECTORY_NAMES or any(has_prefix(parts, prefix) for prefix in EXCLUDED_PREFIXES)
    )


def secret_or_generated_file(relative: PurePosixPath) -> bool:
    name = relative.name
    lower = name.lower()
    if name in GENERATED_LOCK_NAMES or Path(name).suffix.lower() in SECRET_SUFFIXES:
        return True
    if lower == ".env" or (lower.startswith(".env.") and lower not in {".env.example", ".env.sample"}):
        return True
    if lower in {"demo-credentials.env", "credentials.json", "secrets.json"}:
        return True
    return False


def supported_text_file(relative: PurePosixPath) -> bool:
    name = relative.name
    return name in SPECIAL_TEXT_NAMES or Path(name).suffix.lower() in TEXT_SUFFIXES or name.startswith("Dockerfile.")


def enumerate_text_files(root: Path, policy_path: Path) -> tuple[list[tuple[str, Path]], int]:
    files: list[tuple[str, Path]] = []
    excluded = 0
    policy_real = policy_path.resolve(strict=True)
    for current_raw, directories, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(current_raw)
        current_relative = current.relative_to(root)
        retained: list[str] = []
        for directory in sorted(directories):
            candidate = current / directory
            relative = PurePosixPath((current_relative / directory).as_posix())
            if candidate.is_symlink() or excluded_directory(relative):
                excluded += 1
            else:
                retained.append(directory)
        directories[:] = retained
        for filename in sorted(filenames):
            candidate = current / filename
            relative_path = current_relative / filename
            relative = PurePosixPath(relative_path.as_posix())
            try:
                same_as_policy = candidate.resolve(strict=True) == policy_real
            except OSError:
                same_as_policy = False
            if (
                same_as_policy
                or candidate.is_symlink()
                or secret_or_generated_file(relative)
                or not supported_text_file(relative)
            ):
                excluded += 1
                continue
            files.append((relative.as_posix(), candidate))
    return files, excluded


def read_text(path: Path, relative: str) -> str:
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise PolicyError(f"scanned path is not a regular file: {relative}")
    if metadata.st_size > MAX_TEXT_BYTES:
        raise PolicyError(f"authored text file exceeds {MAX_TEXT_BYTES} bytes: {relative}")
    raw = path.read_bytes()
    if b"\x00" in raw:
        raise PolicyError(f"supported authored text file is binary: {relative}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError(f"supported authored text file is not UTF-8: {relative}") from exc


def normalized_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def domain_from_value(value: str) -> str | None:
    candidate = value.strip().rstrip(".")
    if not candidate or any(marker in candidate for marker in DYNAMIC_MARKERS):
        return None
    if "://" in candidate:
        parsed = urlsplit(candidate)
        return parsed.hostname.lower().rstrip(".") if parsed.hostname else None
    if BARE_DOMAIN.fullmatch(candidate):
        return candidate.lower()
    return None


def reserved_domain(value: str) -> bool:
    host = value.lower().rstrip(".")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".invalid", ".test", ".example")):
        return True
    if host in {"example.com", "example.net", "example.org"}:
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return not address.is_global


def is_test_path(relative: str) -> bool:
    path = PurePosixPath(relative)
    name = path.name.lower()
    return (
        any(part.lower() in {"test", "tests", "testdata", "fixtures"} for part in path.parts)
        or "_test." in name
        or ".test." in name
    )


def obviously_safe(category: str, value: str, relative: str) -> bool:
    stripped = value.strip()
    lower = stripped.casefold()
    if not stripped or any(marker.casefold() in lower for marker in DYNAMIC_MARKERS):
        return True
    if category == "domain" and reserved_domain(stripped):
        return True
    if is_test_path(relative):
        return True
    if any(marker in lower for marker in SYNTHETIC_MARKERS):
        return True
    return False


def line_index(content: str) -> list[int]:
    starts = [0]
    starts.extend(match.end() for match in re.finditer("\n", content))
    return starts


def location(starts: list[int], offset: int) -> tuple[int, int]:
    row = bisect.bisect_right(starts, offset) - 1
    return row + 1, offset - starts[row] + 1


def add_finding(
    target: list[Finding], category: str, value: str, relative: str, content: str,
    starts: list[int], offset: int, rule: str, protected: bool = False,
) -> None:
    candidate = value.strip()
    if category == "domain":
        domain = domain_from_value(candidate)
        if domain is None:
            return
        candidate = domain
    if not protected and obviously_safe(category, candidate, relative):
        return
    line, column = location(starts, offset)
    target.append(Finding(category, candidate, relative, line, column, rule))


def protected_pattern(item: ProtectedLiteral) -> re.Pattern[str]:
    escaped = re.escape(item.value)
    if item.category == "domain":
        boundary = r"A-Za-z0-9.-"
    elif item.category in {"tenant", "sender_header"}:
        boundary = r"A-Za-z0-9_-"
    else:
        boundary = r"\w"
    return re.compile(rf"(?<![{boundary}]){escaped}(?![{boundary}])", re.IGNORECASE)


def findings_for_file(relative: str, content: str, policy: Policy) -> list[Finding]:
    starts = line_index(content)
    findings: list[Finding] = []

    suffix = Path(relative).suffix.lower()
    if suffix in STRUCTURED_SUFFIXES or PurePosixPath(relative).name in SPECIAL_TEXT_NAMES:
        for expression in (QUOTED_ASSIGNMENT, UNQUOTED_ASSIGNMENT):
            for match in expression.finditer(content):
                category = KEY_CATEGORIES.get(normalized_key(match.group("key")))
                if category is None:
                    continue
                value = match.group("value").strip()
                if normalized_key(value) == normalized_key(match.group("key")):
                    continue
                offset = match.start("value") + len(match.group("value")) - len(match.group("value").lstrip())
                add_finding(findings, category, value, relative, content, starts, offset, "structured_assignment")

    for item in policy.protected_literals:
        for match in protected_pattern(item).finditer(content):
            add_finding(
                findings, item.category, item.value, relative, content, starts,
                match.start(), "protected_literal", protected=True,
            )

    unique: dict[tuple[str, str, str, int, int], Finding] = {}
    for finding in findings:
        key = (
            finding.category,
            finding.comparison_value,
            finding.path,
            finding.line,
            finding.column,
        )
        previous = unique.get(key)
        if previous is None or finding.rule == "protected_literal":
            unique[key] = finding
    return sorted(unique.values(), key=finding_sort_key)


def finding_sort_key(finding: Finding) -> tuple[str, int, int, str, str]:
    return (finding.path, finding.line, finding.column, finding.category, finding.comparison_value)


def validate_allow_paths(root: Path, policy_path: Path, policy: Policy) -> None:
    policy_real = policy_path.resolve(strict=True)
    for entry in policy.allowed_occurrences:
        candidate = root / PurePosixPath(entry.path)
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise PolicyError(f"allowlisted path does not exist: {entry.path}") from exc
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise PolicyError(f"allowlisted path escapes repository root: {entry.path}") from exc
        relative = PurePosixPath(entry.path)
        if resolved == policy_real or candidate.is_symlink() or secret_or_generated_file(relative):
            raise PolicyError(f"allowlisted path is policy, symlink, secret, or generated: {entry.path}")
        if any(excluded_directory(PurePosixPath(*relative.parts[:index])) for index in range(1, len(relative.parts))):
            raise PolicyError(f"allowlisted path is inside an excluded directory: {entry.path}")
        if not candidate.is_file() or not supported_text_file(relative):
            raise PolicyError(f"allowlisted path is not a scanned authored text file: {entry.path}")


def scan_repository(root: Path, policy_path: Path) -> ScanReport:
    resolved_root = root.resolve(strict=True)
    if not resolved_root.is_dir():
        raise PolicyError("repository root must be a directory")
    resolved_policy = policy_path.resolve(strict=True)
    try:
        resolved_policy.relative_to(resolved_root)
    except ValueError as exc:
        raise PolicyError("allowlist must be inside the repository root") from exc

    policy = load_policy(resolved_policy)
    validate_allow_paths(resolved_root, resolved_policy, policy)
    files, excluded = enumerate_text_files(resolved_root, resolved_policy)
    findings: list[Finding] = []
    for relative, path in files:
        findings.extend(findings_for_file(relative, read_text(path, relative), policy))
    candidates = tuple(sorted(findings, key=finding_sort_key))

    allowed: list[Finding] = []
    allowed_ids: set[int] = set()
    for entry in policy.allowed_occurrences:
        wanted = comparison_value(entry.category, entry.value)
        matches = [
            (index, finding)
            for index, finding in enumerate(candidates)
            if finding.category == entry.category
            and finding.comparison_value == wanted
            and finding.path == entry.path
        ]
        if len(matches) != entry.occurrences:
            raise PolicyError(
                f"allowlist occurrence drift for {entry.category}={entry.value!r} at {entry.path}: "
                f"expected {entry.occurrences}, found {len(matches)}"
            )
        for index, finding in matches:
            allowed_ids.add(index)
            allowed.append(finding)

    protected_occurrences: dict[tuple[str, str], int] = {
        (item.category, comparison_value(item.category, item.value)): 0
        for item in policy.protected_literals
    }
    for finding in candidates:
        key = (finding.category, finding.comparison_value)
        if finding.rule == "protected_literal" and key in protected_occurrences:
            protected_occurrences[key] += 1
    for (category, value), count in protected_occurrences.items():
        if count == 0:
            raise PolicyError(f"protected literal is stale or absent: {category}={value!r}")

    violations = tuple(finding for index, finding in enumerate(candidates) if index not in allowed_ids)
    return ScanReport(len(files), excluded, candidates, tuple(sorted(allowed, key=finding_sort_key)), violations)


def render_violation(finding: Finding) -> str:
    value = json.dumps(finding.value, ensure_ascii=False)
    return (
        f"{finding.path}:{finding.line}:{finding.column}: {finding.category} hard-code "
        f"{value} ({finding.rule})"
    )


def parse_args(argv: Iterable[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(REPOSITORY_ROOT), help="absolute repository root")
    parser.add_argument("--allowlist", default=str(DEFAULT_ALLOWLIST), help="absolute exact allowlist JSON")
    return parser.parse_args(argv)


def main(argv: Iterable[str] | None = None) -> int:
    args = parse_args(argv)
    root = Path(args.root)
    allowlist = Path(args.allowlist)
    if not root.is_absolute() or not allowlist.is_absolute():
        print("branding hard-code scan: --root and --allowlist must be absolute", file=sys.stderr)
        return 2
    try:
        report = scan_repository(root, allowlist)
    except (OSError, PolicyError) as exc:
        print(f"branding hard-code scan: policy error: {exc}", file=sys.stderr)
        return 2
    if report.violations:
        print("branding hard-code scan: rejected", file=sys.stderr)
        for finding in report.violations:
            print(render_violation(finding), file=sys.stderr)
        return 1
    print(
        "branding hard-code scan: passed "
        f"(files={report.scanned_files}, candidates={len(report.candidates)}, "
        f"exact_allowlisted={len(report.allowed)}, excluded={report.excluded_files})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
