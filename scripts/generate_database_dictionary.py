#!/usr/bin/env python3
"""Generate the reviewed database ERD/data dictionary from source migrations."""

from __future__ import annotations

import argparse
import dataclasses
import re
import sys
from pathlib import Path

from migration_release_integrity import compute as migration_integrity


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MIGRATIONS = ROOT / "supabase" / "migrations"
DEFAULT_OUTPUT = ROOT / "docs" / "database-schema.md"
APPLICATION_SCHEMAS = (
    "platform",
    "iam",
    "onboarding",
    "contacts",
    "campaign",
    "compliance",
    "messaging",
    "media",
    "billing",
    "objectstore",
    "reporting",
    "audit",
)
EXPECTED_APPLICATION_TABLES = 170
CREATE_TABLE = re.compile(
    r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?P<schema>[a-z_][a-z0-9_]*)\.(?P<table>[a-z_][a-z0-9_]*)\s*\(",
    re.IGNORECASE,
)
ALTER_TABLE = re.compile(
    r"\bALTER\s+TABLE\s+(?:ONLY\s+)?"
    r"(?P<schema>[a-z_][a-z0-9_]*)\.(?P<table>[a-z_][a-z0-9_]*)"
    r"(?P<body>.*?);",
    re.IGNORECASE | re.DOTALL,
)
FOREIGN_KEY = re.compile(
    r"FOREIGN\s+KEY\s*\((?P<columns>[^)]*)\)\s*"
    r"REFERENCES\s+(?P<schema>[a-z_][a-z0-9_]*)\.(?P<table>[a-z_][a-z0-9_]*)"
    r"\s*\((?P<target_columns>[^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
INLINE_REFERENCE = re.compile(
    r"\bREFERENCES\s+(?P<schema>[a-z_][a-z0-9_]*)\.(?P<table>[a-z_][a-z0-9_]*)"
    r"\s*\((?P<target_columns>[^)]*)\)",
    re.IGNORECASE | re.DOTALL,
)
CONSTRAINT_START = re.compile(
    r"\s+(?=(?:CONSTRAINT\s+[a-z_][a-z0-9_]*\s+)?(?:NOT\s+NULL|NULL\b|DEFAULT\b|"
    r"GENERATED\b|REFERENCES\b|PRIMARY\s+KEY|UNIQUE\b|CHECK\b|COLLATE\b))",
    re.IGNORECASE,
)
IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]*$", re.IGNORECASE)


class DictionaryError(ValueError):
    """Migration SQL cannot be represented by the deterministic dictionary."""


@dataclasses.dataclass(frozen=True)
class Column:
    name: str
    sql_type: str
    nullable: bool
    attributes: str


@dataclasses.dataclass(frozen=True, order=True)
class ForeignKey:
    columns: tuple[str, ...]
    target_schema: str
    target_table: str
    target_columns: tuple[str, ...]


@dataclasses.dataclass
class Table:
    schema: str
    name: str
    source: str
    line: int
    columns: list[Column]
    foreign_keys: set[ForeignKey]


def matching_parenthesis(source: str, opening: int) -> int:
    depth = 0
    single = False
    double = False
    index = opening
    while index < len(source):
        current = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if single:
            if current == "'" and following == "'":
                index += 2
                continue
            if current == "'":
                single = False
            index += 1
            continue
        if double:
            if current == '"' and following == '"':
                index += 2
                continue
            if current == '"':
                double = False
            index += 1
            continue
        if current == "'":
            single = True
        elif current == '"':
            double = True
        elif current == "(":
            depth += 1
        elif current == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    raise DictionaryError("unterminated CREATE TABLE body")


def split_top_level(value: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    single = False
    double = False
    index = 0
    while index < len(value):
        current = value[index]
        following = value[index + 1] if index + 1 < len(value) else ""
        if single:
            if current == "'" and following == "'":
                index += 2
                continue
            if current == "'":
                single = False
        elif double:
            if current == '"' and following == '"':
                index += 2
                continue
            if current == '"':
                double = False
        elif current == "'":
            single = True
        elif current == '"':
            double = True
        elif current in "([{":
            depth += 1
        elif current in ")]}" and depth > 0:
            depth -= 1
        elif current == "," and depth == 0:
            parts.append(value[start:index].strip())
            start = index + 1
        index += 1
    tail = value[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def normalize_space(value: str) -> str:
    return " ".join(value.replace("\n", " ").replace("\r", " ").split())


def identifier_list(value: str) -> tuple[str, ...]:
    result = tuple(item.strip().strip('"').lower() for item in split_top_level(value))
    if not result or any(not IDENTIFIER.fullmatch(item) for item in result):
        raise DictionaryError(f"invalid foreign-key identifier list: {value!r}")
    return result


def parse_column(definition: str) -> Column | None:
    definition = normalize_space(re.sub(r"--[^\n]*", " ", definition)).strip()
    if not definition:
        return None
    upper = definition.upper()
    if upper.startswith(("CONSTRAINT ", "PRIMARY KEY", "UNIQUE ", "UNIQUE(", "CHECK ", "CHECK(", "FOREIGN KEY", "EXCLUDE ")):
        return None
    name, separator, remainder = definition.partition(" ")
    name = name.strip('"').lower()
    if not separator or not IDENTIFIER.fullmatch(name):
        raise DictionaryError(f"cannot parse column definition: {definition!r}")
    split = CONSTRAINT_START.split(remainder, maxsplit=1)
    sql_type = normalize_space(split[0]).lower()
    attributes = normalize_space(split[1]) if len(split) == 2 else ""
    if not sql_type:
        raise DictionaryError(f"column {name} has no SQL type")
    normalized_attributes = attributes.upper()
    nullable = "NOT NULL" not in normalized_attributes and "PRIMARY KEY" not in normalized_attributes
    flags: list[str] = []
    if "PRIMARY KEY" in normalized_attributes:
        flags.append("PK")
    if "UNIQUE" in normalized_attributes:
        flags.append("unique")
    if "GENERATED" in normalized_attributes:
        flags.append("generated")
    if "DEFAULT" in normalized_attributes:
        flags.append("default")
    if "REFERENCES" in normalized_attributes:
        flags.append("FK")
    return Column(name=name, sql_type=sql_type, nullable=nullable, attributes=", ".join(flags) or "—")


def foreign_keys(body: str) -> set[ForeignKey]:
    result: set[ForeignKey] = set()
    for match in FOREIGN_KEY.finditer(body):
        result.add(
            ForeignKey(
                columns=identifier_list(match.group("columns")),
                target_schema=match.group("schema").lower(),
                target_table=match.group("table").lower(),
                target_columns=identifier_list(match.group("target_columns")),
            )
        )
    for definition in split_top_level(body):
        column = parse_column(definition)
        if column is None:
            continue
        match = INLINE_REFERENCE.search(definition)
        if match:
            result.add(
                ForeignKey(
                    columns=(column.name,),
                    target_schema=match.group("schema").lower(),
                    target_table=match.group("table").lower(),
                    target_columns=identifier_list(match.group("target_columns")),
                )
            )
    return result


def parse_migrations(directory: Path) -> dict[tuple[str, str], Table]:
    tables: dict[tuple[str, str], Table] = {}
    files = sorted(directory.glob("*.sql"), key=lambda item: item.name)
    if not files:
        raise DictionaryError("no migrations found")
    sources: dict[Path, str] = {}
    for path in files:
        source = path.read_text(encoding="utf-8")
        sources[path] = source
        for match in CREATE_TABLE.finditer(source):
            opening = match.end() - 1
            closing = matching_parenthesis(source, opening)
            body = source[opening + 1 : closing]
            schema = match.group("schema").lower()
            name = match.group("table").lower()
            key = (schema, name)
            if key in tables:
                raise DictionaryError(f"duplicate CREATE TABLE for {schema}.{name}")
            columns = [column for item in split_top_level(body) if (column := parse_column(item)) is not None]
            if not columns:
                raise DictionaryError(f"table {schema}.{name} has no parsed columns")
            names = [column.name for column in columns]
            if len(names) != len(set(names)):
                raise DictionaryError(f"table {schema}.{name} has duplicate parsed columns")
            tables[key] = Table(
                schema=schema,
                name=name,
                source=path.relative_to(ROOT).as_posix(),
                line=source.count("\n", 0, match.start()) + 1,
                columns=columns,
                foreign_keys=foreign_keys(body),
            )
    for path, source in sources.items():
        for match in ALTER_TABLE.finditer(source):
            key = (match.group("schema").lower(), match.group("table").lower())
            if key not in tables:
                continue
            tables[key].foreign_keys.update(foreign_keys(match.group("body")))
    return tables


def escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("`", "\\`")


def table_scope(table: Table) -> str:
    columns = {column.name for column in table.columns}
    if "tenant_id" in columns:
        return "Tenant-owned; `deployment_id + tenant_id` scope"
    if "deployment_id" in columns:
        return "Deployment-owned"
    return "Infrastructure/global metadata"


def humanize(value: str) -> str:
    return value.replace("_", " ")


def render(directory: Path) -> str:
    integrity = migration_integrity(directory)
    tables = parse_migrations(directory)
    application = {key: value for key, value in tables.items() if key[0] in APPLICATION_SCHEMAS}
    infrastructure = {key: value for key, value in tables.items() if key[0] not in APPLICATION_SCHEMAS}
    if len(application) != EXPECTED_APPLICATION_TABLES:
        raise DictionaryError(f"expected {EXPECTED_APPLICATION_TABLES} application tables, found {len(application)}")
    if set(infrastructure) != {("supabase_migrations", "sms_project_migrations")}:
        raise DictionaryError(f"unexpected infrastructure table inventory: {sorted(infrastructure)}")

    lines = [
        "# Database ERD and data dictionary",
        "",
        "<!-- Generated by scripts/generate_database_dictionary.py; do not edit by hand. -->",
        "",
        "This document is a deterministic source-schema inventory. It is generated from the",
        "ordered Supabase migrations and checked by repository lint; PostgreSQL catalog/RLS",
        "tests remain authoritative for deployed behavior. It does not claim that a migration",
        "waiting for reviewer approval exists, nor that any production database has been upgraded.",
        "",
        "## Snapshot",
        "",
        f"- Migration count: **{integrity.migration_count}**",
        f"- High-water version: `{integrity.applied_migration_version}`",
        f"- Canonical migration checksum: `{integrity.rls_migration_checksum}`",
        f"- Application tables: **{len(application)}** across **{len(APPLICATION_SCHEMAS)}** schemas",
        "- Infrastructure ledger: `supabase_migrations.sms_project_migrations` (documented separately)",
        "",
        "Regenerate with `make generate-db-docs`; verify freshness with",
        "`python3 scripts/generate_database_dictionary.py --check`.",
        "",
        "## Logical ERD",
        "",
        "The diagram is intentionally schema-level. The column/FK catalog below is the exact",
        f"table-level relationship source and avoids an unreadable {len(application)}-node diagram.",
        "",
        "```mermaid",
        "flowchart LR",
        "  platform --> iam",
        "  platform --> onboarding",
        "  platform --> contacts",
        "  platform --> compliance",
        "  platform --> campaign",
        "  platform --> messaging",
        "  platform --> media",
        "  platform --> billing",
        "  platform --> objectstore",
        "  platform --> reporting",
        "  platform --> audit",
        "  iam --> onboarding",
        "  iam --> campaign",
        "  onboarding --> compliance",
        "  contacts --> campaign",
        "  compliance --> campaign",
        "  compliance --> messaging",
        "  campaign --> messaging",
        "  messaging --> media",
        "  messaging --> billing",
        "  messaging --> reporting",
        "  billing --> reporting",
        "  objectstore --> contacts",
        "  objectstore --> audit",
        "```",
        "",
        "## Structural conventions",
        "",
        "- One installation is one licensed-provider `deployment_id`; tenants are isolated",
        "  customers inside that deployment.",
        "- Tenant-owned rows carry `deployment_id` and `tenant_id`. Composite foreign keys",
        "  prevent a child row from crossing tenant ownership; FORCE RLS is verified against",
        "  the live PostgreSQL catalog by `make test-rls`.",
        "- Money is stored in integer minor units or fixed decimal fields. Redis, Redpanda and",
        "  ClickHouse are never the system of record for messages or finance.",
        "- Ciphertext references/tokens are structural metadata; plaintext PII must not be",
        "  inferred from this document or written into evidence/logs.",
        "- Additive reviewer-blocked migrations 022/025 and 053–056 are absent by design and",
        "  therefore do not appear in this generated inventory.",
        "",
        "## Schema inventory",
        "",
        "| Schema | Tables | Primary responsibility |",
        "|---|---:|---|",
    ]
    responsibilities = {
        "platform": "Deployment, tenant and shared HTTP control metadata",
        "iam": "Profiles, memberships, roles, service/API/SMPP identity",
        "onboarding": "Customer application, contract, KYC and review workflow",
        "contacts": "Contacts, lists, tags, suppression, import/export and segments",
        "campaign": "Templates, campaigns, snapshots, schedules and transitions",
        "compliance": "Headers, domains, consent, IYS, policy and dispatch evidence",
        "messaging": "Durable acceptance, outbox, pipeline, attempts, DLR/MO and webhooks",
        "media": "Durable DMD receipts, delivery intents, media actions and reconciliation",
        "billing": "Wallet, double-entry ledger, pricing, payment, invoice and settlement",
        "objectstore": "Object authorization, malware scan and signed-URL evidence",
        "reporting": "Projection, ClickHouse receipt, export and snapshot control plane",
        "audit": "Append/WORM audit, evidence manifests and archive jobs",
    }
    for schema in APPLICATION_SCHEMAS:
        count = sum(1 for table in application.values() if table.schema == schema)
        lines.append(f"| `{schema}` | {count} | {responsibilities[schema]} |")

    lines.extend(["", "## Table and column dictionary", ""])
    for schema in APPLICATION_SCHEMAS:
        schema_tables = sorted((table for table in application.values() if table.schema == schema), key=lambda item: item.name)
        lines.extend([f"### `{schema}` ({len(schema_tables)} tables)", ""])
        for table in schema_tables:
            lines.extend(
                [
                    f"#### `{table.schema}.{table.name}`",
                    "",
                    f"- Role: Stores **{humanize(table.name)}** records.",
                    f"- Scope: {table_scope(table)}.",
                    f"- Definition: [`{table.source}`](../{table.source}#L{table.line})",
                    "",
                    "| Column | SQL type | Nullable | Attributes |",
                    "|---|---|:---:|---|",
                ]
            )
            for column in table.columns:
                lines.append(
                    f"| `{column.name}` | `{escape_cell(column.sql_type)}` | "
                    f"{'yes' if column.nullable else 'no'} | {column.attributes} |"
                )
            lines.extend(["", "Foreign keys:", ""])
            if table.foreign_keys:
                for key in sorted(table.foreign_keys):
                    source_columns = ", ".join(f"`{column}`" for column in key.columns)
                    target_columns = ", ".join(f"`{column}`" for column in key.target_columns)
                    lines.append(
                        f"- ({source_columns}) → `{key.target_schema}.{key.target_table}` ({target_columns})"
                    )
            else:
                lines.append("- None declared in the project migration chain.")
            lines.append("")

    ledger = infrastructure[("supabase_migrations", "sms_project_migrations")]
    lines.extend(
        [
            "## Infrastructure migration ledger",
            "",
            f"`supabase_migrations.sms_project_migrations` is defined at "
            f"[`{ledger.source}`](../{ledger.source}#L{ledger.line}). It binds the ordered source",
            f"migration version/checksum chain to runtime readiness. It is excluded from the {len(application)}",
            "application-table count and is not an application data surface.",
            "",
            "## Review and acceptance boundary",
            "",
            "This generated artifact closes the repository-level consolidated ERD/data-dictionary",
            "gap for the current source tree. A release still requires an immutable Git revision,",
            "fresh PostgreSQL catalog/RLS verification, reviewer sign-off, and N-1/target upgrade",
            "evidence. Regeneration alone is not a phase-exit or production-readiness claim.",
            "",
        ]
    )
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--migrations", type=Path, default=DEFAULT_MIGRATIONS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="fail if the output is not byte-current")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        rendered = render(args.migrations.resolve(strict=True))
        output = args.output.resolve()
        if args.check:
            if not output.is_file() or output.read_text(encoding="utf-8") != rendered:
                raise DictionaryError(f"generated data dictionary is stale: {output}")
            print(f"database dictionary is current: {EXPECTED_APPLICATION_TABLES} application tables ({output})")
            return 0
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        print(f"generated database dictionary: {EXPECTED_APPLICATION_TABLES} application tables ({output})")
        return 0
    except (DictionaryError, OSError, UnicodeError, ValueError) as error:
        print(f"database dictionary: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
