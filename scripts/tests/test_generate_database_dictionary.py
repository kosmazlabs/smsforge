from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import generate_database_dictionary as dictionary  # noqa: E402


class DatabaseDictionaryTests(unittest.TestCase):
    def test_repository_inventory_is_complete_and_stable(self) -> None:
        tables = dictionary.parse_migrations(ROOT / "supabase" / "migrations")
        application = [table for table in tables.values() if table.schema in dictionary.APPLICATION_SCHEMAS]
        self.assertEqual(dictionary.EXPECTED_APPLICATION_TABLES, len(application))
        self.assertEqual(
            {("supabase_migrations", "sms_project_migrations")},
            set(tables) - {(table.schema, table.name) for table in application},
        )
        self.assertTrue(all(table.columns for table in application))
        self.assertTrue(all(len({column.name for column in table.columns}) == len(table.columns) for table in application))

    def test_nested_types_and_constraints_split_without_losing_columns(self) -> None:
        body = """
            deployment_id uuid NOT NULL,
            tenant_id uuid NOT NULL,
            amount numeric(20, 4) DEFAULT 0 NOT NULL,
            metadata jsonb DEFAULT jsonb_build_object('a', 1, 'b', 2),
            CONSTRAINT sample_fk FOREIGN KEY (deployment_id, tenant_id)
              REFERENCES platform.tenants (deployment_id, id)
        """
        columns = [value for item in dictionary.split_top_level(body) if (value := dictionary.parse_column(item))]
        self.assertEqual(["deployment_id", "tenant_id", "amount", "metadata"], [column.name for column in columns])
        self.assertEqual("numeric(20, 4)", columns[2].sql_type)
        self.assertEqual(
            {
                dictionary.ForeignKey(
                    columns=("deployment_id", "tenant_id"),
                    target_schema="platform",
                    target_table="tenants",
                    target_columns=("deployment_id", "id"),
                )
            },
            dictionary.foreign_keys(body),
        )

    def test_check_mode_rejects_stale_output(self) -> None:
        with tempfile.TemporaryDirectory(prefix="database-dictionary-") as temporary:
            output = Path(temporary) / "dictionary.md"
            output.write_text("stale\n", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                result = dictionary.main(
                    [
                        "--migrations",
                        str(ROOT / "supabase" / "migrations"),
                        "--output",
                        str(output),
                        "--check",
                    ]
                )
            self.assertEqual(1, result)


if __name__ == "__main__":
    unittest.main()
