import unittest
from datetime import datetime, timezone
from pathlib import Path
import re
from types import SimpleNamespace
from unittest.mock import patch

from websecure import create_app
from websecure.db import _HybridRow, _PostgresDatabase, _postgres_sql


class FakeCursor:
    def __init__(self, names=(), row=None):
        self.description = [SimpleNamespace(name=name) for name in names]
        self._row = row
        self.closed = False
        self.rowcount = 1

    def fetchone(self):
        row, self._row = self._row, None
        return row

    def fetchall(self):
        return []

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self):
        self.info = SimpleNamespace(transaction_status=0)
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if sql == "BEGIN":
            self.info.transaction_status = 2
            return FakeCursor()
        if sql.startswith("INSERT") and "RETURNING id" in sql:
            return FakeCursor(("id",), (17,))
        return FakeCursor()

    def commit(self):
        self.info.transaction_status = 0

    def rollback(self):
        self.info.transaction_status = 0

    def close(self):
        pass


class PostgreSQLAdapterTests(unittest.TestCase):
    def test_sql_translation_preserves_literals_and_translates_existing_sqlite_forms(self):
        self.assertEqual(
            _postgres_sql("SELECT '?' value WHERE id=?"),
            "SELECT '?' value WHERE id=%s",
        )
        self.assertEqual(
            _postgres_sql("SELECT instr(lower(COALESCE(url, target)), lower(?)) > 0"),
            "SELECT position(lower(%s) in lower(COALESCE(url, target))) > 0",
        )
        self.assertEqual(
            _postgres_sql("INSERT OR IGNORE INTO findings (scan_id) VALUES (?)"),
            "INSERT INTO findings (scan_id) VALUES (%s) ON CONFLICT DO NOTHING RETURNING id",
        )
        self.assertEqual(_postgres_sql("BEGIN IMMEDIATE"), "BEGIN")

    def test_postgres_adapter_sets_transaction_local_user_scope_and_returns_lastrowid(self):
        connection = FakeConnection()
        db = _PostgresDatabase(connection, user_id=23)
        cursor = db.execute("INSERT INTO scans (user_id) VALUES (?)", (23,))
        self.assertEqual(cursor.lastrowid, 17)
        self.assertEqual(cursor.fetchone()["id"], 17)
        self.assertEqual(connection.calls[0][0], "SELECT set_config('websecure.user_id', %s, true)")
        self.assertEqual(connection.calls[0][1], ("23",))
        self.assertEqual(connection.calls[1][0], "SELECT set_config('websecure.login_email', %s, true)")
        self.assertEqual(connection.calls[2][0], "INSERT INTO scans (user_id) VALUES (%s) RETURNING id")

    def test_postgres_adapter_exposes_update_rowcount_for_atomic_guards(self):
        db = _PostgresDatabase(FakeConnection(), user_id=23)
        cursor = db.execute("UPDATE background_jobs SET status=? WHERE id=?", ("Running", 1))
        self.assertEqual(cursor.rowcount, 1)

    def test_postgres_timestamps_keep_sqlite_compatible_string_shape(self):
        # A real psycopg datetime is normalized in _HybridRow for existing app JSON/template code.
        value = _HybridRow(
            ["created_at"],
            (datetime(2026, 12, 13, 12, 30, tzinfo=timezone.utc),),
        )["created_at"]
        self.assertEqual(value, "2026-12-13 12:30:00+00:00")

    def test_postgres_configuration_fails_safely_without_database_uri(self):
        app = create_app({
            "TESTING": True,
            "DATABASE_BACKEND": "postgres",
            "DATABASE_URL": "",
            "DATABASE_PATH": ":memory:",
        })
        client = app.test_client()
        response = client.get("/auth/register")
        self.assertEqual(response.status_code, 200)
        with client.session_transaction() as session:
            session["user_id"] = 555
        response = client.get("/scans/new")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Set DATABASE_URL", response.data)

    def test_manual_migration_contains_rls_and_no_destructive_data_commands(self):
        migration_path = Path(__file__).resolve().parents[1] / "migrations" / "0001_initial_postgres.sql"
        migration = migration_path.read_text(
            encoding="utf-8"
        ).upper()
        table_count = len(re.findall(r"CREATE TABLE IF NOT EXISTS", migration))
        policies = re.findall(r"CREATE POLICY\s+(\w+)\s+ON\s+(\w+)", migration)
        self.assertEqual(table_count, 13)
        self.assertEqual(len(policies), 14)
        for policy, table in policies:
            self.assertIn(f"DROP POLICY IF EXISTS {policy} ON {table}", migration)
        self.assertIn("ENABLE ROW LEVEL SECURITY", migration)
        self.assertIn("FORCE ROW LEVEL SECURITY", migration)
        self.assertIn("USERS_SELF_OR_LOGIN_LOOKUP", migration)
        self.assertNotIn("USERS_AUTH_LOOKUP ON USERS FOR SELECT USING (TRUE)", migration)
        self.assertIn("FROM PUBLIC;", migration)
        for provider_role in ("ANON", "AUTHENTICATED", "SERVICE_ROLE", "SUPABASE"):
            self.assertNotIn(provider_role, migration)
        self.assertNotIn("DROP TABLE", migration)
        self.assertNotIn("TRUNCATE", migration)
        self.assertNotIn("DELETE FROM", migration)

    def test_sqlite_copy_tool_reads_only_and_fails_on_conflicts(self):
        source = (Path(__file__).resolve().parents[1] / "migrate_sqlite_to_postgres.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("mode=ro", source)
        self.assertIn("PRAGMA integrity_check", source)
        self.assertIn("PRAGMA foreign_key_check", source)
        self.assertNotIn("ON CONFLICT DO NOTHING", source)


if __name__ == "__main__":
    unittest.main()
