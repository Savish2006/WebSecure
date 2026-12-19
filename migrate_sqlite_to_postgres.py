"""Copy existing SQLite records into a freshly migrated PostgreSQL database.

This tool is intentionally opt-in and refuses to run if any destination table
already contains rows. It never truncates or overwrites destination data.
"""

import argparse
import os
import sqlite3
import sys
from pathlib import Path


TABLES_IN_FK_ORDER = (
    "users", "scans", "scan_pages", "scan_links", "scan_forms", "scan_form_fields",
    "scan_findings", "scanner_comparisons", "scanner_comparison_findings",
    "assistant_conversations", "assistant_messages", "autofix_files", "autofix_history",
)


def migrate(source_path, database_url):
    try:
        import psycopg
    except ImportError:
        raise RuntimeError("Install the project requirements, including psycopg, before data migration.") from None

    source_path = Path(source_path).expanduser().resolve()
    source = sqlite3.connect(source_path.as_uri() + "?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    try:
        integrity = source.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError("SQLite source integrity check failed; no records were copied.")
        if source.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("SQLite source has foreign-key violations; no records were copied.")
        with psycopg.connect(database_url, autocommit=False, prepare_threshold=None,
                             connect_timeout=10, sslmode="require") as destination:
            with destination.cursor() as cursor:
                for table in TABLES_IN_FK_ORDER:
                    exists = source.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
                    ).fetchone()
                    if not exists:
                        continue
                    count = cursor.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
                    if count:
                        raise RuntimeError(
                            f"Destination table {table} already has rows; migration stopped without changing data. "
                            "Use a reviewed merge plan or an empty Supabase database."
                        )

                copied = {}
                for table in TABLES_IN_FK_ORDER:
                    exists = source.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
                    ).fetchone()
                    if not exists:
                        continue
                    rows = source.execute(f'SELECT * FROM "{table}"').fetchall()
                    if not rows:
                        copied[table] = 0
                        continue
                    columns = [column["name"] for column in source.execute(f'PRAGMA table_info("{table}")')]
                    column_sql = ", ".join(f'"{name.replace(chr(34), chr(34) * 2)}"' for name in columns)
                    value_sql = ", ".join(["%s"] * len(columns))
                    # A conflict after the empty-destination preflight is an
                    # unexpected schema/source issue: fail and roll back instead
                    # of silently dropping a row while reporting it as copied.
                    statement = f'INSERT INTO "{table}" ({column_sql}) VALUES ({value_sql})'
                    cursor.executemany(statement, [tuple(row[column] for column in columns) for row in rows])
                    copied[table] = len(rows)

                for table in TABLES_IN_FK_ORDER:
                    if table in copied:
                        cursor.execute(
                            f"SELECT setval(pg_get_serial_sequence(%s, 'id'), "
                            f"GREATEST(COALESCE((SELECT MAX(id) FROM \"{table}\"), 1), 1), "
                            f"(SELECT MAX(id) IS NOT NULL FROM \"{table}\"))",
                            (table,),
                        )
            destination.commit()
            return copied
    except Exception:
        raise
    finally:
        source.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, help="Path to the existing SQLite database file")
    args = parser.parse_args()
    source_path = Path(args.source).expanduser().resolve()
    if not source_path.is_file():
        parser.error("The SQLite source database file does not exist.")
    database_url = (os.getenv("SUPABASE_MIGRATION_URL") or "").strip()
    if not database_url:
        parser.error("Set SUPABASE_MIGRATION_URL in the environment to a protected PostgreSQL connection URI.")
    try:
        copied = migrate(source_path, database_url)
    except Exception as exc:
        print(f"Migration stopped safely ({type(exc).__name__}). No existing destination rows were overwritten.",
              file=sys.stderr)
        return 1
    print("Copied source row counts:")
    for table, count in copied.items():
        print(f"  {table}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
