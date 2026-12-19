import re
import sqlite3
from datetime import date, datetime

import click
from flask import current_app, g, has_request_context, session


class DatabaseUnavailable(RuntimeError):
    """Safe, user-displayable database configuration/connectivity error."""


class DatabaseIntegrityError(RuntimeError):
    """Portable integrity error used by the registration route."""


class _HybridRow:
    """Tuple- and name-indexable row, matching sqlite3.Row usage in this app."""

    def __init__(self, names, values):
        self._names = tuple(names)
        self._values = tuple(
            value.isoformat(sep=" ") if isinstance(value, datetime)
            else value.isoformat() if isinstance(value, date)
            else value
            for value in values
        )
        self._by_name = dict(zip(self._names, self._values))

    def __getitem__(self, key):
        return self._by_name[key] if isinstance(key, str) else self._values[key]

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return list(self._names)


def _postgres_placeholders(sql):
    """Translate SQLite qmark placeholders without changing quoted literals."""
    output = []
    quote = None
    index = 0
    while index < len(sql):
        char = sql[index]
        if quote:
            output.append(char)
            if char == quote:
                if index + 1 < len(sql) and sql[index + 1] == quote:
                    output.append(sql[index + 1])
                    index += 1
                else:
                    quote = None
        elif char in {"'", '"'}:
            quote = char
            output.append(char)
        elif char == "?":
            output.append("%s")
        else:
            output.append(char)
        index += 1
    return "".join(output)


def _column_name(column):
    return column.name if hasattr(column, "name") else column[0]


def _postgres_sql(sql):
    query = str(sql).strip().rstrip(";")
    if query.upper() == "BEGIN IMMEDIATE":
        return "BEGIN"
    ignored_insert = bool(re.match(r"INSERT\s+OR\s+IGNORE\s+INTO\b", query, re.I))
    if ignored_insert:
        query = re.sub(r"^INSERT\s+OR\s+IGNORE\s+INTO\b", "INSERT INTO", query, count=1, flags=re.I)
    query = re.sub(
        r"instr\(\s*lower\((.*?)\)\s*,\s*lower\(\?\)\s*\)\s*>\s*0",
        r"position(lower(?) in lower(\1)) > 0", query, flags=re.I | re.S,
    )
    query = _postgres_placeholders(query)
    if ignored_insert:
        query += " ON CONFLICT DO NOTHING"
    if re.match(r"^INSERT\s+INTO\b", query, re.I) and not re.search(r"\bRETURNING\b", query, re.I):
        query += " RETURNING id"
    return query


class _PostgresCursor:
    def __init__(self, cursor, returned_row=None):
        self._cursor = cursor
        self._returned_row = returned_row
        self.lastrowid = returned_row["id"] if returned_row is not None else None

    @property
    def rowcount(self):
        return self._cursor.rowcount

    def _row(self, value):
        if value is None:
            return None
        names = [_column_name(column) for column in (self._cursor.description or ())]
        return _HybridRow(names, value)

    def fetchone(self):
        if self._returned_row is not None:
            value, self._returned_row = self._returned_row, None
            return value
        row = self._cursor.fetchone()
        return self._row(row)

    def fetchall(self):
        rows = []
        if self._returned_row is not None:
            rows.append(self._returned_row)
            self._returned_row = None
        rows.extend(self._row(row) for row in self._cursor.fetchall())
        return rows


class _PostgresDatabase:
    def __init__(self, connection, user_id=None, login_email=None):
        self._connection = connection
        self._user_id = user_id
        self._login_email = login_email

    def set_user_id(self, user_id):
        self._user_id = user_id

    def set_login_email(self, email):
        self._login_email = email

    def execute(self, sql, parameters=()):
        query = str(sql).strip()
        try:
            is_begin = query.upper() in {"BEGIN", "BEGIN IMMEDIATE"}
            if is_begin:
                if int(self._connection.info.transaction_status) == 0:
                    self._connection.execute("BEGIN")
                    self._set_user_scope()
                return _PostgresCursor(self._connection.cursor())

            self._set_user_scope()
            statement = _postgres_sql(query)
            cursor = self._connection.execute(statement, tuple(parameters or ()))
            returned = None
            if re.match(r"^INSERT\s+INTO\b", statement, re.I) and re.search(r"\bRETURNING\s+id\s*$", statement, re.I):
                row = cursor.fetchone()
                if row is not None:
                    returned = _HybridRow([_column_name(column) for column in (cursor.description or ())], row)
            return _PostgresCursor(cursor, returned)
        except Exception as exc:
            if _is_postgres_integrity_error(exc):
                detail = "UNIQUE constraint failed" if _is_postgres_unique_error(exc) else "Database integrity constraint failed"
                raise DatabaseIntegrityError(detail) from None
            current_app.logger.warning(
                "PostgreSQL operation failed: error_type=%s sqlstate=%s",
                type(exc).__name__, getattr(exc, "sqlstate", None),
            )
            raise DatabaseUnavailable("The PostgreSQL database request failed. Check the database configuration and retry.") from None

    def _set_user_scope(self):
        cursor = self._connection.execute(
            "SELECT set_config('websecure.user_id', %s, true)",
            ("" if self._user_id is None else str(self._user_id),),
        )
        cursor.close()
        cursor = self._connection.execute(
            "SELECT set_config('websecure.login_email', %s, true)",
            (self._login_email or "",),
        )
        cursor.close()

    def commit(self):
        self._connection.commit()

    def rollback(self):
        self._connection.rollback()

    def close(self):
        self._connection.close()


def _is_postgres_integrity_error(error):
    return type(error).__module__.startswith("psycopg") and type(error).__name__.endswith("Violation")


def _is_postgres_unique_error(error):
    return type(error).__name__ == "UniqueViolation"


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    url TEXT,
    pages_discovered INTEGER NOT NULL DEFAULT 0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    passed_checks INTEGER NOT NULL DEFAULT 0,
    error_message TEXT
);
CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    page_url TEXT NOT NULL,
    check_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    evidence TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    recommended_solution TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    confidence TEXT NOT NULL DEFAULT 'medium',
    dedupe_key TEXT
);
CREATE TABLE IF NOT EXISTS scan_pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    status_code INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    depth INTEGER NOT NULL DEFAULT 0,
    UNIQUE(scan_id, url)
);
CREATE TABLE IF NOT EXISTS scan_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_page_id INTEGER NOT NULL REFERENCES scan_pages(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    is_internal INTEGER NOT NULL DEFAULT 0,
    followed INTEGER NOT NULL DEFAULT 0,
    status_code INTEGER,
    is_broken INTEGER NOT NULL DEFAULT 0,
    skip_reason TEXT
);
CREATE TABLE IF NOT EXISTS scan_forms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    page_id INTEGER NOT NULL REFERENCES scan_pages(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    method TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_form_fields (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    form_id INTEGER NOT NULL REFERENCES scan_forms(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    field_type TEXT NOT NULL,
    required INTEGER NOT NULL DEFAULT 0,
    position INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scanner_comparisons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    custom_findings TEXT NOT NULL DEFAULT '[]',
    zap_findings TEXT NOT NULL DEFAULT '[]',
    common_findings TEXT NOT NULL DEFAULT '[]',
    only_custom_findings TEXT NOT NULL DEFAULT '[]',
    only_zap_findings TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'Pending',
    error_message TEXT,
    progress_stage TEXT NOT NULL DEFAULT 'Initializing scanners',
    websecure_status TEXT NOT NULL DEFAULT 'Pending',
    zap_status TEXT NOT NULL DEFAULT 'Pending',
    websecure_seconds REAL,
    zap_seconds REAL,
    zap_pages_discovered INTEGER NOT NULL DEFAULT 0,
    comparison_seconds REAL,
    total_seconds REAL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_scanner_comparisons_user_created ON scanner_comparisons(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS scanner_comparison_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    comparison_id INTEGER NOT NULL REFERENCES scanner_comparisons(id) ON DELETE CASCADE,
    category TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    affected_url TEXT NOT NULL,
    custom_severity TEXT,
    zap_severity TEXT,
    custom_evidence TEXT,
    zap_evidence TEXT,
    UNIQUE(comparison_id, category, finding_type, affected_url)
);
CREATE TABLE IF NOT EXISTS assistant_conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL DEFAULT 'New conversation',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_assistant_conversations_user_updated
    ON assistant_conversations(user_id, updated_at DESC);
CREATE TABLE IF NOT EXISTS assistant_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES assistant_conversations(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_message TEXT NOT NULL,
    ai_response TEXT NOT NULL,
    related_scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    request_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_assistant_messages_conversation
    ON assistant_messages(conversation_id, id);
CREATE TABLE IF NOT EXISTS autofix_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    original_name TEXT NOT NULL,
    content BLOB NOT NULL,
    sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS autofix_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    finding_id INTEGER REFERENCES scan_findings(id) ON DELETE SET NULL,
    comparison_id INTEGER REFERENCES scanner_comparisons(id) ON DELETE SET NULL,
    file_id INTEGER REFERENCES autofix_files(id) ON DELETE SET NULL,
    vulnerability TEXT NOT NULL,
    affected_url TEXT NOT NULL,
    severity TEXT NOT NULL,
    explanation TEXT NOT NULL,
    fix_summary TEXT NOT NULL,
    vulnerable_code TEXT NOT NULL,
    fixed_code TEXT NOT NULL,
    before_hash TEXT NOT NULL,
    after_hash TEXT,
    backup_content BLOB,
    status TEXT NOT NULL DEFAULT 'Suggested',
    verification_details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    applied_at TEXT,
    verified_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_autofix_history_user_created ON autofix_history(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS background_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_type TEXT NOT NULL CHECK (job_type IN ('scan', 'comparison')),
    comparison_mode TEXT NOT NULL DEFAULT 'rescan' CHECK (comparison_mode IN ('rescan','saved')),
    scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,
    comparison_id INTEGER REFERENCES scanner_comparisons(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending','Running','Retrying','Completed','Dead','Cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    available_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_owner TEXT,
    lease_expires_at TEXT,
    heartbeat_at TEXT,
    cancel_requested_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    terminal_reconciled_at TEXT,
    CHECK ((job_type = 'scan' AND scan_id IS NOT NULL AND comparison_id IS NULL)
        OR (job_type = 'comparison' AND scan_id IS NOT NULL AND comparison_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_background_jobs_claim
ON background_jobs(status, available_at, lease_expires_at, created_at);
CREATE INDEX IF NOT EXISTS idx_background_jobs_user
ON background_jobs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_background_jobs_terminal
ON background_jobs(status, terminal_reconciled_at, updated_at);
"""


def get_db():
    if "db" not in g:
        backend = current_app.config.get("DATABASE_BACKEND", "sqlite")
        if backend == "postgres":
            database_url = current_app.config.get("DATABASE_URL", "")
            if not database_url:
                raise DatabaseUnavailable("Set DATABASE_URL or POSTGRES_URL to the PostgreSQL connection URI.")
            try:
                import psycopg
                connection = psycopg.connect(
                    database_url, autocommit=False, prepare_threshold=None,
                    connect_timeout=5, sslmode="require",
                )
            except Exception as exc:
                current_app.logger.warning("PostgreSQL connection failed: error_type=%s", type(exc).__name__)
                raise DatabaseUnavailable("Could not connect to PostgreSQL. Check the server-side DATABASE_URL/POSTGRES_URL configuration and network access.") from None
            user_id = session.get("user_id") if has_request_context() else None
            g.db = _PostgresDatabase(connection, user_id)
        else:
            g.db = sqlite3.connect(current_app.config["DATABASE_PATH"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def set_db_user(db, user_id):
    """Set the transaction-local row-security identity for a worker context."""
    setter = getattr(db, "set_user_id", None)
    if setter:
        setter(user_id)


def set_db_login_email(db, email):
    """Limit the anonymous login lookup to one submitted email address."""
    setter = getattr(db, "set_login_email", None)
    if setter:
        setter(email)


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    if current_app.config.get("DATABASE_BACKEND", "sqlite") == "postgres":
        raise DatabaseUnavailable("PostgreSQL schema changes are manual. Apply the checked-in SQL migration before using the database.")
    db.executescript(SCHEMA)
    columns = {row["name"] for row in db.execute("PRAGMA table_info(scans)")}
    migrations = {
        "url": "ALTER TABLE scans ADD COLUMN url TEXT",
        "pages_discovered": "ALTER TABLE scans ADD COLUMN pages_discovered INTEGER NOT NULL DEFAULT 0",
        "findings_count": "ALTER TABLE scans ADD COLUMN findings_count INTEGER NOT NULL DEFAULT 0",
        "passed_checks": "ALTER TABLE scans ADD COLUMN passed_checks INTEGER NOT NULL DEFAULT 0",
        "error_message": "ALTER TABLE scans ADD COLUMN error_message TEXT",
        "crawl_progress": "ALTER TABLE scans ADD COLUMN crawl_progress INTEGER NOT NULL DEFAULT 0",
        "crawl_pages_done": "ALTER TABLE scans ADD COLUMN crawl_pages_done INTEGER NOT NULL DEFAULT 0",
        "crawl_current_url": "ALTER TABLE scans ADD COLUMN crawl_current_url TEXT",
        "crawl_message": "ALTER TABLE scans ADD COLUMN crawl_message TEXT",
        "crawl_max_pages": "ALTER TABLE scans ADD COLUMN crawl_max_pages INTEGER NOT NULL DEFAULT 10",
        "crawl_max_depth": "ALTER TABLE scans ADD COLUMN crawl_max_depth INTEGER NOT NULL DEFAULT 2",
        "crawler_error": "ALTER TABLE scans ADD COLUMN crawler_error TEXT",
    }
    for column, statement in migrations.items():
        if column not in columns:
            db.execute(statement)
    finding_columns = {row["name"] for row in db.execute("PRAGMA table_info(scan_findings)")}
    finding_migrations = {
        "user_id": "ALTER TABLE scan_findings ADD COLUMN user_id INTEGER REFERENCES users(id)",
        "description": "ALTER TABLE scan_findings ADD COLUMN description TEXT NOT NULL DEFAULT ''",
        "recommended_solution": "ALTER TABLE scan_findings ADD COLUMN recommended_solution TEXT NOT NULL DEFAULT ''",
        "detected_at": "ALTER TABLE scan_findings ADD COLUMN detected_at TEXT",
        "confidence": "ALTER TABLE scan_findings ADD COLUMN confidence TEXT NOT NULL DEFAULT 'medium'",
        "dedupe_key": "ALTER TABLE scan_findings ADD COLUMN dedupe_key TEXT",
    }
    for column, statement in finding_migrations.items():
        if column not in finding_columns:
            db.execute(statement)
    db.execute("UPDATE scan_findings SET user_id = (SELECT user_id FROM scans WHERE scans.id = scan_findings.scan_id) "
               "WHERE user_id IS NULL")
    db.execute("UPDATE scan_findings SET detected_at = CURRENT_TIMESTAMP WHERE detected_at IS NULL")
    db.execute("UPDATE scan_findings SET description = 'A passive security check observed this condition.' "
               "WHERE description = '' OR description IS NULL")
    db.execute("UPDATE scan_findings SET recommended_solution = 'Review the evidence and configure the related security control.' "
               "WHERE recommended_solution = '' OR recommended_solution IS NULL")
    db.execute("UPDATE scan_findings SET confidence = 'High' WHERE confidence IS NULL OR confidence = ''")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_findings_dedupe "
               "ON scan_findings(scan_id, dedupe_key) WHERE dedupe_key IS NOT NULL")
    db.execute("UPDATE scans SET url = target WHERE url IS NULL")
    comparison_columns = {row["name"] for row in db.execute("PRAGMA table_info(scanner_comparisons)")}
    comparison_migrations = {
        "progress_stage": "ALTER TABLE scanner_comparisons ADD COLUMN progress_stage TEXT NOT NULL DEFAULT 'Initializing scanners'",
        "websecure_status": "ALTER TABLE scanner_comparisons ADD COLUMN websecure_status TEXT NOT NULL DEFAULT 'Pending'",
        "zap_status": "ALTER TABLE scanner_comparisons ADD COLUMN zap_status TEXT NOT NULL DEFAULT 'Pending'",
        "websecure_seconds": "ALTER TABLE scanner_comparisons ADD COLUMN websecure_seconds REAL",
        "zap_seconds": "ALTER TABLE scanner_comparisons ADD COLUMN zap_seconds REAL",
        "zap_pages_discovered": "ALTER TABLE scanner_comparisons ADD COLUMN zap_pages_discovered INTEGER NOT NULL DEFAULT 0",
        "comparison_seconds": "ALTER TABLE scanner_comparisons ADD COLUMN comparison_seconds REAL",
        "total_seconds": "ALTER TABLE scanner_comparisons ADD COLUMN total_seconds REAL",
    }
    for column, statement in comparison_migrations.items():
        if column not in comparison_columns:
            db.execute(statement)
    assistant_columns = {row["name"] for row in db.execute("PRAGMA table_info(assistant_messages)")}
    if "request_id" not in assistant_columns:
        db.execute("ALTER TABLE assistant_messages ADD COLUMN request_id TEXT")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_assistant_messages_request_id "
               "ON assistant_messages(user_id, request_id) WHERE request_id IS NOT NULL")
    db.commit()


def init_app(app):
    app.teardown_appcontext(close_db)

    @app.cli.command("init-db")
    def init_db_command():
        init_db()
        click.echo("Initialized WebSecure AI database.")

    if app.config.get("DATABASE_BACKEND", "sqlite") != "postgres":
        with app.app_context():
            init_db()
            db = get_db()
            job_columns = {row["name"] for row in db.execute("PRAGMA table_info(background_jobs)")}
            if "comparison_mode" not in job_columns:
                db.execute("ALTER TABLE background_jobs ADD COLUMN comparison_mode TEXT NOT NULL DEFAULT 'rescan'")
            if "terminal_reconciled_at" not in job_columns:
                db.execute("ALTER TABLE background_jobs ADD COLUMN terminal_reconciled_at TEXT")
            db.commit()

