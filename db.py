import sqlite3

import click
from flask import current_app, g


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
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE_PATH"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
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

    with app.app_context():
        init_db()

