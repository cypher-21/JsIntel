"""SQLite database connection and schema management."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

from jsintel.core.config import settings

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id            TEXT PRIMARY KEY,
    status        TEXT NOT NULL DEFAULT 'pending',
    urls          TEXT NOT NULL DEFAULT '[]',
    total_urls    INTEGER NOT NULL DEFAULT 0,
    processed_urls INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    completed_at  TEXT
);

CREATE TABLE IF NOT EXISTS js_files (
    id                  TEXT PRIMARY KEY,
    url                 TEXT NOT NULL,
    raw_content         TEXT NOT NULL DEFAULT '',
    normalized_content  TEXT NOT NULL DEFAULT '',
    size                INTEGER NOT NULL DEFAULT 0,
    content_hash        TEXT NOT NULL DEFAULT '',
    scan_id             TEXT NOT NULL,
    downloaded_at       TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id            TEXT PRIMARY KEY,
    category      TEXT NOT NULL,
    detector      TEXT NOT NULL,
    value         TEXT NOT NULL,
    context       TEXT NOT NULL DEFAULT '',
    line_number   INTEGER NOT NULL DEFAULT 0,
    source_url    TEXT NOT NULL DEFAULT '',
    risk_score    INTEGER NOT NULL DEFAULT 1,
    risk_label    TEXT NOT NULL DEFAULT 'info',
    suggestion    TEXT NOT NULL DEFAULT '',
    is_duplicate  INTEGER NOT NULL DEFAULT 0,
    scan_id       TEXT NOT NULL DEFAULT '',
    js_file_id    TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_risk_score ON findings(risk_score);
CREATE INDEX IF NOT EXISTS idx_findings_source_url ON findings(source_url);
CREATE INDEX IF NOT EXISTS idx_js_files_scan_id ON js_files(scan_id);
"""


def get_db_path() -> Path:
    """Return the path to the SQLite database, ensuring parent dirs exist."""
    settings.ensure_dirs()
    return settings.db_path


def init_db(db_path: Path | None = None) -> None:
    """Create the database schema if it doesn't already exist."""
    path = db_path or get_db_path()
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA_SQL)
        # Enable WAL mode for better concurrency
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.commit()
    finally:
        conn.close()


@contextmanager
def get_connection(db_path: Path | None = None) -> Generator[sqlite3.Connection, None, None]:
    """Context manager for a database connection with auto-commit."""
    path = db_path or get_db_path()
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
