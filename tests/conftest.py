"""Shared pytest fixtures."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

import pytest


SAMPLE_DIR = Path(__file__).parent / "sample_data"


@pytest.fixture
def sample_app_js() -> str:
    """Return the content of sample_app.js."""
    return (SAMPLE_DIR / "sample_app.js").read_text(encoding="utf-8")


@pytest.fixture
def sample_clean_js() -> str:
    """Return the content of sample_clean.js (no findings expected)."""
    return (SAMPLE_DIR / "sample_clean.js").read_text(encoding="utf-8")


@pytest.fixture
def sample_minified_js() -> str:
    """Return the content of sample_minified.js."""
    return (SAMPLE_DIR / "sample_minified.js").read_text(encoding="utf-8")


@pytest.fixture
def tmp_db(tmp_path) -> Path:
    """Create a temporary SQLite database with schema."""
    from jsintel.db.database import init_db
    db_path = tmp_path / "test.db"
    init_db(db_path)
    return db_path
