"""Unit tests for PostgreSQL SQL translation and backend detection (no PG server required)."""
from __future__ import annotations

from agentpassport.db_postgres import PostgresDatabase, pg_available, translate_sqlite_sql_for_postgres


def test_translate_placeholders_and_pragma():
    assert translate_sqlite_sql_for_postgres("SELECT * FROM agents WHERE id = ?") == "SELECT * FROM agents WHERE id = %s"
    assert translate_sqlite_sql_for_postgres("PRAGMA foreign_keys=ON") == "SELECT 1"
    assert "TEXT PRIMARY KEY" in translate_sqlite_sql_for_postgres("id INTEGER PRIMARY KEY")


def test_postgres_detection_and_driver():
    # psycopg is not installed in the default dev environment; adapter raises a clear error.
    if not pg_available():
        try:
            PostgresDatabase("postgresql://user:pass@localhost:5432/ap")
            raise AssertionError("expected RuntimeError without psycopg")
        except RuntimeError as exc:
            assert "psycopg" in str(exc)
    else:
        assert pg_available() is True
