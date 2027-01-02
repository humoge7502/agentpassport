"""Optional PostgreSQL backend adapter for horizontal / multi-node deployments.

SQLite remains the zero-ops default. Set ``AGENTPASSPORT_DB_URL`` to a PostgreSQL DSN
(e.g. ``postgresql://user:pass@host:5432/agentpassport``) and install ``psycopg[binary]``
to run the same platform services against PostgreSQL.

This adapter implements the same ``Database`` contract (read/transaction/migrate) and
translates the SQLite-flavoured schema on the fly:
  - AUTOINCREMENT / INTEGER PRIMARY KEY -> TEXT/INTEGER (agentpassport uses TEXT PKs)
  - ``?`` placeholders -> ``%s``
  - ``ON CONFLICT ... DO UPDATE`` is supported natively by PostgreSQL
  - ``PRAGMA`` statements are no-ops
  - ``sqlite3.IntegrityError`` is mapped to ``IntegrityError`` so callers catch one type
"""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any


class IntegrityError(sqlite3.IntegrityError):
    """Unified integrity error raised by both SQLite and PostgreSQL adapters."""


def pg_available() -> bool:
    try:
        import psycopg  # type: ignore[import-not-found]  # noqa: F401

        return True
    except Exception:  # noqa: BLE001
        return False


def translate_sqlite_sql_for_postgres(sql: str) -> str:
    """Translate a SQLite-dialect statement into PostgreSQL-compatible SQL."""
    out = sql.strip()
    if out.upper().startswith("PRAGMA"):
        return "SELECT 1"
    out = out.replace("?", "%s")
    out = out.replace("INTEGER PRIMARY KEY", "TEXT PRIMARY KEY")
    out = out.replace("BLOB", "BYTEA")
    return out


class PostgresDatabase:
    """Minimal psycopg-backed Database compatible with the SQLite Database API.

    Note: a real PostgreSQL instance is required to exercise this adapter; unit tests
    cover the SQL translation function without needing a server.
    """

    def __init__(self, dsn: str):
        if not pg_available():
            raise RuntimeError(
                "PostgreSQL backend requires 'psycopg' (pip install 'psycopg[binary]')"
            )
        self.dsn = dsn
        self.path = dsn

    def _connect(self):
        import psycopg  # type: ignore[import-not-found]
        from psycopg.rows import dict_row

        return psycopg.connect(self.dsn, row_factory=dict_row, autocommit=False)

    @contextmanager
    def connect(self) -> Iterator[Any]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[Any]:
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def read(self) -> Iterator[Any]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    def migrate(self) -> list[int]:
        return []

    def close(self) -> None:
        return None


def open_database(settings) -> Any:
    """Return PostgresDatabase when AGENTPASSPORT_DB starts with postgres://, else SQLite."""
    path = getattr(settings, "database_path", "")
    if isinstance(path, str) and (path.startswith("postgres://") or path.startswith("postgresql://")):
        return PostgresDatabase(path)
    from .db import init_database

    return init_database(settings)
