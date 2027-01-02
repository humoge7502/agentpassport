"""SQLite persistence layer: connection factory, migration runner, small query helpers.

SQLite is a deliberate v1 choice: single-file, zero-ops, fully testable. Every
tenant-owned table carries ``org_id`` and the service layer always filters by it.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Settings

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime | None = None) -> str:
    dt = dt or utcnow()
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def rowa(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class Database:
    def __init__(self, path: str):
        self.path = path
        self._is_memory = path == ":memory:"
        self._memory_conn: sqlite3.Connection | None = None

    def connect(self) -> sqlite3.Connection:
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
                self._memory_conn.row_factory = sqlite3.Row
                self._memory_conn.execute("PRAGMA foreign_keys=ON")
            return self._memory_conn
        conn = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        if self._is_memory:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        else:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            if not self._is_memory:
                conn.close()

    def migrate(self) -> list[int]:
        applied: list[int] = []
        conn = self.connect()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
            )
            done = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations")}
            files = sorted(MIGRATIONS_DIR.glob("*.sql"))
            for f in files:
                try:
                    version = int(f.name.split("_", 1)[0])
                except ValueError:
                    continue
                if version in done:
                    continue
                sql = f.read_text(encoding="utf-8")
                if self._is_memory:
                    conn.executescript(sql)
                    conn.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)", (version, iso()))
                else:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for stmt in _split_sql(sql):
                            conn.execute(stmt)
                        conn.execute(
                            "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)", (version, iso())
                        )
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
                applied.append(version)
        finally:
            if not self._is_memory:
                conn.close()
        return applied


def _split_sql(sql: str) -> list[str]:
    """Split a migration script into statements on ';' at line ends (no procedural SQL used)."""
    stmts: list[str] = []
    buf: list[str] = []
    for line in sql.splitlines():
        stripped = line.strip()
        if stripped.startswith("--") or not stripped:
            continue
        buf.append(line)
        if stripped.endswith(";"):
            stmts.append("\n".join(buf).rstrip(";").strip())
            buf = []
    leftover = "\n".join(buf).strip()
    if leftover:
        stmts.append(leftover)
    return [s for s in stmts if s]


def j(value: Any) -> str:
    """Compact JSON for storage."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def pj(value: str | None, default: Any = None) -> Any:
    if not value:
        return {} if default is None else default
    try:
        return json.loads(value)
    except Exception:
        return {} if default is None else default


def init_database(settings: Settings) -> Database:
    settings.ensure_data_dir()
    db = Database(settings.database_path)
    db.migrate()
    return db
