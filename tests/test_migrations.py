"""Database migrations, persistence across restarts, and readiness checks."""

from __future__ import annotations

import sqlite3

from agentpassport.config import Settings
from agentpassport.db import Database
from agentpassport.platform import Platform


def test_migrations_apply_once_and_persist(tmp_path):
    db_path = str(tmp_path / "ap.db")
    settings = Settings(database_path=db_path)
    p1 = Platform(settings)
    with p1.db.read() as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
        user_cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
    assert "agents" in tables and "evidence_records" in tables and "decisions" in tables
    assert "oidc_configs" in tables and "scim_tokens" in tables and "retention_runs" in tables
    assert "mfa_secret_enc" in user_cols and "mfa_enabled" in user_cols
    assert versions == [1, 2]
    p1.close()

    # Re-open: migrations are not re-applied and data survives.
    db = Database(db_path)
    assert db.migrate() == []  # nothing new to apply
    p2 = Platform(settings, db)
    with p2.db.read() as conn:
        assert [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")] == [1, 2]
    p2.close()


def test_foreign_keys_and_tenant_indexes_enforced(tmp_path):
    db_path = str(tmp_path / "ap2.db")
    settings = Settings(database_path=db_path)
    p = Platform(settings)
    with p.db.transaction() as conn:
        # FK: agent with unknown org must fail
        try:
            conn.execute(
                "INSERT INTO agents(id, org_id, name, status, issuer_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                ("agt_x", "org_missing", "x", "ACTIVE", "isr_missing", "t", "t"),
            )
            raised = False
        except sqlite3.IntegrityError:
            raised = True
        assert raised
    with p.db.read() as conn:
        indexes = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert "idx_agents_org_status" in indexes
    assert "idx_evidence_org_type" in indexes
    assert "idx_decisions_org_time" in indexes
    p.close()


def test_production_config_validation(monkeypatch):
    import pytest

    monkeypatch.setenv("AGENTPASSPORT_ENV", "production")
    monkeypatch.delenv("AGENTPASSPORT_MASTER_KEY", raising=False)
    with pytest.raises(RuntimeError, match="AGENTPASSPORT_MASTER_KEY"):
        Settings.from_env()

    monkeypatch.setenv("AGENTPASSPORT_MASTER_KEY", "x" * 40)
    monkeypatch.setenv("AGENTPASSPORT_SIGNUP_ENABLED", "false")
    s = Settings.from_env()
    assert s.is_production and not s.master_key_is_dev_default and not s.signup_enabled


def test_signup_disabled_blocks_registration(tmp_path):
    from fastapi.testclient import TestClient

    from agentpassport.api.app import create_app

    settings = Settings(database_path=str(tmp_path / "closed.db"), signup_enabled=False)
    app = create_app(settings, Platform(settings))
    with TestClient(app) as c:
        r = c.post("/api/v1/auth/register", json={
            "org_name": "X", "email": "x@example.test", "password": "password-12345", "name": "X"})
        assert r.status_code == 400
        assert r.json()["error"]["code"] == "signup_disabled"
