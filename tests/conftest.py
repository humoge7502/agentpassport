"""Shared pytest fixtures and helpers for AgentPassport tests."""

from __future__ import annotations

import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentpassport.api.app import create_app  # noqa: E402
from agentpassport.gateway import REQUEST_DOMAIN as SIGNING_MESSAGE_PREFIX  # noqa: E402


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def now_iso() -> str:
    return _iso(datetime.now(timezone.utc))


def future_iso(seconds: int = 3600) -> str:
    return _iso(datetime.now(timezone.utc) + timedelta(seconds=seconds))


class Ids:
    """Deterministic-ish unique values for tests."""

    @staticmethod
    def email(prefix: str = "user") -> str:
        return f"{prefix}-{secrets.token_hex(4)}@example.test"


@pytest.fixture()
def platform():
    from agentpassport.config import Settings
    from agentpassport.platform import Platform

    settings = Settings(database_path=":memory:", signup_enabled=True, rate_limit_per_minute=5000)
    p = Platform(settings)
    yield p
    p.close()


@pytest.fixture()
def app(platform):
    return create_app(platform.settings, platform)


@pytest.fixture()
def client(app):
    with TestClient(app) as c:
        yield c


class Helper:
    def __init__(self, client: TestClient):
        self.client = client

    # ------------------------------------------------------------------ console helpers

    def register_org(self, name: str = "Acme Robotics") -> dict[str, Any]:
        r = self.client.post("/api/v1/auth/register", json={
            "org_name": name, "email": Ids.email("owner"), "password": "correct-horse-battery", "name": "Owner",
        })
        assert r.status_code == 201, r.text
        data = r.json()
        data["headers"] = {"Authorization": f"Bearer {data['session_token']}"}
        return data

    def create_tool(self, org: dict, name: str = "payments.charge", **extra) -> dict[str, Any]:
        body = {"name": name, "description": f"test tool {name}", "handler_type": "builtin", **extra}
        r = self.client.post("/api/v1/tools", json=body, headers=org["headers"])
        assert r.status_code == 201, r.text
        return r.json()

    def register_agent(self, org: dict, name: str = "Procurement Agent", **extra) -> dict[str, Any]:
        r = self.client.post("/api/v1/agents", json={"name": name, **extra}, headers=org["headers"])
        assert r.status_code == 201, r.text
        return r.json()

    def issue_capability(self, org: dict, agent_id: str, actions: list[str], resources: list[str],
                         constraints: dict | None = None, expires_in_seconds: int = 3600, max_depth: int = 0,
                         expect: int = 201) -> dict[str, Any]:
        r = self.client.post("/api/v1/capabilities", json={
            "subject_agent_id": agent_id, "actions": actions, "resources": resources,
            "constraints": constraints or {}, "expires_in_seconds": expires_in_seconds, "max_depth": max_depth,
        }, headers=org["headers"])
        assert r.status_code == expect, r.text
        return r.json()

    def add_policy(self, org: dict, name: str, definition: dict[str, Any], expect: int = 201) -> dict[str, Any]:
        r = self.client.post("/api/v1/policies", json={"name": name, "definition": definition}, headers=org["headers"])
        assert r.status_code == expect, r.text
        return r.json()

    def allow_payments_policy(self, org: dict, name: str = "allow-payments", **overrides) -> dict[str, Any]:
        definition = {
            "effect": "ALLOW", "priority": 100, "actions": ["payments.*"], "resources": ["tool:payments.*"],
            "conditions": {"environments": ["production"], "amount_lt": "1000"}, "reason_code": "POLICY_ALLOW_PAYMENTS",
        }
        definition.update(overrides)
        return self.add_policy(org, name, definition)

    # ------------------------------------------------------------------ agent request signing

    def sign_execute(self, creds: dict[str, Any], action: str, resource: str, *, params: dict | None = None,
                     amount: str | None = None, currency: str | None = None, purpose: str | None = None,
                     environment: str | None = "production", approval_id: str | None = None,
                     capability_id: str | None = None, nonce: str | None = None,
                     timestamp: str | None = None, key_id: str | None = None,
                     private_key: str | None = None, agent_id: str | None = None) -> dict[str, Any]:
        from agentpassport.crypto import canonical_json, load_private_key, sign_bytes

        payload = {
            "agent_id": agent_id or creds["agent_id"], "key_id": key_id or creds["key_id"],
            "timestamp": timestamp or now_iso(), "nonce": nonce or secrets.token_hex(12),
            "action": action, "resource": resource, "params": params or {}, "amount": amount, "currency": currency,
            "purpose": purpose, "environment": environment, "approval_id": approval_id, "capability_id": capability_id,
        }
        priv = load_private_key(private_key or creds["private_key"])
        msg = SIGNING_MESSAGE_PREFIX + canonical_json(payload)
        payload["signature"] = sign_bytes(priv, msg)
        return payload

    def execute(self, creds: dict[str, Any], action: str, resource: str, **kw) -> Any:
        body = self.sign_execute(creds, action, resource, **kw)
        return self.client.post("/v1/gateway/execute", json=body)

    def onboard_payments_agent(self, org: dict | None = None, *, constraints: dict | None = None,
                               policy: bool = True, tool: bool = True) -> dict[str, Any]:
        """Standard fixture: org + tool + agent + capability (+ allow policy). Returns context dict."""
        org = org or self.register_org()
        if tool:
            self.create_tool(org, "payments.charge")
        agent = self.register_agent(org)
        creds = agent["credentials"]
        cap = self.issue_capability(
            org, creds["agent_id"], ["payments.charge"], ["tool:payments.charge"],
            constraints=constraints if constraints is not None else {"max_amount": "500.00", "currency": "USD",
                                                                      "environments": ["production"]},
        )
        if policy:
            self.allow_payments_policy(org)
        return {"org": org, "agent": agent["agent"], "creds": creds, "capability": cap}

    def decide_approval(self, org: dict, approval_id: str, decision: str = "approved", reason: str = "ok") -> dict:
        r = self.client.post(f"/api/v1/approvals/{approval_id}/decide",
                             json={"decision": decision, "reason": reason}, headers=org["headers"])
        return r


@pytest.fixture()
def h(client) -> Helper:
    return Helper(client)
