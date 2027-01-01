"""AgentPassport Python SDK client.

Signing format (must match the server exactly):
  message = b"agentpassport-request-v1\\n" + canonical_json(payload)
  payload = all 13 signed fields with nulls for unused optionals; no floats.

Capability tokens use the compact format ``apcap.<b64url(payload)>.<b64url(sig)>``
where the signature covers ``b"agentpassport-capability-v1\\n" + canonical_json(payload)``.
"""

from __future__ import annotations

import base64
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REQUEST_DOMAIN = b"agentpassport-request-v1\n"
CAPABILITY_DOMAIN = b"agentpassport-capability-v1\n"
AUTH_DOMAIN = b"agentpassport-auth-v1\n"
SIGNED_FIELDS = (
    "agent_id", "key_id", "timestamp", "nonce", "action", "resource", "params", "amount", "currency",
    "purpose", "environment", "approval_id", "capability_id",
)


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical_json(obj: Any) -> bytes:
    """Canonical JSON identical to the server's encoder (sorted keys, compact, no floats)."""
    def check(v: Any) -> None:
        if isinstance(v, float):
            raise TypeError("floats are not allowed in signed payloads; use decimal strings")
        if isinstance(v, dict):
            for k, val in v.items():
                if not isinstance(k, str):
                    raise TypeError("object keys must be strings")
                check(val)
        elif isinstance(v, (list, tuple)):
            for item in v:
                check(item)

    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _now_iso(dt: datetime | None = None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _load_private(private_key_b64: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64))


def _public_b64(priv: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization
    return _b64e(priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw))


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, detail: Any = None):
        super().__init__(f"{code}: {message} (HTTP {status})")
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail


@dataclass
class AgentCredentials:
    agent_id: str
    key_id: str
    public_key: str
    private_key: str

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentCredentials":
        return cls(agent_id=d["agent_id"], key_id=d["key_id"], public_key=d["public_key"], private_key=d["private_key"])

    def to_dict(self) -> dict[str, str]:
        return {"agent_id": self.agent_id, "key_id": self.key_id, "public_key": self.public_key,
                "private_key": self.private_key}


@dataclass
class AgentRegistration:
    agent: dict[str, Any]
    credentials: AgentCredentials
    identity_document: dict[str, Any]

    @property
    def agent_id(self) -> str:
        return self.agent["id"]


@dataclass
class ExecutionResult:
    status_code: int
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status_code == 200 and bool(self.data.get("allowed"))

    @property
    def allowed(self) -> bool:
        return bool(self.data.get("allowed"))

    @property
    def status(self) -> str:
        return str(self.data.get("status") or ("allowed" if self.allowed else "error"))

    @property
    def decision(self) -> dict[str, Any]:
        return self.data.get("decision", {})

    @property
    def receipt(self) -> dict[str, Any] | None:
        return self.data.get("receipt")

    @property
    def result(self) -> dict[str, Any] | None:
        return self.data.get("result")

    @property
    def approval(self) -> dict[str, Any] | None:
        return self.data.get("approval")

    @property
    def error(self) -> dict[str, Any]:
        return self.data.get("error", {})


def sign_request_payload(creds: AgentCredentials, action: str, resource: str, *, params: dict | None = None,
                         amount: str | None = None, currency: str | None = None, purpose: str | None = None,
                         environment: str | None = None, approval_id: str | None = None,
                         capability_id: str | None = None, nonce: str | None = None,
                         timestamp: str | None = None) -> dict[str, Any]:
    """Build the signed gateway request body for an agent action."""
    payload = {
        "agent_id": creds.agent_id, "key_id": creds.key_id, "timestamp": timestamp or _now_iso(),
        "nonce": nonce or secrets.token_hex(16), "action": action, "resource": resource, "params": params or {},
        "amount": amount, "currency": currency, "purpose": purpose, "environment": environment,
        "approval_id": approval_id, "capability_id": capability_id,
    }
    message = REQUEST_DOMAIN + canonical_json(payload)
    payload["signature"] = _b64e(_load_private(creds.private_key).sign(message))
    return payload


def decode_capability_token(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "apcap":
        raise ValueError("malformed capability token")
    return json.loads(_b64d(parts[1]))


def _encode_capability(payload: dict[str, Any], private_key_b64: str) -> str:
    body = _b64e(canonical_json(payload))
    sig = _b64e(_load_private(private_key_b64).sign(CAPABILITY_DOMAIN + canonical_json(payload)))
    return f"apcap.{body}.{sig}"


class AgentPassportClient:
    """Synchronous client for one AgentPassport deployment.

    Console authentication uses either a session token (``register_org``/``login``)
    or an API key. Agent-side operations take explicit :class:`AgentCredentials`.
    """

    def __init__(self, base_url: str = "http://127.0.0.1:8000", *, api_key: str | None = None,
                 session_token: str | None = None, timeout: float = 30.0, transport: httpx.BaseTransport | None = None):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.session_token = session_token
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout, transport=transport)

    # ------------------------------------------------------------------ transport

    def _headers(self) -> dict[str, str]:
        token = self.session_token or self.api_key
        return {"Authorization": f"Bearer {token}"} if token else {}

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None, *, auth: bool = True,
              expect_ok: bool = True) -> tuple[int, dict[str, Any]]:
        headers = self._headers() if auth else {}
        resp = self._client.request(method, path, json=body, headers=headers)
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            data = {"raw": resp.text}
        if expect_ok and resp.status_code >= 400:
            err = data.get("error", {}) if isinstance(data, dict) else {}
            raise ApiError(resp.status_code, err.get("code", "error"), err.get("message", resp.text[:200]),
                           err.get("detail"))
        return resp.status_code, data

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AgentPassportClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ auth

    @classmethod
    def register_org(cls, base_url: str, *, org_name: str, email: str, password: str, name: str,
                     **kwargs: Any) -> "AgentPassportClient":
        client = cls(base_url, **kwargs)
        _, data = client._call("POST", "/api/v1/auth/register",
                               {"org_name": org_name, "email": email, "password": password, "name": name}, auth=False)
        client.session_token = data["session_token"]
        return client

    def login(self, email: str, password: str) -> "AgentPassportClient":
        _, data = self._call("POST", "/api/v1/auth/login", {"email": email, "password": password}, auth=False)
        self.session_token = data["session_token"]
        return self

    def me(self) -> dict[str, Any]:
        return self._call("GET", "/api/v1/auth/me")[1]

    # ------------------------------------------------------------------ tools

    def create_tool(self, name: str, *, handler_type: str = "builtin", description: str = "",
                    config: dict[str, Any] | None = None, risk_level: str = "medium") -> dict[str, Any]:
        body: dict[str, Any] = {"name": name, "handler_type": handler_type, "description": description,
                                "risk_level": risk_level}
        if config is not None:
            body["config"] = config
        return self._call("POST", "/api/v1/tools", body)[1]

    def list_tools(self) -> list[dict[str, Any]]:
        return self._call("GET", "/api/v1/tools")[1]["tools"]

    # ------------------------------------------------------------------ agents

    def register_agent(self, name: str, *, description: str = "", framework: str = "", model: str = "",
                       model_version: str = "", runtime_env: str = "", labels: list[str] | None = None,
                       metadata: dict[str, Any] | None = None, public_key: str | None = None,
                       activate: bool = True) -> AgentRegistration:
        body: dict[str, Any] = {"name": name, "description": description, "framework": framework, "model": model,
                                "model_version": model_version, "runtime_env": runtime_env, "activate": activate}
        if labels:
            body["labels"] = labels
        if metadata:
            body["metadata"] = metadata
        if public_key:
            body["public_key"] = public_key
        _, data = self._call("POST", "/api/v1/agents", body)
        return AgentRegistration(agent=data["agent"], credentials=AgentCredentials.from_dict(data["credentials"]),
                                 identity_document=data["identity_document"])

    def get_agent(self, agent_id: str) -> dict[str, Any]:
        return self._call("GET", f"/api/v1/agents/{agent_id}")[1]

    def list_agents(self) -> list[dict[str, Any]]:
        return self._call("GET", "/api/v1/agents")[1]["agents"]

    def update_agent(self, agent_id: str, **fields: Any) -> dict[str, Any]:
        return self._call("PATCH", f"/api/v1/agents/{agent_id}", fields)[1]

    def suspend_agent(self, agent_id: str, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/api/v1/agents/{agent_id}/suspend", {"reason": reason})[1]

    def activate_agent(self, agent_id: str) -> dict[str, Any]:
        return self._call("POST", f"/api/v1/agents/{agent_id}/activate")[1]

    def revoke_agent(self, agent_id: str, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/api/v1/agents/{agent_id}/revoke", {"reason": reason})[1]

    def archive_agent(self, agent_id: str) -> dict[str, Any]:
        return self._call("POST", f"/api/v1/agents/{agent_id}/archive")[1]

    def rotate_key(self, agent_id: str) -> AgentCredentials:
        _, data = self._call("POST", f"/api/v1/agents/{agent_id}/rotate-key", {})
        return AgentCredentials.from_dict(data["credentials"])

    def reverify_agent(self, agent_id: str, *, continuity: str = "full", note: str = "") -> dict[str, Any]:
        return self._call("POST", f"/api/v1/agents/{agent_id}/reverify", {"continuity": continuity, "note": note})[1]

    def get_trust(self, agent_id: str, action: str | None = None) -> dict[str, Any]:
        path = f"/api/v1/agents/{agent_id}/trust" + (f"?action={action}" if action else "")
        return self._call("GET", path)[1]

    def get_epochs(self, agent_id: str) -> list[dict[str, Any]]:
        return self._call("GET", f"/api/v1/agents/{agent_id}/epochs")[1]["epochs"]

    def get_events(self, agent_id: str) -> list[dict[str, Any]]:
        return self._call("GET", f"/api/v1/agents/{agent_id}/events")[1]["events"]

    def export_agent(self, agent_id: str) -> dict[str, Any]:
        return self._call("GET", f"/api/v1/agents/{agent_id}/export")[1]

    # ------------------------------------------------------------------ capabilities

    def issue_capability(self, subject_agent_id: str, actions: list[str], resources: list[str], *,
                         constraints: dict[str, Any] | None = None, expires_in_seconds: int = 3600,
                         max_depth: int = 0) -> dict[str, Any]:
        body = {"subject_agent_id": subject_agent_id, "actions": actions, "resources": resources,
                "constraints": constraints or {}, "expires_in_seconds": expires_in_seconds, "max_depth": max_depth}
        return self._call("POST", "/api/v1/capabilities", body)[1]

    def revoke_capability(self, capability_id: str, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/api/v1/capabilities/{capability_id}/revoke", {"reason": reason})[1]

    def list_capabilities(self, subject_agent_id: str | None = None) -> list[dict[str, Any]]:
        path = "/api/v1/capabilities" + (f"?subject_agent_id={subject_agent_id}" if subject_agent_id else "")
        return self._call("GET", path)[1]["capabilities"]

    def delegate(self, delegator: AgentCredentials, parent_token: str, subject_agent_id: str, *,
                 actions: list[str] | None = None, resources: list[str] | None = None,
                 constraints: dict[str, Any] | None = None, expires_at: str | None = None,
                 max_depth: int | None = None) -> dict[str, Any]:
        """Sign a child capability (attenuated from ``parent_token``) and register it."""
        parent = decode_capability_token(parent_token)
        child = dict(parent)
        child.update({
            "id": "cap_" + secrets.token_hex(10), "subject_agent_id": subject_agent_id, "issuer_type": "agent",
            "issuer_id": delegator.agent_id, "issuer_public_key": delegator.public_key,
            "actions": actions if actions is not None else parent["actions"],
            "resources": resources if resources is not None else parent["resources"],
            "constraints": constraints if constraints is not None else parent["constraints"],
            "issued_at": _now_iso(), "expires_at": expires_at or parent["expires_at"],
            "delegation_depth": parent["delegation_depth"] + 1,
            "max_depth": parent["max_depth"] if max_depth is None else max_depth,
            "parent_id": parent["id"],
        })
        token = _encode_capability(child, delegator.private_key)
        _, data = self._call("POST", "/v1/gateway/delegate", {"token": token}, auth=False)
        return data

    # ------------------------------------------------------------------ policies

    def create_policy(self, name: str, *, effect: str, actions: list[str] | None = None,
                      resources: list[str] | None = None, conditions: dict[str, Any] | None = None,
                      reason_code: str = "POLICY_RULE", priority: int = 100,
                      agents: list[str] | None = None) -> dict[str, Any]:
        definition: dict[str, Any] = {"effect": effect, "priority": priority, "actions": actions or ["*"],
                                      "resources": resources or ["*"], "conditions": conditions or {},
                                      "reason_code": reason_code}
        if agents is not None:
            definition["agents"] = agents
        return self._call("POST", "/api/v1/policies", {"name": name, "definition": definition})[1]

    def list_policies(self) -> list[dict[str, Any]]:
        return self._call("GET", "/api/v1/policies")[1]["policies"]

    def simulate(self, agent_id: str, action: str, resource: str, *, params: dict[str, Any] | None = None,
                 amount: str | None = None, currency: str | None = None, purpose: str | None = None,
                 environment: str | None = None, capability_id: str | None = None) -> dict[str, Any]:
        body = {"agent_id": agent_id, "action": action, "resource": resource, "params": params or {},
                "amount": amount, "currency": currency, "purpose": purpose, "environment": environment,
                "capability_id": capability_id}
        return self._call("POST", "/api/v1/policies/simulate", body)[1]

    # ------------------------------------------------------------------ gateway (agent side)

    def execute(self, creds: AgentCredentials, action: str, resource: str, *, params: dict[str, Any] | None = None,
                amount: str | None = None, currency: str | None = None, purpose: str | None = None,
                environment: str | None = None, approval_id: str | None = None,
                capability_id: str | None = None, nonce: str | None = None,
                timestamp: str | None = None) -> ExecutionResult:
        body = sign_request_payload(creds, action, resource, params=params, amount=amount, currency=currency,
                                    purpose=purpose, environment=environment, approval_id=approval_id,
                                    capability_id=capability_id, nonce=nonce, timestamp=timestamp)
        status, data = self._call("POST", "/v1/gateway/execute", body, auth=False, expect_ok=False)
        return ExecutionResult(status_code=status, data=data)

    def authenticate(self, creds: AgentCredentials) -> dict[str, Any]:
        """Challenge-response: obtain a short-lived agent token."""
        _, ch = self._call("POST", "/v1/gateway/challenge", {"agent_id": creds.agent_id}, auth=False)
        message = AUTH_DOMAIN + f"{ch['nonce']}\n{creds.agent_id}".encode()
        signature = _b64e(_load_private(creds.private_key).sign(message))
        _, data = self._call("POST", "/v1/gateway/authenticate", {
            "agent_id": creds.agent_id, "key_id": creds.key_id, "challenge_id": ch["challenge_id"],
            "signature": signature}, auth=False)
        return data

    def verify_receipt(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Stateless public verification of a signed execution receipt."""
        return self._call("POST", "/v1/gateway/receipts/verify", {"receipt": receipt}, auth=False)[1]

    # ------------------------------------------------------------------ approvals / evidence / billing

    def list_approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        path = "/api/v1/approvals" + (f"?status={status}" if status else "")
        return self._call("GET", path)[1]["approvals"]

    def decide_approval(self, approval_id: str, decision: str, reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/api/v1/approvals/{approval_id}/decide",
                          {"decision": decision, "reason": reason})[1]

    def verify_evidence(self) -> dict[str, Any]:
        return self._call("GET", "/api/v1/evidence/verify")[1]

    def list_evidence(self, **filters: Any) -> list[dict[str, Any]]:
        query = "&".join(f"{k}={v}" for k, v in filters.items())
        return self._call("GET", "/api/v1/evidence" + (f"?{query}" if query else ""))[1]["records"]

    def export_evidence(self) -> dict[str, Any]:
        return self._call("GET", "/api/v1/evidence/export")[1]

    def verify_receipt_in_tenant(self, receipt_id: str) -> dict[str, Any]:
        return self._call("GET", f"/api/v1/receipts/{receipt_id}/verify")[1]

    def billing(self) -> dict[str, Any]:
        return self._call("GET", "/api/v1/billing")[1]

    def change_plan(self, plan_id: str) -> dict[str, Any]:
        return self._call("POST", "/api/v1/billing/plan", {"plan_id": plan_id})[1]


def default_future_iso(seconds: int = 3600) -> str:
    return _now_iso(datetime.now(timezone.utc) + timedelta(seconds=seconds))
