"""Tool registry and mediated execution with SSRF-safe HTTP handlers.

Builtin tools are deterministic local simulations for development and tests
(they return synthetic results and are labelled as such). HTTP tools call a
real remote endpoint under an allowlist, HTTPS-only and private-IP blocking.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from .crypto import sha256_hex
from .db import Database, iso, j, pj
from .errors import ConflictError, NotFoundError, ValidationError
from .ids import new_id

MAX_RESPONSE_BYTES = 64 * 1024
DEFAULT_HTTP_TIMEOUT = 5.0


def _host_is_public(hostname: str) -> tuple[bool, str]:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        return False, f"dns resolution failed: {exc}"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False, f"host resolves to non-public address {ip}"
    return True, ""


class ToolService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    def _validate_http_config(self, config: dict[str, Any]) -> dict[str, Any]:
        url = config.get("url")
        if not url:
            raise ValidationError("http tool requires config.url")
        parsed = urlparse(url)
        if parsed.scheme != "https":
            raise ValidationError("http tools must use https")
        if not parsed.hostname:
            raise ValidationError("http tool url has no host")
        allowed = config.get("allowed_hosts")
        if allowed is not None and parsed.hostname not in allowed:
            raise ValidationError("tool url host must be listed in config.allowed_hosts")
        timeout = float(config.get("timeout_s", DEFAULT_HTTP_TIMEOUT))
        if not (0.5 <= timeout <= 30):
            raise ValidationError("timeout_s must be between 0.5 and 30")
        return {"url": url, "method": str(config.get("method", "POST")).upper(), "allowed_hosts": allowed,
                "timeout_s": timeout, "headers": config.get("headers", {})}

    def register(self, org_id: str, req, *, actor) -> dict[str, Any]:
        config = dict(req.config or {})
        if req.handler_type == "http":
            config = self._validate_http_config(config)
        else:
            config = {}
        with self.db.transaction() as conn:
            if conn.execute("SELECT 1 FROM tools WHERE org_id = ? AND name = ?", (org_id, req.name)).fetchone():
                raise ConflictError(f"tool {req.name!r} already exists")
            tid = new_id("tol")
            conn.execute(
                "INSERT INTO tools(id, org_id, name, description, handler_type, config, risk_level, status, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (tid, org_id, req.name, req.description, req.handler_type, j(config), req.risk_level, "active", iso()),
            )
            self.p.ledger.append(
                conn, org_id, "tool.registered",
                {"tool_id": tid, "name": req.name, "handler_type": req.handler_type, "risk_level": req.risk_level},
                actor=actor if isinstance(actor, tuple) else (getattr(actor, "actor_type", "system"), getattr(actor, "actor_id", "")),
            )
            if hasattr(actor, "actor_type"):
                self.p.control.audit(conn, org_id, actor, "tool.register", "tool", tid, {"name": req.name})
        return {"id": tid, "name": req.name, "description": req.description, "handler_type": req.handler_type,
                "config": config, "risk_level": req.risk_level, "status": "active"}

    def list(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM tools WHERE org_id = ? ORDER BY created_at DESC", (org_id,)).fetchall()
        return [
            {"id": r["id"], "name": r["name"], "description": r["description"], "handler_type": r["handler_type"],
             "config": pj(r["config"], {}), "risk_level": r["risk_level"], "status": r["status"],
             "created_at": r["created_at"]}
            for r in rows
        ]

    def get_by_name(self, org_id: str, name: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute("SELECT * FROM tools WHERE org_id = ? AND name = ?", (org_id, name)).fetchone()
        if not r:
            return None
        return {"id": r["id"], "name": r["name"], "description": r["description"], "handler_type": r["handler_type"],
                "config": pj(r["config"], {}), "risk_level": r["risk_level"], "status": r["status"]}

    # ------------------------------------------------------------------ execution

    def execute(self, org_id: str, tool: dict[str, Any], params: dict[str, Any], context: dict[str, Any]) -> tuple[str, dict[str, Any], str | None]:
        """Returns (outcome, result, error_code). Never raises for tool-side failures."""
        started = time.perf_counter()
        if tool["status"] != "active":
            return "failed", {"error": "TOOL_DISABLED"}, "TOOL_DISABLED"
        try:
            if tool["handler_type"] == "http":
                result = self._execute_http(tool, params, context)
            else:
                result = self._execute_builtin(tool["name"], params, context)
            return "succeeded", result, None
        except httpx.TimeoutException:
            return "failed", {"error": "TOOL_TIMEOUT"}, "TOOL_TIMEOUT"
        except httpx.HTTPError as exc:
            return "failed", {"error": "TOOL_HTTP_ERROR", "detail": str(exc)[:200]}, "TOOL_HTTP_ERROR"
        except ValidationError as exc:
            return "failed", {"error": exc.code, "detail": exc.message[:200]}, exc.code
        except Exception as exc:  # noqa: BLE001
            return "failed", {"error": "TOOL_ERROR", "detail": str(exc)[:200]}, "TOOL_ERROR"

    def _execute_http(self, tool: dict[str, Any], params: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        cfg = tool["config"]
        parsed = urlparse(cfg["url"])
        allowed = cfg.get("allowed_hosts")
        if allowed is not None and parsed.hostname not in allowed:
            raise ValidationError("host not in allowlist")
        ok, reason = _host_is_public(parsed.hostname or "")
        if not ok:
            raise ValidationError(f"blocked by SSRF protection: {reason}", code="SSRF_BLOCKED")
        headers = {"content-type": "application/json", "user-agent": "agentpassport-gateway/0.1"}
        headers.update({str(k): str(v) for k, v in (cfg.get("headers") or {}).items()})
        headers["x-agentpassport-agent"] = str(context.get("agent_id", ""))
        headers["x-agentpassport-decision"] = str(context.get("decision_id", ""))
        timeout = float(cfg.get("timeout_s", DEFAULT_HTTP_TIMEOUT))
        method = cfg.get("method", "POST")
        if method == "GET":
            resp = httpx.get(cfg["url"], params=params, headers=headers, timeout=timeout, follow_redirects=False)
        else:
            resp = httpx.request(method, cfg["url"], json=params, headers=headers, timeout=timeout, follow_redirects=False)
        body = resp.content[:MAX_RESPONSE_BYTES]
        try:
            payload = json.loads(body)
        except Exception:  # noqa: BLE001
            payload = {"text": body.decode("utf-8", errors="replace")[:2000]}
        return {"status_code": resp.status_code, "body": payload, "body_sha256": sha256_hex(resp.content)}

    # ------------------------------------------------------------------ builtin tools (deterministic simulations)

    def _execute_builtin(self, name: str, params: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if name == "payments.charge":
            amount = params.get("amount", context.get("amount"))
            if amount is None:
                raise ValidationError("payments.charge requires amount")
            currency = params.get("currency", context.get("currency") or "USD")
            return {"status": "succeeded", "charge_id": "ch_" + new_id("x", 16), "amount": str(amount),
                    "currency": currency, "simulated": True}
        if name == "payments.refund":
            if params.get("amount") is None:
                raise ValidationError("payments.refund requires amount")
            return {"status": "succeeded", "refund_id": "re_" + new_id("x", 16), "amount": str(params["amount"]),
                    "simulated": True}
        if name == "crm.read_contact":
            email = params.get("email", "unknown@example.invalid")
            return {"email": email, "name": "Contact " + sha256_hex(str(email).encode())[:6],
                    "plan": "business", "simulated": True}
        if name == "email.send":
            return {"status": "sent", "message_id": "msg_" + new_id("x", 16), "to": params.get("to", ""),
                    "simulated": True}
        if name == "files.read":
            path = str(params.get("path", "unknown"))
            return {"path": path, "content_hash": sha256_hex(path.encode()), "size": len(path), "simulated": True}
        if name == "deploy.production":
            return {"status": "deployed", "deployment_id": "dep_" + new_id("x", 16),
                    "version": params.get("version", "unknown"), "simulated": True}
        # Generic registered builtin: echo the parameters so integrations can wire local stubs.
        return {"status": "ok", "tool": name, "echo": params, "simulated": True}

    def is_builtin_known(self, name: str) -> bool:
        return name in {"payments.charge", "payments.refund", "crm.read_contact", "email.send", "files.read",
                        "deploy.production"}
