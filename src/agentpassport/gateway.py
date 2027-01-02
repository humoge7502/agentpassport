"""Runtime enforcement gateway: the primary commercial surface.

Pipeline: authenticate -> validate request -> authority/capability -> policy ->
contextual trust -> risk -> decide -> approval (if required) -> tool execution ->
signed receipt -> evidence.

Every failure path is explicit. UNKNOWN never becomes ALLOW; the gateway fails
closed. Authentication failures are not attributed to an agent (they are
unverified), so they never pollute an agent's trust record.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any

from .crypto import canonical_json, generate_token, hash_token, sha256_hex
from .db import Database, iso, parse_iso, pj, utcnow
from .errors import NotFoundError, QuotaExceededError, ValidationError
from .ids import new_approval_id, new_receipt_id
from .keys import GATEWAY_KEY_ID
from .models import AuthenticateRequest, ExecuteRequest

REQUEST_DOMAIN = b"agentpassport-request-v1\n"
RECEIPT_DOMAIN = b"agentpassport-receipt-v1\n"

SIGNED_FIELDS = (
    "agent_id", "key_id", "timestamp", "nonce", "action", "resource", "params", "amount", "currency",
    "purpose", "environment", "approval_id", "capability_id",
)

RECEIPT_FIELDS = (
    "v", "receipt_id", "org_id", "decision_id", "agent_id", "action", "resource", "outcome",
    "request_hash", "result_hash", "policy_version", "issued_at", "expires_at",
)


def request_message(payload: dict[str, Any]) -> bytes:
    return REQUEST_DOMAIN + canonical_json(payload)


def receipt_message(payload: dict[str, Any]) -> bytes:
    return RECEIPT_DOMAIN + canonical_json(payload)


def signed_payload(req: ExecuteRequest) -> dict[str, Any]:
    return {f: getattr(req, f) for f in SIGNED_FIELDS}


def _err(code: str, message: str, detail: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "detail": detail or {}}}


def _decision_view(d: dict[str, Any]) -> dict[str, Any]:
    return {
        "decision_id": d["decision_id"], "decision": d["decision"], "reason_codes": d["reason_codes"],
        "action": d["action"], "resource": d["resource"], "agent_id": d["agent_id"],
        "policy_version": d.get("policy_version"), "applicable_policies": d.get("applicable_policies", []),
        "trust": d.get("trust", {}), "risk": d.get("risk", {}), "explanation": d.get("explanation", ""),
        "expires_at": d.get("expires_at"), "enforcement_status": d.get("enforcement_status"),
    }


class GatewayService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ public entry point

    def execute(self, req: ExecuteRequest) -> tuple[int, dict[str, Any]]:
        now = utcnow()
        try:
            msg = request_message(signed_payload(req))
        except TypeError as exc:
            raise ValidationError(f"request contains values that cannot be canonicalised (floats are not allowed): {exc}") from exc

        with self.db.read() as conn:
            agent = conn.execute("SELECT * FROM agents WHERE id = ?", (req.agent_id,)).fetchone()
        if not agent:
            return 401, _err("AGENT_UNKNOWN", "agent is not registered")
        org_id = agent["org_id"]

        # 1) authentication (identity proof) — never attributed on failure
        auth_err = self._check_auth(req, msg)
        if auth_err:
            return 401, _err(auth_err[0], auth_err[1])

        # 2) pre-policy checks that we can attribute to an authenticated agent
        precheck: dict[str, str] | None = None
        if agent["status"] != "ACTIVE":
            precheck = {"code": f"AGENT_{agent['status']}", "detail": f"agent status is {agent['status']}"}
        else:
            try:
                ts = parse_iso(req.timestamp)
                skew = abs((now - ts).total_seconds())
            except Exception:  # noqa: BLE001
                skew = 10**9
            if skew > self.p.settings.request_max_skew_seconds:
                precheck = {"code": "REQUEST_TIMESTAMP_OUT_OF_RANGE",
                            "detail": f"timestamp skew {int(min(skew, 10**6))}s exceeds limit"}
        if precheck is None and not self._consume_nonce(org_id, req.agent_id, req.nonce, now):
            self._record_anomaly(org_id, req.agent_id, "NONCE_REPLAY", {"nonce": req.nonce})
            precheck = {"code": "REPLAY_DETECTED", "detail": "nonce has already been used"}
        if precheck is None and not self._rate_limit(req.agent_id, now):
            precheck = {"code": "RATE_LIMITED", "detail": "agent exceeded request rate limit"}

        # 3) authority + capability validation
        authority: dict[str, Any] | None = None
        if precheck is None:
            auth_res = self._select_authority(org_id, req)
            if auth_res["valid"]:
                authority = auth_res
            else:
                precheck = {"code": auth_res["reason_code"], "detail": auth_res["detail"]}

        # 4) decision engine (policy + trust + risk)
        ctx = {"amount": req.amount, "currency": req.currency, "purpose": req.purpose, "environment": req.environment}
        decision = self.p.engine.evaluate(
            org_id, req.agent_id, req.action, req.resource, ctx, authority=authority, precheck_failure=precheck, now=now
        )
        d_view = _decision_view(decision)

        if precheck and precheck["code"] == "RATE_LIMITED":
            self._set_enforcement(decision["decision_id"], "rate_limited")
            return 429, {**_err("RATE_LIMITED", "agent exceeded request rate limit"), "decision": d_view}

        if decision["decision"] in ("DENY", "UNKNOWN"):
            status = "denied" if decision["decision"] == "DENY" else "denied_fail_closed"
            self._set_enforcement(decision["decision_id"], status)
            return 403, {"allowed": False, "status": status, "decision": d_view}

        if decision["decision"] == "REVERIFY":
            self._set_enforcement(decision["decision_id"], "reverify_required")
            return 409, {"allowed": False, "status": "reverify_required", "decision": d_view}

        if decision["decision"] == "HUMAN_APPROVAL":
            return self._handle_approval(org_id, agent, req, decision, now)

        # 5) ALLOW -> execute the protected tool and issue a receipt
        return self._execute_allowed(org_id, agent, req, decision, approval_id=None)

    # ------------------------------------------------------------------ authentication

    def _check_auth(self, req: ExecuteRequest, msg: bytes) -> tuple[str, str] | None:
        if req.signature:
            if not req.key_id:
                return "KEY_ID_REQUIRED", "key_id is required when signing a request"
            if not self.p.identity.verify_signature(req.agent_id, req.key_id, msg, req.signature):
                return "SIGNATURE_INVALID", "request signature is invalid or the key is revoked"
            return None
        if req.agent_token:
            with self.db.read() as conn:
                row = conn.execute(
                    "SELECT * FROM agent_sessions WHERE token_hash = ?", (hash_token(req.agent_token),)
                ).fetchone()
            if not row or row["agent_id"] != req.agent_id:
                return "AGENT_TOKEN_INVALID", "short-lived agent token is invalid"
            if row["revoked_at"] or parse_iso(row["expires_at"]) <= utcnow():
                return "AGENT_TOKEN_EXPIRED", "short-lived agent token has expired"
            return None
        return "AUTH_REQUIRED", "sign the request with the agent key or present a short-lived agent token"

    def create_challenge(self, agent_id: str) -> dict[str, Any]:
        return self.p.identity.create_challenge(agent_id)

    def authenticate(self, req: AuthenticateRequest) -> dict[str, Any]:
        ok = self.p.identity.verify_challenge(req.agent_id, req.key_id, req.challenge_id, req.signature)
        if not ok:
            return {"authenticated": False, "reason_code": "CHALLENGE_INVALID"}
        token = generate_token(24)
        now = utcnow()
        expires_at = iso(_shift(now, self.p.settings.agent_session_ttl_seconds))
        with self.db.transaction() as conn:
            agent = conn.execute("SELECT org_id, status FROM agents WHERE id = ?", (req.agent_id,)).fetchone()
            conn.execute(
                "INSERT INTO agent_sessions(token_hash, agent_id, org_id, created_at, expires_at) VALUES (?,?,?,?,?)",
                (hash_token(token), req.agent_id, agent["org_id"], iso(now), expires_at),
            )
            self.p.ledger.append(
                conn, agent["org_id"], "identity.authenticated",
                {"agent_id": req.agent_id, "key_id": req.key_id, "method": "challenge-response",
                 "session_ttl_seconds": self.p.settings.agent_session_ttl_seconds},
                subject=req.agent_id, actor="gateway",
            )
        return {"authenticated": True, "agent_token": token, "expires_at": expires_at,
                "note": "short-lived credential; still send a fresh nonce and timestamp per request"}

    # ------------------------------------------------------------------ protections

    def _consume_nonce(self, org_id: str, agent_id: str, nonce: str, now) -> bool:
        expires_at = iso(_shift(now, self.p.settings.nonce_ttl_seconds))
        try:
            with self.db.transaction() as conn:
                conn.execute("DELETE FROM nonces WHERE expires_at < ?", (iso(now),))
                conn.execute(
                    "INSERT INTO nonces(agent_id, nonce, created_at, expires_at) VALUES (?,?,?,?)",
                    (agent_id, nonce, iso(now), expires_at),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def _rate_limit(self, agent_id: str, now) -> bool:
        limit = self.p.settings.rate_limit_per_minute
        window = int(now.timestamp() // 60)
        key = f"exec:{agent_id}:{window}"
        with self.db.transaction() as conn:
            row = conn.execute("SELECT count FROM rate_counters WHERE bucket_key = ?", (key,)).fetchone()
            if row:
                if row["count"] >= limit:
                    return False
                conn.execute("UPDATE rate_counters SET count = count + 1 WHERE bucket_key = ?", (key,))
            else:
                conn.execute("DELETE FROM rate_counters WHERE window_start < ?", (window - 5,))
                conn.execute("INSERT INTO rate_counters(bucket_key, window_start, count) VALUES (?,?,1)", (key, window))
        return True

    def _select_authority(self, org_id: str, req: ExecuteRequest) -> dict[str, Any]:
        ctx = {"amount": req.amount, "currency": req.currency, "purpose": req.purpose, "environment": req.environment}
        if req.capability_id:
            res = self.p.capabilities.verify_chain(
                org_id, capability_id=req.capability_id, action=req.action, resource=req.resource, context=ctx
            )
            if not res.valid:
                # Tenant check: a capability id from another org must look like not-found, not forbidden.
                return {"valid": False, "reason_code": res.reason_code, "detail": res.detail}
            # Subject binding: cap.subject_agent_id must equal the authenticated agent, else same-org theft works.
            cap_subject = str((res.capability or {}).get("subject_agent_id", ""))
            if cap_subject != req.agent_id:
                return {"valid": False, "reason_code": "CAPABILITY_NOT_FOUND",
                        "detail": "capability does not belong to the authenticated agent"}
            return {"valid": True, "capability": res.capability, "chain": res.chain}
        caps = self.p.capabilities.capabilities_for_agent(org_id, req.agent_id)
        first_failure: tuple[str, str] | None = None
        for cap in sorted(caps, key=lambda c: (c["delegation_depth"], c["issued_at"])):
            res = self.p.capabilities.verify_chain(
                org_id, capability_id=cap["id"], action=req.action, resource=req.resource, context=ctx
            )
            if res.valid:
                return {"valid": True, "capability": res.capability, "chain": res.chain}
            if first_failure is None:
                first_failure = (res.reason_code, res.detail)
        if first_failure:
            return {"valid": False, "reason_code": first_failure[0], "detail": first_failure[1]}
        return {"valid": False, "reason_code": "CAPABILITY_NOT_FOUND",
                "detail": "agent holds no active capability; issue one before calling the gateway"}

    # ------------------------------------------------------------------ approvals

    def _request_hash(self, req: ExecuteRequest) -> str:
        material = {"action": req.action, "resource": req.resource, "params": req.params, "amount": req.amount,
                    "currency": req.currency, "purpose": req.purpose, "environment": req.environment}
        return sha256_hex(canonical_json(material))

    def _handle_approval(self, org_id: str, agent, req: ExecuteRequest, decision: dict[str, Any], now):
        request_hash = self._request_hash(req)
        if req.approval_id:
            ok, why, approval = self._validate_approval(org_id, req, request_hash, now)
            if not ok:
                self._set_enforcement(decision["decision_id"], "denied_invalid_approval")
                return 403, {
                    **_err("APPROVAL_INVALID", why),
                    "allowed": False, "status": "denied", "decision": _decision_view(decision),
                }
            return self._execute_allowed(org_id, agent, req, decision, approval_id=approval["id"])

        with self.db.read() as conn:
            org = conn.execute("SELECT settings FROM orgs WHERE id = ?", (org_id,)).fetchone()
        org_settings = pj(org["settings"], {}) if org else {}
        ttl = int(org_settings.get("approval_ttl_seconds", self.p.settings.approval_ttl_seconds))
        approval_id = new_approval_id()
        expires_at = iso(_shift(now, ttl))
        request_json = signed_payload(req)
        with self.db.transaction() as conn:
            conn.execute(
                """INSERT INTO approvals(id, org_id, decision_id, agent_id, action, resource, request_hash,
                                         request_json, status, reason, requested_at, expires_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (approval_id, org_id, decision["decision_id"], req.agent_id, req.action, req.resource, request_hash,
                 _json(request_json), "pending", "", iso(now), expires_at),
            )
            self.p.ledger.append(
                conn, org_id, "approval.requested",
                {"approval_id": approval_id, "decision_id": decision["decision_id"], "agent_id": req.agent_id,
                 "action": req.action, "resource": req.resource, "reason_codes": decision["reason_codes"],
                 "expires_at": expires_at},
                subject=req.agent_id, actor="gateway",
            )
            self.p.engine.update_enforcement(conn, decision["decision_id"], "awaiting_approval")
        return 202, {
            "allowed": False, "status": "approval_required",
            "approval": {"id": approval_id, "status": "pending", "expires_at": expires_at, "action": req.action,
                         "resource": req.resource},
            "decision": _decision_view(decision),
        }

    def _validate_approval(self, org_id: str, req: ExecuteRequest, request_hash: str, now):
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE id = ? AND org_id = ?", (req.approval_id, org_id)
            ).fetchone()
        if not row:
            return False, "approval not found in this organisation", None
        if row["agent_id"] != req.agent_id:
            return False, "approval belongs to a different agent", None
        if row["request_hash"] != request_hash:
            return False, "approval does not match this request (action/resource/params differ)", None
        if row["status"] == "consumed":
            return False, "approval has already been used", None
        if row["status"] != "approved":
            return False, f"approval status is {row['status']}", None
        if parse_iso(row["expires_at"]) <= now:
            return False, "approval has expired", None
        return True, "", dict(row)

    def list_approvals(self, org_id: str, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q = "SELECT * FROM approvals WHERE org_id = ?"
        params: list[Any] = [org_id]
        if status:
            q += " AND status = ?"
            params.append(status)
        q += " ORDER BY requested_at DESC LIMIT ?"
        params.append(min(limit, 500))
        with self.db.read() as conn:
            rows = conn.execute(q, params).fetchall()
        return [self._approval_view(r) for r in rows]

    def get_approval(self, org_id: str, approval_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute("SELECT * FROM approvals WHERE id = ? AND org_id = ?", (approval_id, org_id)).fetchone()
        return self._approval_view(r) if r else None

    @staticmethod
    def _approval_view(r) -> dict[str, Any]:
        return {
            "id": r["id"], "decision_id": r["decision_id"], "agent_id": r["agent_id"], "action": r["action"],
            "resource": r["resource"], "status": r["status"], "reason": r["reason"], "request_hash": r["request_hash"],
            "requested_at": r["requested_at"], "expires_at": r["expires_at"], "decided_at": r["decided_at"],
            "decided_by": r["decided_by"],
        }

    def decide_approval(self, org_id: str, approval_id: str, decision: str, reason: str, ctx) -> dict[str, Any]:
        now = utcnow()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM approvals WHERE id = ? AND org_id = ?", (approval_id, org_id)
            ).fetchone()
            if not row:
                raise NotFoundError("approval not found")
            if row["status"] != "pending":
                raise ValidationError(f"approval is already {row['status']}", code="conflict")
            if parse_iso(row["expires_at"]) <= now:
                conn.execute("UPDATE approvals SET status = 'expired' WHERE id = ?", (approval_id,))
                raise ValidationError("approval request has expired", code="conflict")
            conn.execute(
                "UPDATE approvals SET status = ?, reason = ?, decided_at = ?, decided_by = ? WHERE id = ?",
                (decision, reason, iso(now), ctx.actor_id if hasattr(ctx, "actor_id") else str(ctx), approval_id),
            )
            self.p.ledger.append(
                conn, org_id, "approval.decided",
                {"approval_id": approval_id, "decision_id": row["decision_id"], "agent_id": row["agent_id"],
                 "outcome": decision, "reason": reason, "action": row["action"], "resource": row["resource"]},
                actor=(("user", ctx.actor_id) if hasattr(ctx, "actor_id") else ("system", str(ctx))),
                subject=row["agent_id"],
            )
            if hasattr(ctx, "actor_type"):
                self.p.control.audit(conn, org_id, ctx, f"approval.{decision}", "approval", approval_id,
                                     {"reason": reason})
        return self.get_approval(org_id, approval_id)  # type: ignore[return-value]

    # ------------------------------------------------------------------ execution

    def _execute_allowed(self, org_id: str, agent, req: ExecuteRequest, decision: dict[str, Any],
                         approval_id: str | None) -> tuple[int, dict[str, Any]]:
        agent_id = agent["id"]
        decision_id = decision["decision_id"]
        # Record the pre-execution reliability prediction so outcomes can later calibrate trust.
        er = decision.get("trust", {}).get("dimensions", {}).get("execution_reliability", {})
        with self.db.transaction() as conn:
            self.p.trust.record_prediction(
                conn, org_id, req.agent_id, req.action, float(er.get("value", 0.5)),
                float(er.get("confidence", 0.0)), decision_id,
            )
        if not req.resource.startswith("tool:"):
            self._set_enforcement(decision_id, "unsupported_resource")
            return 400, _err("UNSUPPORTED_RESOURCE", "gateway mediates resources of the form tool:<name>")
        tool_name = req.resource.split(":", 1)[1]
        tool = self.p.tools.get_by_name(org_id, tool_name)
        if not tool:
            self._set_enforcement(decision_id, "tool_not_found")
            return 404, _err("TOOL_NOT_FOUND", f"tool {tool_name!r} is not registered for this organisation")

        try:
            with self.db.transaction() as conn:
                self.p.billing.enforce_execution_quota(conn, org_id)
        except QuotaExceededError as exc:
            self._set_enforcement(decision_id, "quota_exceeded")
            return 402, _err(exc.code, exc.message)

        started = time.perf_counter()
        outcome, result, err_code = self.p.tools.execute(
            org_id, tool, req.params, {"agent_id": agent_id, "decision_id": decision_id, "action": req.action}
        )
        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        try:
            result_hash = sha256_hex(canonical_json(result))
        except TypeError:
            result_hash = sha256_hex(canonical_json({"raw": str(result)}))
        request_hash = self._request_hash(req)
        receipt_id = new_receipt_id()
        issued_at = iso()
        receipt_payload = {
            "v": 1, "receipt_id": receipt_id, "org_id": org_id, "decision_id": decision_id, "agent_id": agent_id,
            "action": req.action, "resource": req.resource, "outcome": outcome, "request_hash": request_hash,
            "result_hash": result_hash, "policy_version": decision.get("policy_version") or "",
            "issued_at": issued_at, "expires_at": decision.get("expires_at") or issued_at,
        }
        signature = self.p.keys.sign(GATEWAY_KEY_ID, receipt_message(receipt_payload))
        receipt = {**receipt_payload, "signature": signature, "signer_key_id": GATEWAY_KEY_ID,
                   "result_summary": {"keys": sorted(result.keys()) if isinstance(result, dict) else [],
                                      "error": (result.get("error") if isinstance(result, dict) else None)}}
        enforcement = "executed_with_approval" if approval_id else ("executed" if outcome == "succeeded" else "failed")
        with self.db.transaction() as conn:
            ev = self.p.ledger.append(
                conn, org_id, "execution.completed" if outcome == "succeeded" else "execution.failed",
                {"receipt_id": receipt_id, "decision_id": decision_id, "agent_id": agent_id, "action": req.action,
                 "resource": req.resource, "outcome": outcome, "result_hash": result_hash,
                 "duration_ms": duration_ms, "error_code": err_code, "via_approval": bool(approval_id)},
                evidence_class="tool_confirmed", subject=agent_id, actor="gateway",
            )
            conn.execute(
                """INSERT INTO receipts(id, org_id, decision_id, agent_id, action, resource, outcome, request_hash,
                                        result_hash, result_summary, evidence_id, issued_at, expires_at, signature, signer_key_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (receipt_id, org_id, decision_id, agent_id, req.action, req.resource, outcome, request_hash,
                 result_hash, _json(receipt["result_summary"]), ev["record_id"], issued_at,
                 receipt_payload["expires_at"], signature, GATEWAY_KEY_ID),
            )
            self.p.engine.update_enforcement(conn, decision_id, enforcement)
            self.p.trust.resolve_prediction(conn, decision_id, 1 if outcome == "succeeded" else 0)
            if approval_id:
                conn.execute("UPDATE approvals SET status = 'consumed' WHERE id = ? AND org_id = ?", (approval_id, org_id))
            self.p.billing.meter(conn, org_id, "protected_executions", 1, receipt_id)
        return 200, {
            "allowed": True, "decision": _decision_view({**decision, "enforcement_status": enforcement}),
            "receipt": receipt, "result": result,
        }

    # ------------------------------------------------------------------ receipts

    def verify_receipt(self, org_id: str, receipt_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            r = conn.execute(
                "SELECT * FROM receipts WHERE id = ? AND org_id = ?", (receipt_id, org_id)
            ).fetchone()
            if not r:
                return {"valid": False, "reason_code": "RECEIPT_NOT_FOUND"}
            ev = conn.execute(
                "SELECT * FROM evidence_records WHERE record_id = ? AND org_id = ?", (r["evidence_id"], org_id)
            ).fetchone()
        payload = {
            "v": 1, "receipt_id": r["id"], "org_id": r["org_id"], "decision_id": r["decision_id"],
            "agent_id": r["agent_id"], "action": r["action"], "resource": r["resource"], "outcome": r["outcome"],
            "request_hash": r["request_hash"], "result_hash": r["result_hash"],
            "policy_version": "", "issued_at": r["issued_at"], "expires_at": r["expires_at"] or r["issued_at"],
        }
        # Reconstruct policy_version from the decision for signature verification.
        with self.db.read() as conn:
            dec = conn.execute("SELECT policy_version FROM decisions WHERE id = ? AND org_id = ?",
                               (r["decision_id"], org_id)).fetchone()
        payload["policy_version"] = (dec["policy_version"] if dec else "") or ""
        signature_ok = self.p.keys.verify(GATEWAY_KEY_ID, receipt_message(payload), r["signature"])
        evidence_ok = bool(ev) and pj(ev["payload"], {}).get("result_hash") == r["result_hash"] and \
            pj(ev["payload"], {}).get("receipt_id") == r["id"]
        chain = self.p.ledger.verify_chain(org_id, deep=False) if ev else {"valid": False}
        return {
            "valid": bool(signature_ok and evidence_ok and chain.get("valid")),
            "checks": {"signature": signature_ok, "evidence_link": evidence_ok, "ledger_chain": bool(chain.get("valid"))},
            "receipt": {
                "receipt_id": r["id"], "decision_id": r["decision_id"], "agent_id": r["agent_id"],
                "action": r["action"], "resource": r["resource"], "outcome": r["outcome"],
                "request_hash": r["request_hash"], "result_hash": r["result_hash"], "issued_at": r["issued_at"],
                "evidence_id": r["evidence_id"], "signature": r["signature"],
            },
        }

    def verify_receipt_payload(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Stateless verification of a receipt presented by anyone (e.g. a downstream service)."""
        try:
            payload = {k: receipt[k] for k in RECEIPT_FIELDS}
            payload["v"] = int(payload["v"])
        except KeyError as exc:
            return {"valid": False, "reason_code": "RECEIPT_MALFORMED", "detail": f"missing field {exc}"}
        signature = receipt.get("signature")
        if not signature:
            return {"valid": False, "reason_code": "RECEIPT_UNSIGNED"}
        ok = self.p.keys.verify(GATEWAY_KEY_ID, receipt_message(payload), signature)
        return {
            "valid": ok,
            "reason_code": "RECEIPT_VALID" if ok else "RECEIPT_BAD_SIGNATURE",
            "receipt_id": payload["receipt_id"], "agent_id": payload["agent_id"], "outcome": payload["outcome"],
            "gateway_public_key": self.p.keys.public_key(GATEWAY_KEY_ID),
        }

    def list_receipts(self, org_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM receipts WHERE org_id = ? ORDER BY issued_at DESC LIMIT ?", (org_id, min(limit, 500))
            ).fetchall()
        return [
            {"id": r["id"], "decision_id": r["decision_id"], "agent_id": r["agent_id"], "action": r["action"],
             "resource": r["resource"], "outcome": r["outcome"], "request_hash": r["request_hash"],
             "result_hash": r["result_hash"], "evidence_id": r["evidence_id"], "issued_at": r["issued_at"],
             "result_summary": pj(r["result_summary"], {}), "signature": r["signature"]}
            for r in rows
        ]

    # ------------------------------------------------------------------ helpers

    def _set_enforcement(self, decision_id: str, status: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("UPDATE decisions SET enforcement_status = ? WHERE id = ?", (status, decision_id))

    def _record_anomaly(self, org_id: str, agent_id: str, code: str, detail: dict[str, Any]) -> None:
        with self.db.transaction() as conn:
            self.p.ledger.append(
                conn, org_id, "security.anomaly", {"code": code, "agent_id": agent_id, "detail": detail},
                evidence_class="platform_observed", subject=agent_id, actor="gateway",
            )


def _json(value: Any) -> str:
    from .db import j
    return j(value)


def _shift(dt, seconds: int):
    from datetime import timedelta
    return dt + timedelta(seconds=seconds)
