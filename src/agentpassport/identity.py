"""Agent identity: registration, keys, lifecycle, rotation, revocation, challenges."""

from __future__ import annotations

from typing import Any

from .crypto import (
    canonical_json,
    export_private_key,
    generate_keypair,
    key_fingerprint,
    load_public_key,
    sign_bytes,
    verify_bytes,
)
from .db import Database, iso, j, parse_iso, pj, utcnow
from .errors import ConflictError, NotFoundError, ValidationError
from .ids import new_agent_id, new_challenge_id, new_id, new_key_id
from .models import RegisterAgentRequest, UpdateAgentRequest

IDENTITY_DOC_DOMAIN = b"agentpassport-identity-v1\n"
AUTH_CHALLENGE_DOMAIN = b"agentpassport-auth-v1\n"

FIELD_TRIGGERS = {
    "model": "model",
    "model_version": "model_version",
    "system_prompt_hash": "system_prompt",
    "config_hash": "config",
    "tool_permissions_hash": "tool_permissions",
    "owner_user_id": "owner",
    "runtime_env": "runtime_env",
}

ALLOWED_TRANSITIONS = {
    "PENDING": {"ACTIVE", "REVOKED", "ARCHIVED"},
    "ACTIVE": {"SUSPENDED", "REVOKED", "ARCHIVED"},
    "SUSPENDED": {"ACTIVE", "REVOKED", "ARCHIVED"},
    "REVOKED": {"ARCHIVED"},
    "ARCHIVED": set(),
}


def identity_doc_message(payload: dict[str, Any]) -> bytes:
    return IDENTITY_DOC_DOMAIN + canonical_json(payload)


def validate_public_key(public_key: str) -> str:
    try:
        load_public_key(public_key)
    except Exception as exc:  # noqa: BLE001
        raise ValidationError(f"invalid Ed25519 public key: {exc}") from exc
    return public_key


class IdentityService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ helpers

    def default_issuer(self, conn, org_id: str):
        return conn.execute(
            "SELECT * FROM issuers WHERE org_id = ? AND status = 'active' AND managed_by = 'platform' "
            "ORDER BY created_at ASC LIMIT 1",
            (org_id,),
        ).fetchone()

    def _sign_identity_doc(self, issuer, payload: dict[str, Any]) -> dict[str, Any]:
        priv = self.p.issue_key(issuer["id"])
        signature = sign_bytes(priv, identity_doc_message(payload))
        return {"payload": payload, "signature": signature, "issuer_public_key": issuer["public_key"]}

    def _event(self, conn, org_id: str, agent_id: str, etype: str, detail: dict[str, Any], actor: str) -> None:
        conn.execute(
            "INSERT INTO agent_events(id, org_id, agent_id, type, detail, created_at) VALUES (?,?,?,?,?,?)",
            (new_id("aev"), org_id, agent_id, etype, j({"actor": actor, **detail}), iso()),
        )

    def _load_agent(self, conn, org_id: str, agent_id: str):
        agent = conn.execute("SELECT * FROM agents WHERE id = ? AND org_id = ?", (agent_id, org_id)).fetchone()
        if not agent:
            raise NotFoundError("agent not found")
        return agent

    def _agent_view(self, conn, agent) -> dict[str, Any]:
        keys = conn.execute(
            "SELECT key_id, public_key, fingerprint, status, created_at, rotated_at, revoked_at, revoked_reason "
            "FROM agent_keys WHERE agent_id = ? ORDER BY created_at ASC",
            (agent["id"],),
        ).fetchall()
        issuer = conn.execute("SELECT id, name, public_key, managed_by, status FROM issuers WHERE id = ?", (agent["issuer_id"],)).fetchone()
        epoch = conn.execute(
            "SELECT epoch, status, trigger_type, continuity, created_at FROM trust_epochs WHERE agent_id = ? ORDER BY epoch DESC LIMIT 1",
            (agent["id"],),
        ).fetchone()
        caps = conn.execute(
            "SELECT COUNT(*) AS n FROM capabilities WHERE org_id = ? AND subject_agent_id = ? AND status = 'active'",
            (agent["org_id"], agent["id"]),
        ).fetchone()["n"]
        return {
            "id": agent["id"], "org_id": agent["org_id"], "name": agent["name"], "description": agent["description"],
            "status": agent["status"], "owner_user_id": agent["owner_user_id"], "issuer_id": agent["issuer_id"],
            "issuer": dict(issuer) if issuer else None,
            "model": agent["model"], "model_version": agent["model_version"], "framework": agent["framework"],
            "system_prompt_hash": agent["system_prompt_hash"], "config_hash": agent["config_hash"],
            "runtime_env": agent["runtime_env"], "tool_permissions_hash": agent["tool_permissions_hash"],
            "labels": pj(agent["labels"], []), "metadata": pj(agent["metadata"], {}),
            "identity_document": pj(agent["identity_doc"], {}),
            "keys": [dict(k) for k in keys],
            "current_epoch": agent["current_epoch"],
            "epoch": dict(epoch) if epoch else None,
            "active_capabilities": caps,
            "created_at": agent["created_at"], "updated_at": agent["updated_at"],
            "activated_at": agent["activated_at"], "revoked_at": agent["revoked_at"],
            "revoked_reason": agent["revoked_reason"], "archived_at": agent["archived_at"],
        }

    # ------------------------------------------------------------------ registration

    def register_agent(self, org_id: str, req: RegisterAgentRequest, *, actor: str) -> dict[str, Any]:
        now = iso()
        with self.db.transaction() as conn:
            issuer = self.default_issuer(conn, org_id)
            if not issuer:
                raise ValidationError("organisation has no active issuer")
            self.p.billing.enforce_agent_quota(conn, org_id)
            if req.public_key:
                validate_public_key(req.public_key)
                public_key = req.public_key
                private_key_out = None
            else:
                priv, public_key = generate_keypair()
                private_key_out = export_private_key(priv)
            agent_id = new_agent_id()
            key_id = new_key_id()
            status = "ACTIVE" if req.activate else "PENDING"
            fp = key_fingerprint(public_key)
            payload = {
                "v": 1, "agent_id": agent_id, "org_id": org_id, "name": req.name, "key_id": key_id,
                "public_key": public_key, "issuer_id": issuer["id"], "issuer_public_key": issuer["public_key"],
                "issued_at": now, "status": status,
            }
            doc = self._sign_identity_doc(issuer, payload)
            conn.execute(
                """INSERT INTO agents
                   (id, org_id, name, description, status, owner_user_id, issuer_id, model, model_version, framework,
                    system_prompt_hash, config_hash, runtime_env, tool_permissions_hash, labels, metadata,
                    identity_doc, current_epoch, created_at, updated_at, activated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    agent_id, org_id, req.name, req.description, status, None, issuer["id"], req.model,
                    req.model_version, req.framework, req.system_prompt_hash, req.config_hash, req.runtime_env,
                    "", j(req.labels), j(req.metadata), j(doc), 1, now, now, now if status == "ACTIVE" else None,
                ),
            )
            conn.execute(
                "INSERT INTO agent_keys(agent_id, key_id, public_key, algorithm, fingerprint, status, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (agent_id, key_id, public_key, "ed25519", fp, "active", now),
            )
            self.p.trust.create_initial_epoch(conn, org_id, agent_id, now)
            self.p.ledger.append(
                conn, org_id, "identity.registered",
                {"agent_id": agent_id, "name": req.name, "key_id": key_id, "key_fingerprint": fp,
                 "issuer_id": issuer["id"], "status": status, "model": req.model, "framework": req.framework},
                actor=actor, subject=agent_id,
            )
            self._event(conn, org_id, agent_id, "registered", {"issuer_id": issuer["id"], "status": status}, actor)
            self.p.billing.meter(conn, org_id, "agents_registered", 1, agent_id)
            self.p.control.audit(conn, org_id, actor, "agent.register", "agent", agent_id, {"name": req.name})
            agent = self._load_agent(conn, org_id, agent_id)
            view = self._agent_view(conn, agent)
        return {
            "agent": view,
            "credentials": {
                "agent_id": agent_id, "key_id": key_id, "public_key": public_key,
                "private_key": private_key_out,
                "note": "private_key is returned only once and never stored by the platform"
                if private_key_out else "client-supplied public key registered",
            },
            "identity_document": doc,
        }

    # ------------------------------------------------------------------ reads

    def get_agent(self, org_id: str, agent_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            return self._agent_view(conn, agent)

    def list_agents(self, org_id: str, *, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q = "SELECT id FROM agents WHERE org_id = ?"
        params: list[Any] = [org_id]
        if status:
            q += " AND status = ?"
            params.append(status)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(min(limit, 1000))
        with self.db.read() as conn:
            ids = [r["id"] for r in conn.execute(q, params).fetchall()]
            return [self._agent_view(conn, self._load_agent(conn, org_id, i)) for i in ids]

    def events(self, org_id: str, agent_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            self._load_agent(conn, org_id, agent_id)
            rows = conn.execute(
                "SELECT * FROM agent_events WHERE org_id = ? AND agent_id = ? ORDER BY created_at DESC LIMIT ?",
                (org_id, agent_id, min(limit, 500)),
            ).fetchall()
        return [{"id": r["id"], "type": r["type"], "detail": pj(r["detail"], {}), "created_at": r["created_at"]} for r in rows]

    # ------------------------------------------------------------------ updates and lifecycle

    def update_agent(self, org_id: str, agent_id: str, req: UpdateAgentRequest, *, actor: str) -> dict[str, Any]:
        updates: dict[str, Any] = {}
        triggers: list[tuple[str, dict[str, Any]]] = []
        with self.db.transaction() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            if agent["status"] in ("REVOKED", "ARCHIVED"):
                raise ConflictError(f"agent is {agent['status']} and cannot be modified")
            for field in ("name", "description", "model", "model_version", "framework", "system_prompt_hash",
                          "config_hash", "runtime_env", "tool_permissions_hash", "owner_user_id"):
                new_val = getattr(req, field)
                if new_val is not None and new_val != agent[field]:
                    updates[field] = new_val
                    if field in FIELD_TRIGGERS:
                        triggers.append((FIELD_TRIGGERS[field], {"field": field, "old": agent[field], "new": new_val}))
            if req.labels is not None and req.labels != pj(agent["labels"], []):
                updates["labels"] = j(req.labels)
            if req.metadata is not None and req.metadata != pj(agent["metadata"], {}):
                updates["metadata"] = j(req.metadata)
            if not updates:
                return self._agent_view(conn, agent)
            updates["updated_at"] = iso()
            sets = ", ".join(f"{k} = ?" for k in updates)
            conn.execute(f"UPDATE agents SET {sets} WHERE id = ? AND org_id = ?", [*updates.values(), agent_id, org_id])
            self._event(conn, org_id, agent_id, "updated", {"fields": sorted(updates.keys())}, actor)
            if triggers:
                primary, first_detail = triggers[0]
                self.p.trust.open_epoch(
                    conn, org_id, agent_id, primary,
                    {"changes": [d for _t, d in triggers], "trigger_types": [t for t, _d in triggers]},
                )
            self.p.control.audit(conn, org_id, actor, "agent.update", "agent", agent_id, {"fields": sorted(updates.keys())})
            agent = self._load_agent(conn, org_id, agent_id)
            return self._agent_view(conn, agent)

    def _transition(self, conn, agent, new_status: str, *, actor: str, reason: str, notice: str) -> None:
        allowed = ALLOWED_TRANSITIONS.get(agent["status"], set())
        if new_status not in allowed:
            raise ConflictError(f"cannot transition agent from {agent['status']} to {new_status}")
        now = iso()
        conn.execute(
            "UPDATE agents SET status = ?, updated_at = ?, activated_at = COALESCE(activated_at, ?) WHERE id = ?",
            (new_status, now, now if new_status == "ACTIVE" else None, agent["id"]),
        )
        self._event(conn, agent["org_id"], agent["id"], f"status.{new_status.lower()}", {"reason": reason}, actor)
        self.p.ledger.append(
            conn, agent["org_id"], notice,
            {"agent_id": agent["id"], "from": agent["status"], "to": new_status, "reason": reason},
            actor=actor, subject=agent["id"],
        )

    def activate(self, org_id: str, agent_id: str, *, actor: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            self._transition(conn, agent, "ACTIVE", actor=actor, reason="activation", notice="identity.activated")
            return self._agent_view(conn, self._load_agent(conn, org_id, agent_id))

    def suspend(self, org_id: str, agent_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            self._transition(conn, agent, "SUSPENDED", actor=actor, reason=reason, notice="identity.suspended")
            conn.execute(
                "UPDATE agent_sessions SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL", (iso(), agent_id)
            )
            self.p.control.audit(conn, org_id, actor, "agent.suspend", "agent", agent_id, {"reason": reason})
            return self._agent_view(conn, self._load_agent(conn, org_id, agent_id))

    def revoke(self, org_id: str, agent_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            if agent["status"] == "REVOKED":
                return self._agent_view(conn, agent)
            if agent["status"] == "ARCHIVED":
                raise ConflictError("agent is archived")
            now = iso()
            conn.execute(
                "UPDATE agents SET status = 'REVOKED', updated_at = ?, revoked_at = ?, revoked_reason = ? WHERE id = ? AND org_id = ?",
                (now, now, reason, agent_id, org_id),
            )
            conn.execute(
                "UPDATE agent_keys SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE agent_id = ? AND status = 'active'",
                (now, reason or "agent revoked", agent_id),
            )
            conn.execute(
                "UPDATE agent_sessions SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL", (now, agent_id)
            )
            self.p.capabilities.revoke_all_for_agent(conn, org_id, agent_id, reason=reason or "agent revoked", actor=actor)
            conn.execute(
                "UPDATE approvals SET status = 'expired' WHERE org_id = ? AND agent_id = ? AND status = 'pending'",
                (org_id, agent_id),
            )
            self.p.ledger.append(
                conn, org_id, "identity.revoked",
                {"agent_id": agent_id, "reason": reason, "previous_status": agent["status"]},
                actor=actor, subject=agent_id,
            )
            self._event(conn, org_id, agent_id, "revoked", {"reason": reason}, actor)
            self.p.control.audit(conn, org_id, actor, "agent.revoke", "agent", agent_id, {"reason": reason})
            return self._agent_view(conn, self._load_agent(conn, org_id, agent_id))

    def archive(self, org_id: str, agent_id: str, *, actor: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            self._transition(conn, agent, "ARCHIVED", actor=actor, reason="archive", notice="identity.archived")
            conn.execute("UPDATE agents SET archived_at = ? WHERE id = ?", (iso(), agent_id))
            return self._agent_view(conn, self._load_agent(conn, org_id, agent_id))

    # ------------------------------------------------------------------ key rotation

    def rotate_key(self, org_id: str, agent_id: str, *, actor: str, public_key: str | None = None) -> dict[str, Any]:
        now = iso()
        with self.db.transaction() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            if agent["status"] not in ("ACTIVE", "SUSPENDED", "PENDING"):
                raise ConflictError(f"cannot rotate keys for a {agent['status']} agent")
            issuer = conn.execute("SELECT * FROM issuers WHERE id = ?", (agent["issuer_id"],)).fetchone()
            if public_key:
                validate_public_key(public_key)
                new_pub = public_key
                private_out = None
            else:
                priv, new_pub = generate_keypair()
                private_out = export_private_key(priv)
            if conn.execute("SELECT 1 FROM agent_keys WHERE agent_id = ? AND public_key = ?", (agent_id, new_pub)).fetchone():
                raise ConflictError("public key already registered for this agent")
            new_kid = new_key_id()
            fp = key_fingerprint(new_pub)
            conn.execute("UPDATE agent_keys SET status = 'rotated', rotated_at = ? WHERE agent_id = ? AND status = 'active'", (now, agent_id))
            conn.execute(
                "INSERT INTO agent_keys(agent_id, key_id, public_key, algorithm, fingerprint, status, created_at) VALUES (?,?,?,?,?,?,?)",
                (agent_id, new_kid, new_pub, "ed25519", fp, "active", now),
            )
            payload = {
                "v": 1, "agent_id": agent_id, "org_id": org_id, "name": agent["name"], "key_id": new_kid,
                "public_key": new_pub, "issuer_id": issuer["id"], "issuer_public_key": issuer["public_key"],
                "issued_at": now, "status": agent["status"], "rotated_from_key_id": agent["identity_doc"] and pj(agent["identity_doc"], {}).get("payload", {}).get("key_id"),
            }
            doc = self._sign_identity_doc(issuer, payload)
            conn.execute(
                "UPDATE agents SET identity_doc = ?, updated_at = ? WHERE id = ? AND org_id = ?",
                (j(doc), now, agent_id, org_id),
            )
            self.p.trust.open_epoch(conn, org_id, agent_id, "key_material", {"key_id": new_kid, "fingerprint": fp})
            self.p.ledger.append(
                conn, org_id, "identity.key_rotated",
                {"agent_id": agent_id, "new_key_id": new_kid, "key_fingerprint": fp},
                actor=actor, subject=agent_id,
            )
            self._event(conn, org_id, agent_id, "key_rotated", {"key_id": new_kid, "fingerprint": fp}, actor)
            self.p.control.audit(conn, org_id, actor, "agent.rotate_key", "agent", agent_id, {"key_id": new_kid})
            view = self._agent_view(conn, self._load_agent(conn, org_id, agent_id))
        return {
            "agent": view,
            "credentials": {"agent_id": agent_id, "key_id": new_kid, "public_key": new_pub, "private_key": private_out},
            "identity_document": doc,
        }

    # ------------------------------------------------------------------ challenge-response

    def create_challenge(self, agent_id: str) -> dict[str, Any]:
        now = utcnow()
        with self.db.transaction() as conn:
            agent = conn.execute("SELECT id, status FROM agents WHERE id = ?", (agent_id,)).fetchone()
            if not agent:
                raise NotFoundError("agent not found")
            if agent["status"] != "ACTIVE":
                raise ConflictError(f"agent is {agent['status']}")
            challenge_id = new_challenge_id()
            nonce = new_id("n", 32)
            expires_at = iso(_plus_seconds(now, self.p.settings.challenge_ttl_seconds))
            conn.execute(
                "INSERT INTO challenges(id, agent_id, nonce, created_at, expires_at) VALUES (?,?,?,?,?)",
                (challenge_id, agent_id, nonce, iso(now), expires_at),
            )
        return {"agent_id": agent_id, "challenge_id": challenge_id, "nonce": nonce, "expires_at": expires_at}

    def verify_challenge(self, agent_id: str, key_id: str, challenge_id: str, signature: str) -> bool:
        now = utcnow()
        with self.db.transaction() as conn:
            ch = conn.execute(
                "SELECT * FROM challenges WHERE id = ? AND agent_id = ?", (challenge_id, agent_id)
            ).fetchone()
            if not ch or ch["consumed_at"] or parse_iso(ch["expires_at"]) <= now:
                return False
            key = conn.execute(
                "SELECT * FROM agent_keys WHERE agent_id = ? AND key_id = ?", (agent_id, key_id)
            ).fetchone()
            if not key or key["status"] != "active":
                return False
            message = auth_challenge_message(ch["nonce"], agent_id)
            if not verify_bytes(key["public_key"], message, signature):
                return False
            conn.execute("UPDATE challenges SET consumed_at = ? WHERE id = ?", (iso(now), challenge_id))
            return True

    def verify_signature(self, agent_id: str, key_id: str, message: bytes, signature: str) -> bool:
        with self.db.read() as conn:
            key = conn.execute(
                "SELECT * FROM agent_keys WHERE agent_id = ? AND key_id = ?", (agent_id, key_id)
            ).fetchone()
        # A revoked key still verifies cryptographically so the gateway can attribute an
        # explicit AGENT_REVOKED decision; rotated (superseded) keys stop signing immediately.
        if not key or key["status"] == "rotated":
            return False
        return verify_bytes(key["public_key"], message, signature)

    # ------------------------------------------------------------------ migration / export

    def export_identity(self, org_id: str, agent_id: str) -> dict[str, Any]:
        """Export a portable identity bundle for migration/audit (contains no private keys)."""
        with self.db.read() as conn:
            agent = self._load_agent(conn, org_id, agent_id)
            view = self._agent_view(conn, agent)
            head = conn.execute(
                "SELECT record_hash, seq FROM evidence_records WHERE org_id = ? ORDER BY seq DESC LIMIT 1", (org_id,)
            ).fetchone()
        return {
            "format": "agentpassport-identity-export-v1",
            "exported_at": iso(),
            "agent": view,
            "capabilities": self.p.capabilities.list(org_id, subject_agent_id=agent_id),
            "trust": self.p.trust.snapshot(org_id, agent_id, persist=False),
            "evidence_chain_head": {"record_hash": head["record_hash"], "seq": head["seq"]} if head else None,
            "note": "Private keys are never exported. Import creates a new identity in the target organisation; "
                    "trust is never transferred automatically.",
        }


def auth_challenge_message(nonce: str, agent_id: str) -> bytes:
    return AUTH_CHALLENGE_DOMAIN + f"{nonce}\n{agent_id}".encode()


def _plus_seconds(dt, seconds: int):
    from datetime import timedelta
    return dt + timedelta(seconds=seconds)
