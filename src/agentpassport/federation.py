"""Federated trust: external issuers, org-defined trust policies, signed credential verification.

An external issuer only influences an organisation's decisions after that
organisation explicitly trusts it. Unknown issuers are rejected, never scored.
"""

from __future__ import annotations

from typing import Any

from .authz.capabilities import decode_token, verify_token_signature
from .crypto import sha256_hex
from .db import Database, iso, j, parse_iso, pj, utcnow
from .errors import ConflictError, NotFoundError, ValidationError
from .ids import new_id


class FederationService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    def add_trust(self, org_id: str, req, *, actor) -> dict[str, Any]:
        from .identity import validate_public_key
        validate_public_key(req.issuer_public_key)
        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM federated_trust WHERE org_id = ? AND issuer_id = ? AND purpose = ?",
                (org_id, req.issuer_id, req.purpose),
            ).fetchone()
            if existing and existing["status"] == "trusted":
                raise ConflictError("issuer already trusted for this purpose")
            trust_id = new_id("ftr")
            conn.execute(
                """INSERT INTO federated_trust(id, org_id, issuer_id, issuer_org_id, issuer_public_key, name, purpose, status, config, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(org_id, issuer_id, purpose) DO UPDATE SET
                     status='trusted', issuer_public_key=excluded.issuer_public_key, name=excluded.name,
                     config=excluded.config, revoked_at=NULL""",
                (trust_id, org_id, req.issuer_id, req.issuer_org_id, req.issuer_public_key, req.name, req.purpose,
                 "trusted", j(req.config), iso()),
            )
            self.p.ledger.append(
                conn, org_id, "federation.trust_added",
                {"issuer_id": req.issuer_id, "name": req.name, "purpose": req.purpose,
                 "key_fingerprint": sha256_hex(req.issuer_public_key.encode())[:16]},
                actor=actor if isinstance(actor, tuple) else (getattr(actor, "actor_type", "system"), getattr(actor, "actor_id", "")),
            )
            if hasattr(actor, "actor_type"):
                self.p.control.audit(conn, org_id, actor, "federation.add_trust", "issuer", req.issuer_id,
                                     {"purpose": req.purpose, "name": req.name})
        return self._get(org_id, req.issuer_id, req.purpose)  # type: ignore[return-value]

    def _get(self, org_id: str, issuer_id: str, purpose: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute(
                "SELECT * FROM federated_trust WHERE org_id = ? AND issuer_id = ? AND purpose = ?",
                (org_id, issuer_id, purpose),
            ).fetchone()
        if not r:
            return None
        return {"id": r["id"], "issuer_id": r["issuer_id"], "issuer_org_id": r["issuer_org_id"],
                "issuer_public_key": r["issuer_public_key"], "name": r["name"], "purpose": r["purpose"],
                "status": r["status"], "config": pj(r["config"], {}), "created_at": r["created_at"],
                "revoked_at": r["revoked_at"]}

    def list_trust(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM federated_trust WHERE org_id = ? ORDER BY created_at DESC", (org_id,)).fetchall()
        return [
            {"id": r["id"], "issuer_id": r["issuer_id"], "issuer_org_id": r["issuer_org_id"], "name": r["name"],
             "purpose": r["purpose"], "status": r["status"], "config": pj(r["config"], {}),
             "key_fingerprint": sha256_hex(r["issuer_public_key"].encode())[:16],
             "created_at": r["created_at"], "revoked_at": r["revoked_at"]}
            for r in rows
        ]

    def revoke_trust(self, org_id: str, trust_id: str, *, actor) -> dict[str, Any]:
        with self.db.transaction() as conn:
            r = conn.execute("SELECT * FROM federated_trust WHERE id = ? AND org_id = ?", (trust_id, org_id)).fetchone()
            if not r:
                raise NotFoundError("trust relationship not found")
            conn.execute("UPDATE federated_trust SET status = 'revoked', revoked_at = ? WHERE id = ?", (iso(), trust_id))
            self.p.ledger.append(
                conn, org_id, "federation.trust_revoked", {"issuer_id": r["issuer_id"], "purpose": r["purpose"]},
                actor=actor if isinstance(actor, tuple) else ("system", str(actor)),
            )
            if hasattr(actor, "actor_type"):
                self.p.control.audit(conn, org_id, actor, "federation.revoke_trust", "issuer", r["issuer_id"], {})
        return {"id": trust_id, "status": "revoked"}

    def verify_external_credential(self, org_id: str, token: str, purpose: str, *, actor=None) -> dict[str, Any]:
        """Verify a capability-style credential issued by a trusted external issuer.

        The credential must be signed by an issuer the organisation explicitly
        trusts for ``purpose``. Unknown issuers are rejected.
        """
        try:
            payload, sig = decode_token(token)
        except ValidationError as exc:
            return {"valid": False, "reason_code": "CREDENTIAL_MALFORMED", "detail": str(exc)}
        issuer_id = payload.get("issuer_id")
        if payload.get("issuer_type") != "issuer" or not issuer_id:
            return {"valid": False, "reason_code": "CREDENTIAL_NOT_ISSUER_SIGNED",
                    "detail": "external credentials must be issuer-signed root credentials"}
        trust = self._get(org_id, issuer_id, purpose)
        if not trust or trust["status"] != "trusted":
            return {"valid": False, "reason_code": "ISSUER_NOT_TRUSTED",
                    "detail": f"issuer {issuer_id} is not trusted for {purpose}"}
        if payload.get("issuer_public_key") != trust["issuer_public_key"]:
            return {"valid": False, "reason_code": "ISSUER_KEY_MISMATCH",
                    "detail": "credential key does not match the trusted key for this issuer"}
        if not verify_token_signature(payload, sig, trust["issuer_public_key"]):
            return {"valid": False, "reason_code": "CREDENTIAL_BAD_SIGNATURE", "detail": "signature invalid"}
        now = utcnow()
        expires_at = payload.get("expires_at")
        if not expires_at or parse_iso(expires_at) <= now:
            return {"valid": False, "reason_code": "CREDENTIAL_EXPIRED", "detail": "credential expired"}
        subjects = trust["config"].get("allowed_subjects")
        if subjects is not None and payload.get("subject_agent_id") not in subjects:
            return {"valid": False, "reason_code": "SUBJECT_NOT_TRUSTED",
                    "detail": "credential subject is not in the trust policy's allowed_subjects"}
        with self.db.transaction() as conn:
            self.p.ledger.append(
                conn, org_id, "federation.credential_verified",
                {"issuer_id": issuer_id, "purpose": purpose, "subject": payload.get("subject_agent_id"),
                 "credential_id": payload.get("id"), "actions": payload.get("actions", []),
                 "resources": payload.get("resources", []), "expires_at": expires_at},
                evidence_class="independently_verified",
                actor=actor if isinstance(actor, tuple) else ("system", str(actor or "federation")),
            )
        return {
            "valid": True, "reason_code": "CREDENTIAL_TRUSTED", "issuer_id": issuer_id, "issuer_name": trust["name"],
            "subject_agent_id": payload.get("subject_agent_id"), "actions": payload.get("actions", []),
            "resources": payload.get("resources", []), "expires_at": expires_at,
            "evidence_class": "independently_verified",
        }

    def issuer_reputation(self, org_id: str) -> list[dict[str, Any]]:
        """Per-issuer summary: trust status and verification volume (data-derived, not a score)."""
        with self.db.read() as conn:
            trusts = conn.execute("SELECT * FROM federated_trust WHERE org_id = ?", (org_id,)).fetchall()
            rows = conn.execute(
                "SELECT payload FROM evidence_records WHERE org_id = ? AND type = 'federation.credential_verified'",
                (org_id,),
            ).fetchall()
        counts: dict[str, int] = {}
        for r in rows:
            iid = pj(r["payload"], {}).get("issuer_id")
            if iid:
                counts[iid] = counts.get(iid, 0) + 1
        return [
            {"issuer_id": t["issuer_id"], "name": t["name"], "purpose": t["purpose"], "status": t["status"],
             "verified_credentials": counts.get(t["issuer_id"], 0), "created_at": t["created_at"]}
            for t in trusts
        ]
