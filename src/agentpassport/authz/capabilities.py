"""Capability tokens: signed, delegable, attenuable authorization credentials."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from datetime import UTC
from decimal import Decimal, InvalidOperation
from typing import Any

from ..crypto import b64d, b64e, canonical_json, sign_bytes, verify_bytes
from ..db import Database, iso, j, parse_iso, pj, utcnow
from ..errors import ValidationError
from ..ids import new_capability_id

TOKEN_PREFIX = "apcap"
TOKEN_VERSION = 1
TOKEN_DOMAIN = b"agentpassport-capability-v1\n"
MAX_DEPTH_LIMIT = 5


def _has_wildcard(pattern: str) -> bool:
    return any(ch in pattern for ch in "*?[")


def pattern_covers(parent: str, child: str) -> bool:
    """True if every literal matched by ``child`` is also matched by ``parent``.

    Conservative: a wildcard child is only covered by an identical parent pattern
    (or by a parent of ``*``), which prevents scope-expansion through delegation.
    """
    if parent == "*" or parent == child:
        return True
    if _has_wildcard(child):
        return False
    return fnmatch.fnmatchcase(child, parent)


def patterns_cover(parents: list[str], children: list[str]) -> bool:
    return all(any(pattern_covers(p, c) for p in parents) for c in children)


def pattern_matches(pattern: str, value: str) -> bool:
    return pattern == "*" or pattern == value or fnmatch.fnmatchcase(value, pattern)


def _dec(value: str | None) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError) as exc:
        raise ValidationError(f"invalid decimal amount: {value!r}") from exc


@dataclass
class Constraints:
    expires_at: str | None = None
    max_amount: str | None = None
    currency: str | None = None
    purposes: list[str] | None = None
    environments: list[str] | None = None
    requires_approval: bool = False

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> Constraints:
        d = d or {}
        return cls(
            expires_at=d.get("expires_at"),
            max_amount=None if d.get("max_amount") is None else str(d.get("max_amount")),
            currency=d.get("currency"),
            purposes=d.get("purposes"),
            environments=d.get("environments"),
            requires_approval=bool(d.get("requires_approval", False)),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "expires_at": self.expires_at,
            "max_amount": self.max_amount,
            "currency": self.currency,
            "purposes": self.purposes,
            "environments": self.environments,
            "requires_approval": self.requires_approval,
        }

    def tighter_or_equal(self, parent: Constraints) -> bool:
        """True if this (child) constraint set is no weaker than ``parent``.

        Expiry is compared separately at token level (effective expiry of child
        must not exceed effective expiry of parent).
        """
        if parent.max_amount is not None:
            child_max = _dec(self.max_amount)
            parent_max = _dec(parent.max_amount)
            if parent_max is None or child_max is None or child_max > parent_max:
                return False
            if parent.currency and (self.currency or "").upper() != parent.currency.upper():
                return False
        if parent.purposes is not None:
            if self.purposes is None or not set(self.purposes).issubset(set(parent.purposes)):
                return False
        if parent.environments is not None:
            if self.environments is None or not set(self.environments).issubset(set(parent.environments)):
                return False
        if parent.requires_approval and not self.requires_approval:
            return False
        return True


@dataclass
class CapabilityClaims:
    id: str
    org_id: str
    subject_agent_id: str
    issuer_type: str          # "agent" | "issuer"
    issuer_id: str
    issuer_public_key: str
    actions: list[str]
    resources: list[str]
    constraints: Constraints
    issued_at: str
    expires_at: str
    delegation_depth: int = 0
    max_depth: int = 0
    parent_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        return {
            "v": TOKEN_VERSION,
            "id": self.id,
            "org_id": self.org_id,
            "subject_agent_id": self.subject_agent_id,
            "issuer_type": self.issuer_type,
            "issuer_id": self.issuer_id,
            "issuer_public_key": self.issuer_public_key,
            "actions": self.actions,
            "resources": self.resources,
            "constraints": self.constraints.to_dict(),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "delegation_depth": self.delegation_depth,
            "max_depth": self.max_depth,
            "parent_id": self.parent_id,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> CapabilityClaims:
        return cls(
            id=payload["id"],
            org_id=payload["org_id"],
            subject_agent_id=payload["subject_agent_id"],
            issuer_type=payload["issuer_type"],
            issuer_id=payload["issuer_id"],
            issuer_public_key=payload["issuer_public_key"],
            actions=list(payload["actions"]),
            resources=list(payload["resources"]),
            constraints=Constraints.from_dict(payload.get("constraints")),
            issued_at=payload["issued_at"],
            expires_at=payload["expires_at"],
            delegation_depth=int(payload.get("delegation_depth", 0)),
            max_depth=int(payload.get("max_depth", 0)),
            parent_id=payload.get("parent_id"),
        )


def signing_message(payload: dict[str, Any]) -> bytes:
    return TOKEN_DOMAIN + canonical_json(payload)


def encode_token(payload: dict[str, Any], private_key) -> str:
    body = b64e(canonical_json(payload))
    sig = b64e(b64d(sign_bytes(private_key, signing_message(payload))))
    return f"{TOKEN_PREFIX}.{body}.{sig}"


def decode_token(token: str) -> tuple[dict[str, Any], str]:
    """Parse a token without verifying it. Returns (payload, signature_b64)."""
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise ValidationError("malformed capability token")
    try:
        payload = json.loads(b64d(parts[1]))
        sig = b64d(parts[2])
        sig_b64 = b64e(sig)
    except Exception as exc:  # noqa: BLE001
        raise ValidationError(f"malformed capability token: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("v") != TOKEN_VERSION:
        raise ValidationError("unsupported capability token version")
    return payload, sig_b64


def verify_token_signature(payload: dict[str, Any], signature_b64: str, public_key: str) -> bool:
    return verify_bytes(public_key, signing_message(payload), signature_b64)


def _effective_expiry(claims: CapabilityClaims):
    """Earliest of the token expiry and the constraint expiry."""
    eff = parse_iso(claims.expires_at)
    if claims.constraints.expires_at:
        ce = parse_iso(claims.constraints.expires_at)
        if ce < eff:
            eff = ce
    return eff


@dataclass
class AuthorityResult:
    valid: bool
    reason_code: str = ""
    detail: str = ""
    capability: dict[str, Any] | None = None
    chain: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reason_code": self.reason_code,
            "detail": self.detail,
            "capability": self.capability,
            "chain": self.chain,
        }


class CapabilityService:
    """Issue, register, delegate, revoke and verify capability tokens."""

    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ issuance

    def issue_root(
        self,
        org_id: str,
        subject_agent_id: str,
        actions: list[str],
        resources: list[str],
        constraints: dict[str, Any],
        expires_in_seconds: int,
        max_depth: int,
        *,
        created_by: str,
    ) -> dict[str, Any]:
        """Issue a root capability signed by the organisation's managed issuer."""
        now = utcnow()
        with self.db.transaction() as conn:
            agent = conn.execute(
                "SELECT * FROM agents WHERE id = ? AND org_id = ?", (subject_agent_id, org_id)
            ).fetchone()
            if not agent:
                raise ValidationError("subject agent not found in organisation")
            issuer = conn.execute(
                "SELECT * FROM issuers WHERE id = ? AND org_id = ? AND status = 'active'", (agent["issuer_id"], org_id)
            ).fetchone()
            if not issuer or issuer["managed_by"] != "platform":
                raise ValidationError(
                    "agent's issuer is externally managed; root capabilities must be issued by that issuer"
                )
            constraints = dict(constraints or {})
            if constraints.get("expires_at") is None:
                exp = utcnow().timestamp() + expires_in_seconds
                from datetime import datetime
                constraints["expires_at"] = iso(datetime.fromtimestamp(exp, tz=UTC))
            else:
                cexp = parse_iso(constraints["expires_at"])
                hard = utcnow().timestamp() + expires_in_seconds
                if cexp.timestamp() > hard:
                    raise ValidationError("constraint expires_at exceeds expires_in_seconds")
            expires_at = constraints["expires_at"]
            priv = self.p.issue_key(issuer["id"])
            claims = CapabilityClaims(
                id=new_capability_id(), org_id=org_id, subject_agent_id=subject_agent_id,
                issuer_type="issuer", issuer_id=issuer["id"], issuer_public_key=issuer["public_key"],
                actions=list(actions), resources=list(resources), constraints=Constraints.from_dict(constraints),
                issued_at=iso(now), expires_at=expires_at, delegation_depth=0, max_depth=max_depth, parent_id=None,
            )
            payload = claims.to_payload()
            token = encode_token(payload, priv)
            self._store(conn, claims, token)
            self.p.ledger.append(
                conn, org_id, "capability.issued",
                {"capability_id": claims.id, "subject_agent_id": subject_agent_id, "actions": claims.actions,
                 "resources": claims.resources, "expires_at": expires_at, "max_depth": max_depth,
                 "issued_by": created_by},
                actor=created_by, subject=subject_agent_id,
            )
        return {"capability": self._row_to_dict(claims, token, "active"), "token": token}

    def submit_delegation(self, org_id: str, token: str, *, submitted_by: str) -> dict[str, Any]:
        """Register an agent-signed delegated token after full chain verification."""
        payload, sig = decode_token(token)
        claims = CapabilityClaims.from_payload(payload)
        if claims.org_id != org_id:
            raise ValidationError("token belongs to a different organisation")
        with self.db.transaction() as conn:
            res = self._verify_chain_conn(conn, org_id, payload, sig, require_stored_parent=True, allow_unregistered=True)
            if not res.valid:
                raise ValidationError(f"delegation rejected: {res.reason_code} {res.detail}", code=res.reason_code)
            subject = conn.execute(
                "SELECT org_id FROM agents WHERE id = ?", (claims.subject_agent_id,)
            ).fetchone()
            if not subject or subject["org_id"] != org_id:
                raise ValidationError("delegated subject agent does not belong to this organisation",
                                      code="CAPABILITY_SUBJECT_WRONG_TENANT")
            existing = conn.execute("SELECT id FROM capabilities WHERE id = ?", (claims.id,)).fetchone()
            if existing:
                return {"capability": self._row_to_dict(claims, token, "active"), "token": token, "duplicate": True}
            self._store(conn, claims, token)
            # A delegated chain change is a material change: the subject's trust epoch
            # is reopened and requires explicit reverification before further execution.
            self.p.trust.open_epoch(
                conn, org_id, claims.subject_agent_id, "delegation_chain",
                {"capability_id": claims.id, "parent_id": claims.parent_id,
                 "delegation_depth": claims.delegation_depth, "issuer_agent_id": claims.issuer_id},
            )
            self.p.ledger.append(
                conn, org_id, "capability.delegated",
                {"capability_id": claims.id, "parent_id": claims.parent_id, "subject_agent_id": claims.subject_agent_id,
                 "issuer_agent_id": claims.issuer_id, "delegation_depth": claims.delegation_depth,
                 "actions": claims.actions, "resources": claims.resources},
                actor=submitted_by, subject=claims.subject_agent_id,
            )
        return {"capability": self._row_to_dict(claims, token, "active"), "token": token}

    def _store(self, conn, claims: CapabilityClaims, token: str) -> None:
        conn.execute(
            """INSERT INTO capabilities
               (id, org_id, issuer_agent_id, issuer_issuer_id, subject_agent_id, parent_id, delegation_depth,
                max_depth, actions, resources, constraints, token_json, status, issued_at, expires_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                claims.id, claims.org_id,
                claims.issuer_id if claims.issuer_type == "agent" else None,
                claims.issuer_id if claims.issuer_type == "issuer" else None,
                claims.subject_agent_id, claims.parent_id, claims.delegation_depth, claims.max_depth,
                j(claims.actions), j(claims.resources), j(claims.constraints.to_dict()), token, "active",
                claims.issued_at, claims.expires_at,
            ),
        )

    def _row_to_dict(self, claims: CapabilityClaims, token: str, status: str) -> dict[str, Any]:
        return {
            "id": claims.id, "org_id": claims.org_id, "subject_agent_id": claims.subject_agent_id,
            "issuer_type": claims.issuer_type, "issuer_id": claims.issuer_id,
            "parent_id": claims.parent_id, "delegation_depth": claims.delegation_depth,
            "max_depth": claims.max_depth, "actions": claims.actions, "resources": claims.resources,
            "constraints": claims.constraints.to_dict(), "status": status, "issued_at": claims.issued_at,
            "expires_at": claims.expires_at, "token": token,
        }

    # ------------------------------------------------------------------ verification

    def verify_chain(
        self,
        org_id: str,
        token: str | None = None,
        *,
        capability_id: str | None = None,
        action: str | None = None,
        resource: str | None = None,
        context: dict[str, Any] | None = None,
        now=None,
    ) -> AuthorityResult:
        """Verify a capability (token or stored id) including its full parent chain."""
        now = now or utcnow()
        with self.db.read() as conn:
            if token is not None:
                try:
                    payload, sig = decode_token(token)
                except ValidationError as exc:
                    return AuthorityResult(False, "CAPABILITY_MALFORMED", str(exc))
                if payload.get("org_id") != org_id:
                    return AuthorityResult(False, "CAPABILITY_WRONG_TENANT", "capability belongs to another organisation")
                res = self._verify_chain_conn(conn, org_id, payload, sig, require_stored_parent=False, now=now)
            elif capability_id is not None:
                row = conn.execute(
                    "SELECT token_json FROM capabilities WHERE id = ? AND org_id = ?", (capability_id, org_id)
                ).fetchone()
                if not row:
                    return AuthorityResult(False, "CAPABILITY_NOT_FOUND", "capability not found")
                payload, sig = decode_token(row["token_json"])
                res = self._verify_chain_conn(conn, org_id, payload, sig, require_stored_parent=False, now=now)
            else:
                return AuthorityResult(False, "CAPABILITY_MISSING", "no capability supplied")
        if res.valid and (action is not None or resource is not None):
            cap_obj = res.capability
            assert cap_obj is not None
            if action is None or resource is None:
                return AuthorityResult(False, "REQUEST_INCOMPLETE", "action and resource are both required for permission checks", res.capability, res.chain)
            ok, reason, detail = self._request_permitted(cap_obj, action, resource, context or {})
            if not ok:
                return AuthorityResult(False, reason, detail, res.capability, res.chain)
        return res

    def _verify_chain_conn(
        self, conn, org_id: str, payload: dict[str, Any], sig: str, *,
        require_stored_parent: bool, now=None, _depth: int = 0, allow_unregistered: bool = False,
    ) -> AuthorityResult:
        now = now or utcnow()
        claims = CapabilityClaims.from_payload(payload)
        if claims.org_id != org_id:
            return AuthorityResult(False, "CAPABILITY_WRONG_TENANT", "capability belongs to another organisation")
        if _depth > MAX_DEPTH_LIMIT:
            return AuthorityResult(False, "DELEGATION_TOO_DEEP", "delegation chain exceeds maximum depth")
        if parse_iso(claims.expires_at) <= now:
            return AuthorityResult(False, "CAPABILITY_EXPIRED", f"capability expired at {claims.expires_at}")
        if not verify_token_signature(payload, sig, claims.issuer_public_key):
            return AuthorityResult(False, "CAPABILITY_BAD_SIGNATURE", "capability signature is invalid")

        stored = conn.execute(
            "SELECT * FROM capabilities WHERE id = ? AND org_id = ?", (claims.id, org_id)
        ).fetchone()

        if claims.issuer_type == "issuer":
            issuer = conn.execute(
                "SELECT * FROM issuers WHERE id = ? AND org_id = ?", (claims.issuer_id, org_id)
            ).fetchone()
            if not issuer:
                return AuthorityResult(False, "ISSUER_UNKNOWN", "issuing authority is not registered")
            if issuer["status"] != "active":
                return AuthorityResult(False, "ISSUER_REVOKED", "issuing authority is not active")
            if issuer["public_key"] != claims.issuer_public_key:
                return AuthorityResult(False, "ISSUER_KEY_MISMATCH", "issuer public key does not match registration")
            if claims.delegation_depth != 0 or claims.parent_id is not None:
                return AuthorityResult(False, "CAPABILITY_INVALID_ROOT", "issuer-signed capability must be a root grant")
            if stored is None:
                return AuthorityResult(False, "CAPABILITY_NOT_REGISTERED", "capability is not registered with the platform")
            if stored["status"] == "revoked":
                return AuthorityResult(False, "CAPABILITY_REVOKED", "capability has been revoked")
            cap = self._claims_with_status(claims, stored, now)
            return AuthorityResult(True, capability=cap, chain=[self._chain_entry(cap)])
        elif claims.issuer_type == "agent":
            # Delegated token: issuer agent must own the issuing key, and parent chain must hold.
            key = conn.execute(
                "SELECT * FROM agent_keys WHERE agent_id = ? AND public_key = ?", (claims.issuer_id, claims.issuer_public_key)
            ).fetchone()
            if not key:
                return AuthorityResult(False, "DELEGATOR_KEY_UNKNOWN", "delegating key is not registered to the issuer agent")
            if key["status"] == "revoked":
                return AuthorityResult(False, "DELEGATOR_KEY_REVOKED", "delegating key has been revoked")
            delegator = conn.execute(
                "SELECT * FROM agents WHERE id = ? AND org_id = ?", (claims.issuer_id, org_id)
            ).fetchone()
            if not delegator:
                return AuthorityResult(False, "DELEGATOR_UNKNOWN", "delegating agent not found in organisation")
            if delegator["status"] not in ("ACTIVE",):
                return AuthorityResult(False, "DELEGATOR_INACTIVE", f"delegating agent is {delegator['status']}")
            if not claims.parent_id:
                return AuthorityResult(False, "CAPABILITY_NO_PARENT", "delegated capability requires a parent")
            parent_row = conn.execute(
                "SELECT token_json, status FROM capabilities WHERE id = ? AND org_id = ?", (claims.parent_id, org_id)
            ).fetchone()
            if parent_row is None:
                if require_stored_parent:
                    return AuthorityResult(False, "PARENT_NOT_FOUND", "parent capability is not registered")
                return AuthorityResult(False, "PARENT_NOT_FOUND", "parent capability is not registered")
            if parent_row["status"] == "revoked":
                return AuthorityResult(False, "PARENT_REVOKED", "parent capability has been revoked")
            parent_payload, parent_sig = decode_token(parent_row["token_json"])
            parent_claims = CapabilityClaims.from_payload(parent_payload)
            parent = self._verify_chain_conn(
                conn, org_id, parent_payload, parent_sig, require_stored_parent=require_stored_parent, now=now, _depth=_depth + 1
            )
            if not parent.valid:
                return AuthorityResult(False, parent.reason_code, f"parent chain invalid: {parent.detail}")
            if parent_claims.subject_agent_id != claims.issuer_id:
                return AuthorityResult(False, "DELEGATION_IMPERSONATION", "issuer is not the subject of the parent capability")
            if claims.delegation_depth != parent_claims.delegation_depth + 1:
                return AuthorityResult(False, "DELEGATION_DEPTH_MISMATCH", "delegation depth does not follow parent")
            if claims.delegation_depth > parent_claims.max_depth:
                return AuthorityResult(False, "DELEGATION_DEPTH_EXCEEDED", "maximum delegation depth reached")
            if parse_iso(claims.expires_at) > parse_iso(parent_claims.expires_at) or \
                    _effective_expiry(claims) > _effective_expiry(parent_claims):
                return AuthorityResult(False, "DELEGATION_EXPIRY_EXCEEDS_PARENT",
                                       "delegated capability expires after its parent")
            if not patterns_cover(parent_claims.actions, claims.actions):
                return AuthorityResult(False, "DELEGATION_ACTION_EXPANSION", "delegated actions exceed parent scope")
            if not patterns_cover(parent_claims.resources, claims.resources):
                return AuthorityResult(False, "DELEGATION_RESOURCE_EXPANSION", "delegated resources exceed parent scope")
            if not claims.constraints.tighter_or_equal(parent_claims.constraints):
                return AuthorityResult(False, "DELEGATION_CONSTRAINT_WEAKENING", "delegated constraints weaken parent constraints")
            if stored is None and not allow_unregistered:
                return AuthorityResult(False, "CAPABILITY_NOT_REGISTERED", "delegated capability is not registered")
            if stored is not None and stored["status"] == "revoked":
                return AuthorityResult(False, "CAPABILITY_REVOKED", "capability has been revoked")
            cap = self._claims_with_status(claims, stored, now)
            return AuthorityResult(True, capability=cap, chain=[self._chain_entry(cap)] + parent.chain)
        return AuthorityResult(False, "CAPABILITY_BAD_ISSUER", "unknown issuer type")

    def _claims_with_status(self, claims: CapabilityClaims, stored, now) -> dict[str, Any]:
        status = "active"
        if stored is not None and stored["status"] == "revoked":
            status = "revoked"
        elif parse_iso(claims.expires_at) <= now:
            status = "expired"
        token_json = stored["token_json"] if stored is not None else ""
        d = self._row_to_dict(claims, token_json, status)
        d["revoked_at"] = stored["revoked_at"] if stored is not None else None
        return d

    @staticmethod
    def _chain_entry(cap: dict[str, Any]) -> dict[str, Any]:
        return {
            "capability_id": cap["id"], "subject_agent_id": cap["subject_agent_id"],
            "issuer_type": cap["issuer_type"], "issuer_id": cap["issuer_id"],
            "delegation_depth": cap["delegation_depth"], "actions": cap["actions"],
            "resources": cap["resources"], "expires_at": cap["expires_at"],
        }

    # ------------------------------------------------------------------ request matching

    def _request_permitted(
        self, cap: dict[str, Any], action: str, resource: str, context: dict[str, Any]
    ) -> tuple[bool, str, str]:
        if not any(pattern_matches(p, action) for p in cap["actions"]):
            return False, "CAPABILITY_ACTION_NOT_PERMITTED", f"action {action!r} not covered by capability"
        if not any(pattern_matches(p, resource) for p in cap["resources"]):
            return False, "CAPABILITY_RESOURCE_NOT_PERMITTED", f"resource {resource!r} not covered by capability"
        c = Constraints.from_dict(cap["constraints"])
        now = utcnow()
        if c.expires_at and parse_iso(c.expires_at) <= now:
            return False, "CAPABILITY_EXPIRED", "capability constraint expired"
        if c.environments is not None:
            env = context.get("environment")
            if env not in c.environments:
                return False, "CAPABILITY_ENVIRONMENT_DENIED", f"environment {env!r} not permitted"
        if c.purposes is not None:
            purpose = context.get("purpose")
            if purpose not in c.purposes:
                return False, "CAPABILITY_PURPOSE_DENIED", f"purpose {purpose!r} not permitted"
        amount = context.get("amount")
        if c.max_amount is not None:
            if amount is None:
                return False, "CAPABILITY_AMOUNT_REQUIRED", "capability requires an amount within its limit"
            amount_dec = _dec(amount)
            limit = _dec(c.max_amount)
            if amount_dec is None or limit is None or amount_dec > limit:
                return False, "CAPABILITY_AMOUNT_EXCEEDED", f"amount {amount} exceeds limit {c.max_amount}"
            if c.currency and (context.get("currency") or "").upper() != c.currency.upper():
                return False, "CAPABILITY_CURRENCY_MISMATCH", f"currency must be {c.currency}"
        return True, "", ""

    def capabilities_for_agent(self, org_id: str, agent_id: str, now=None) -> list[dict[str, Any]]:
        now = now or utcnow()
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM capabilities WHERE org_id = ? AND subject_agent_id = ? AND status = 'active' ORDER BY issued_at DESC",
                (org_id, agent_id),
            ).fetchall()
        out = []
        for r in rows:
            cap = {
                "id": r["id"], "org_id": r["org_id"], "subject_agent_id": r["subject_agent_id"],
                "issuer_agent_id": r["issuer_agent_id"], "issuer_issuer_id": r["issuer_issuer_id"],
                "parent_id": r["parent_id"], "delegation_depth": r["delegation_depth"], "max_depth": r["max_depth"],
                "actions": pj(r["actions"], []), "resources": pj(r["resources"], []),
                "constraints": pj(r["constraints"], {}), "status": "active", "issued_at": r["issued_at"],
                "expires_at": r["expires_at"], "revoked_at": r["revoked_at"], "token": r["token_json"],
            }
            if parse_iso(r["expires_at"]) <= now:
                cap["status"] = "expired"
            out.append(cap)
        return out

    def get(self, org_id: str, capability_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute(
                "SELECT * FROM capabilities WHERE id = ? AND org_id = ?", (capability_id, org_id)
            ).fetchone()
        if not r:
            return None
        return {
            "id": r["id"], "org_id": r["org_id"], "subject_agent_id": r["subject_agent_id"],
            "issuer_agent_id": r["issuer_agent_id"], "issuer_issuer_id": r["issuer_issuer_id"],
            "parent_id": r["parent_id"], "delegation_depth": r["delegation_depth"], "max_depth": r["max_depth"],
            "actions": pj(r["actions"], []), "resources": pj(r["resources"], []),
            "constraints": pj(r["constraints"], {}), "status": r["status"], "issued_at": r["issued_at"],
            "expires_at": r["expires_at"], "revoked_at": r["revoked_at"], "revoked_reason": r["revoked_reason"],
            "token": r["token_json"],
        }

    def list(self, org_id: str, *, subject_agent_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q = "SELECT * FROM capabilities WHERE org_id = ?"
        params: list[Any] = [org_id]
        if subject_agent_id:
            q += " AND subject_agent_id = ?"
            params.append(subject_agent_id)
        q += " ORDER BY issued_at DESC LIMIT ?"
        params.append(min(limit, 1000))
        with self.db.read() as conn:
            rows = conn.execute(q, params).fetchall()
        return [
            {
                "id": r["id"], "subject_agent_id": r["subject_agent_id"], "issuer_agent_id": r["issuer_agent_id"],
                "issuer_issuer_id": r["issuer_issuer_id"], "parent_id": r["parent_id"],
                "delegation_depth": r["delegation_depth"], "max_depth": r["max_depth"],
                "actions": pj(r["actions"], []), "resources": pj(r["resources"], []),
                "constraints": pj(r["constraints"], {}), "status": r["status"], "issued_at": r["issued_at"],
                "expires_at": r["expires_at"], "revoked_at": r["revoked_at"],
            }
            for r in rows
        ]

    def revoke(self, org_id: str, capability_id: str, *, reason: str, actor: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM capabilities WHERE id = ? AND org_id = ?", (capability_id, org_id)
            ).fetchone()
            if not row:
                raise ValidationError("capability not found")
            if row["status"] == "revoked":
                return self.get(org_id, capability_id)  # type: ignore[return-value]
            conn.execute(
                "UPDATE capabilities SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ? AND org_id = ?",
                (iso(), reason, capability_id, org_id),
            )
            self._revoke_descendants(conn, org_id, capability_id, reason, actor)
            self.p.ledger.append(
                conn, org_id, "capability.revoked",
                {"capability_id": capability_id, "subject_agent_id": row["subject_agent_id"], "reason": reason},
                actor=actor, subject=row["subject_agent_id"],
            )
        return self.get(org_id, capability_id)  # type: ignore[return-value]

    def _revoke_descendants(self, conn, org_id: str, parent_id: str, reason: str, actor: str) -> None:
        """Revoke every capability derived from a revoked parent (cascading revocation)."""
        frontier = [parent_id]
        while frontier:
            pid = frontier.pop()
            children = conn.execute(
                "SELECT id, subject_agent_id FROM capabilities WHERE org_id = ? AND parent_id = ? AND status = 'active'",
                (org_id, pid),
            ).fetchall()
            for ch in children:
                conn.execute(
                    "UPDATE capabilities SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ?",
                    (iso(), f"parent {parent_id} revoked: {reason}", ch["id"]),
                )
                self.p.ledger.append(
                    conn, org_id, "capability.revoked",
                    {"capability_id": ch["id"], "subject_agent_id": ch["subject_agent_id"],
                     "reason": "parent revoked", "parent_id": parent_id},
                    actor=actor, subject=ch["subject_agent_id"],
                )
                frontier.append(ch["id"])

    def revoke_all_for_agent(self, conn, org_id: str, agent_id: str, *, reason: str, actor: str) -> int:
        rows = conn.execute(
            "SELECT id, subject_agent_id FROM capabilities WHERE org_id = ? AND subject_agent_id = ? AND status = 'active'",
            (org_id, agent_id),
        ).fetchall()
        for r in rows:
            conn.execute(
                "UPDATE capabilities SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ?",
                (iso(), reason, r["id"]),
            )
            self.p.ledger.append(
                conn, org_id, "capability.revoked",
                {"capability_id": r["id"], "subject_agent_id": agent_id, "reason": reason, "agent_revoked": True},
                actor=actor, subject=agent_id,
            )
        # capabilities issued by this agent (delegations) are revoked too
        issued = conn.execute(
            "SELECT id FROM capabilities WHERE org_id = ? AND issuer_agent_id = ? AND status = 'active'", (org_id, agent_id)
        ).fetchall()
        for r in issued:
            conn.execute(
                "UPDATE capabilities SET status = 'revoked', revoked_at = ?, revoked_reason = ? WHERE id = ?",
                (iso(), reason, r["id"]),
            )
        return len(rows) + len(issued)
