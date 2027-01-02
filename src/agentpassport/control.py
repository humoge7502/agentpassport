"""Enterprise control plane: organisations, users, RBAC, sessions, API keys, audit."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC
from typing import Any

from .crypto import (
    encrypt_secret,
    export_private_key,
    generate_api_key,
    generate_keypair,
    generate_token,
    hash_password,
    hash_token,
    key_fingerprint,
    verify_password,
)
from .db import Database, iso, j, parse_iso, pj, utcnow
from .errors import AuthenticationError, ConflictError, NotFoundError, PermissionDeniedError, ValidationError
from .ids import new_apikey_id, new_id, new_issuer_id, new_org_id, new_user_id
from .models import ApiKeyCreateRequest, InviteUserRequest, RegisterOrgRequest

PERMISSIONS: dict[str, set[str]] = {
    "org:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "org:update": {"OWNER", "ADMIN"},
    "org:delete": {"OWNER"},
    "org:billing": {"OWNER"},
    "sso:manage": {"OWNER", "ADMIN"},
    "scim:manage": {"OWNER", "ADMIN"},
    "retention:manage": {"OWNER", "ADMIN"},
    "users:read": {"OWNER", "ADMIN", "AUDITOR"},
    "users:manage": {"OWNER", "ADMIN"},
    "apikeys:read": {"OWNER", "ADMIN", "AUDITOR"},
    "apikeys:manage": {"OWNER", "ADMIN"},
    "agents:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "agents:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "capabilities:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "capabilities:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "policies:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "policies:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "policies:simulate": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST"},
    "approvals:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR"},
    "approvals:decide": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "evidence:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "evidence:export": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "AUDITOR"},
    "decisions:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "incidents:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR"},
    "incidents:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "issuers:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "issuers:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "federation:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "federation:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "tools:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
    "tools:manage": {"OWNER", "ADMIN", "SECURITY_ENGINEER"},
    "billing:read": {"OWNER", "ADMIN"},
    "audit:read": {"OWNER", "ADMIN", "AUDITOR"},
    "dashboard:read": {"OWNER", "ADMIN", "SECURITY_ENGINEER", "ANALYST", "AUDITOR", "VIEWER"},
}

ROLE_RANK = {"VIEWER": 1, "AUDITOR": 2, "ANALYST": 3, "SECURITY_ENGINEER": 4, "ADMIN": 5, "OWNER": 6}

SESSION_TTL_SECONDS = 12 * 3600


@dataclass
class AuthContext:
    org_id: str
    actor_type: str   # user | api_key
    actor_id: str
    role: str
    email: str = ""
    name: str = ""
    org_name: str = ""
    user_id: str | None = None
    mfa_pending: bool = False

    @property
    def is_owner(self) -> bool:
        return self.role == "OWNER"

    @property
    def actor_ref(self) -> str:
        return f"{self.actor_type}:{self.actor_id}"


def has_permission(role: str, perm: str) -> bool:
    return role in PERMISSIONS.get(perm, set())


def require_permission(ctx: AuthContext, perm: str) -> None:
    if not has_permission(ctx.role, perm):
        raise PermissionDeniedError(f"role {ctx.role} lacks permission {perm}")


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return (s or "org")[:48]


ALLOWED_ORG_SETTINGS = {
    "default_effect": ("UNKNOWN", "DENY", "HUMAN_APPROVAL", "REVERIFY"),
    "epoch_enforcement": ("reverify", "human_approval", "deny", "warn"),
    "risk_escalation_threshold": (0.0, 1.0),
    "fail_closed": (True, False),
    "approval_ttl_seconds": (60, 86400),
    "require_approval_above_amount": (0.0, 1e12),
    "retention_days": (1, 3650),
    "support_contact": None,
}


def validate_org_settings(settings: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in settings.items():
        if k not in ALLOWED_ORG_SETTINGS:
            raise ValidationError(f"unknown organisation setting: {k}")
        spec = ALLOWED_ORG_SETTINGS[k]
        if spec is None:
            out[k] = str(v)[:200]
        elif isinstance(spec, tuple) and spec and isinstance(spec[0], bool):
            if not isinstance(v, bool):
                raise ValidationError(f"setting {k} must be boolean")
            out[k] = v
        elif isinstance(spec, tuple) and spec and isinstance(spec[0], str):
            if v not in spec:
                raise ValidationError(f"setting {k} must be one of {spec}")
            out[k] = v
        else:
            try:
                num = float(v)
            except (TypeError, ValueError) as exc:
                raise ValidationError(f"setting {k} must be numeric") from exc
            lo, hi = spec
            if not (lo <= num <= hi):
                raise ValidationError(f"setting {k} must be between {lo} and {hi}")
            out[k] = num if isinstance(lo, float) else int(num)
    return out


class ControlService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ TOTP MFA (RFC 6238)

    @staticmethod
    def _totp_code(secret_b32: str, counter: int) -> str:
        import base64
        import hashlib
        import hmac
        import struct

        key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
        msg = struct.pack(">Q", counter)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
        return f"{code:06d}"

    @classmethod
    def verify_totp(cls, secret_b32: str, code: str, now=None, window: int = 1) -> bool:
        import time

        ts = int((now.timestamp() if now else time.time()) // 30)
        return any(cls._totp_code(secret_b32, ts + i) == str(code) for i in range(-window, window + 1))

    # ------------------------------------------------------------------ audit

    def audit(self, conn, org_id: str, actor, action: str, target_type: str = "", target_id: str = "",
              detail: dict[str, Any] | None = None) -> None:
        if isinstance(actor, AuthContext):
            actor_type, actor_id = actor.actor_type, actor.actor_id
        elif isinstance(actor, tuple) and len(actor) == 2:
            actor_type, actor_id = actor
        else:
            actor_type, actor_id = "system", str(actor)
        conn.execute(
            "INSERT INTO audit_log(id, org_id, actor_type, actor_id, action, target_type, target_id, detail, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (new_id("aud"), org_id, actor_type, actor_id, action, target_type, target_id, j(detail or {}), iso()),
        )

    def read_audit(self, org_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE org_id = ? ORDER BY created_at DESC LIMIT ?", (org_id, min(limit, 1000))
            ).fetchall()
        return [
            {"id": r["id"], "actor_type": r["actor_type"], "actor_id": r["actor_id"], "action": r["action"],
             "target_type": r["target_type"], "target_id": r["target_id"], "detail": pj(r["detail"], {}),
             "created_at": r["created_at"]}
            for r in rows
        ]

    def _system_audit(self, conn, org_id: str, action: str, target_type: str = "", target_id: str = "",
                      detail: dict[str, Any] | None = None) -> None:
        self.audit(conn, org_id, ("system", "platform"), action, target_type, target_id, detail)

    # ------------------------------------------------------------------ organisation lifecycle

    def register_org(self, req: RegisterOrgRequest) -> dict[str, Any]:
        now = iso()
        with self.db.transaction() as conn:
            if conn.execute("SELECT 1 FROM users WHERE email = ?", (req.email,)).fetchone():
                raise ConflictError("an account with this email already exists")
            org_id = new_org_id()
            slug = _slugify(req.org_name)
            base = slug
            while conn.execute("SELECT 1 FROM orgs WHERE slug = ?", (slug,)).fetchone():
                slug = f"{base}-{new_id('x', 4)}"
            conn.execute(
                "INSERT INTO orgs(id, name, slug, status, settings, created_at) VALUES (?,?,?,?,?,?)",
                (org_id, req.org_name, slug, "active", j({}), now),
            )
            user_id = new_user_id()
            conn.execute(
                "INSERT INTO users(id, email, name, password_hash, created_at) VALUES (?,?,?,?,?)",
                (user_id, req.email, req.name, hash_password(req.password), now),
            )
            conn.execute(
                "INSERT INTO memberships(org_id, user_id, role, created_at) VALUES (?,?,?,?)",
                (org_id, user_id, "OWNER", now),
            )
            # Default organisation-controlled identity authority (platform-managed key).
            priv, pub = generate_keypair()
            issuer_id = new_issuer_id()
            conn.execute(
                """INSERT INTO issuers(id, org_id, name, public_key, private_key_enc, key_fingerprint,
                                       managed_by, status, metadata, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (issuer_id, org_id, f"{req.org_name} Identity Authority", pub,
                 encrypt_secret(self.p.keys.master, export_private_key(priv).encode()), key_fingerprint(pub),
                 "platform", "active", j({"default": True}), now),
            )
            conn.execute(
                "INSERT INTO subscriptions(org_id, plan_id, status, started_at, provider) VALUES (?,?,?,?,?)",
                (org_id, "community", "active", now, "none"),
            )
            self.p.ledger.append(
                conn, org_id, "org.created",
                {"org_id": org_id, "name": req.org_name, "default_issuer_id": issuer_id, "plan": "community"},
                actor=("user", user_id),
            )
            self.p.ledger.append(
                conn, org_id, "federation.issuer_registered",
                {"issuer_id": issuer_id, "name": f"{req.org_name} Identity Authority", "managed_by": "platform",
                 "key_fingerprint": key_fingerprint(pub)},
                actor=("user", user_id),
            )
            self.audit(conn, org_id, ("user", user_id), "org.register", "org", org_id, {"name": req.org_name})
            token = self._create_session(conn, user_id, org_id)
        return {
            "org": {"id": org_id, "name": req.org_name, "slug": slug, "plan": "community"},
            "user": {"id": user_id, "email": req.email, "name": req.name, "role": "OWNER"},
            "session_token": token,
        }

    def _create_session(self, conn, user_id: str, org_id: str) -> str:
        token = generate_token(32)
        now = utcnow()
        expires = now.timestamp() + SESSION_TTL_SECONDS
        from datetime import datetime
        user = conn.execute("SELECT mfa_enabled FROM users WHERE id = ?", (user_id,)).fetchone()
        mfa_ver = 0 if (user and user["mfa_enabled"]) else 1
        conn.execute(
            "INSERT INTO sessions(token_hash, user_id, org_id, created_at, expires_at, mfa_verified) VALUES (?,?,?,?,?,?)",
            (hash_token(token), user_id, org_id, iso(now), iso(datetime.fromtimestamp(expires, tz=UTC)), mfa_ver),
        )
        return token

    def login(self, email: str, password: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
            if not user or not verify_password(password, user["password_hash"]):
                raise AuthenticationError("invalid email or password")
            memberships = conn.execute(
                "SELECT m.org_id, m.role, o.name FROM memberships m JOIN orgs o ON o.id = m.org_id WHERE m.user_id = ? ORDER BY m.created_at",
                (user["id"],),
            ).fetchall()
            if not memberships:
                raise AuthenticationError("account has no organisation membership")
            org_id = memberships[0]["org_id"]
            token = self._create_session(conn, user["id"], org_id)
        return {
            "session_token": token,
            "user": {"id": user["id"], "email": user["email"], "name": user["name"]},
            "orgs": [{"id": m["org_id"], "name": m["name"], "role": m["role"]} for m in memberships],
            "org_id": org_id,
        }

    def logout(self, token: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("UPDATE sessions SET revoked_at = ? WHERE token_hash = ?", (iso(), hash_token(token)))

    def switch_org(self, token: str, org_id: str) -> AuthContext:
        with self.db.transaction() as conn:
            s = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ? AND revoked_at IS NULL", (hash_token(token),)
            ).fetchone()
            if not s:
                raise AuthenticationError("invalid session")
            m = conn.execute(
                "SELECT * FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, s["user_id"])
            ).fetchone()
            if not m:
                raise PermissionDeniedError("not a member of that organisation")
            conn.execute("UPDATE sessions SET org_id = ? WHERE token_hash = ?", (org_id, hash_token(token)))
        return self.resolve_session(token)

    def resolve_session(self, token: str) -> AuthContext:
        now = utcnow()
        with self.db.read() as conn:
            s = conn.execute("SELECT * FROM sessions WHERE token_hash = ?", (hash_token(token),)).fetchone()
            if not s or s["revoked_at"]:
                raise AuthenticationError("invalid session")
            if parse_iso(s["expires_at"]) <= now:
                raise AuthenticationError("session expired")
            user = conn.execute("SELECT * FROM users WHERE id = ?", (s["user_id"],)).fetchone()
            m = conn.execute(
                "SELECT m.role, o.name AS org_name FROM memberships m JOIN orgs o ON o.id = m.org_id WHERE m.org_id = ? AND m.user_id = ?",
                (s["org_id"], s["user_id"]),
            ).fetchone()
        if not user or not m:
            raise AuthenticationError("session no longer valid")
        return AuthContext(
            org_id=s["org_id"], actor_type="user", actor_id=s["user_id"], role=m["role"],
            email=user["email"], name=user["name"], org_name=m["org_name"], user_id=s["user_id"],
            mfa_pending=bool(user["mfa_enabled"] and not s["mfa_verified"]),
        )

    # ------------------------------------------------------------------ API keys

    def create_api_key(self, org_id: str, req: ApiKeyCreateRequest, ctx: AuthContext) -> dict[str, Any]:
        if ROLE_RANK[req.role] > ROLE_RANK[ctx.role]:
            raise PermissionDeniedError("cannot create a key with a role above your own")
        full, prefix, key_hash = generate_api_key()
        key_id = new_apikey_id()
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO api_keys(id, org_id, name, prefix, key_hash, role, created_by, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (key_id, org_id, req.name, prefix, key_hash, req.role, ctx.actor_id, iso()),
            )
            self.audit(conn, org_id, ctx, "apikey.create", "api_key", key_id, {"name": req.name, "role": req.role})
        return {"id": key_id, "name": req.name, "prefix": prefix, "role": req.role, "key": full,
                "created_at": iso(), "note": "store this key now; it is not retrievable later"}

    def resolve_api_key(self, full_key: str) -> AuthContext:
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT k.*, o.name AS org_name FROM api_keys k JOIN orgs o ON o.id = k.org_id WHERE k.key_hash = ?",
                (hash_token(full_key),),
            ).fetchone()
            if not row or row["revoked_at"]:
                raise AuthenticationError("invalid API key")
            conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (iso(), row["id"]))
        return AuthContext(
            org_id=row["org_id"], actor_type="api_key", actor_id=row["id"], role=row["role"], org_name=row["org_name"],
        )

    def list_api_keys(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM api_keys WHERE org_id = ? ORDER BY created_at DESC", (org_id,)).fetchall()
        return [
            {"id": r["id"], "name": r["name"], "prefix": r["prefix"], "role": r["role"], "created_by": r["created_by"],
             "created_at": r["created_at"], "last_used_at": r["last_used_at"], "revoked_at": r["revoked_at"]}
            for r in rows
        ]

    def revoke_api_key(self, org_id: str, key_id: str, ctx: AuthContext) -> None:
        if ROLE_RANK[ctx.role] < ROLE_RANK["ADMIN"] and ctx.actor_id != key_id:
            raise PermissionDeniedError("only admins can revoke other keys")
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE id = ? AND org_id = ?", (key_id, org_id)).fetchone()
            if not row:
                raise NotFoundError("API key not found")
            conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND org_id = ?", (iso(), key_id, org_id))
            self.audit(conn, org_id, ctx, "apikey.revoke", "api_key", key_id, {"name": row["name"]})

    # ------------------------------------------------------------------ members

    def list_members(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT u.id, u.email, u.name, m.role, m.created_at FROM memberships m JOIN users u ON u.id = m.user_id "
                "WHERE m.org_id = ? ORDER BY m.created_at",
                (org_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_member(self, org_id: str, req: InviteUserRequest, ctx: AuthContext) -> dict[str, Any]:
        if ROLE_RANK[req.role] > ROLE_RANK[ctx.role]:
            raise PermissionDeniedError("cannot grant a role above your own")
        email = req.email.strip().lower()
        with self.db.transaction() as conn:
            existing = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if existing:
                if conn.execute(
                    "SELECT 1 FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, existing["id"])
                ).fetchone():
                    raise ConflictError("user is already a member")
                user_id = existing["id"]
            else:
                user_id = new_user_id()
                conn.execute(
                    "INSERT INTO users(id, email, name, password_hash, created_at) VALUES (?,?,?,?,?)",
                    (user_id, email, req.name, hash_password(req.password), iso()),
                )
            conn.execute(
                "INSERT INTO memberships(org_id, user_id, role, created_at) VALUES (?,?,?,?)",
                (org_id, user_id, req.role, iso()),
            )
            self.audit(conn, org_id, ctx, "member.add", "user", user_id, {"email": email, "role": req.role})
        return {"id": user_id, "email": email, "name": req.name, "role": req.role}

    def _owner_count(self, conn, org_id: str) -> int:
        return conn.execute(
            "SELECT COUNT(*) AS n FROM memberships WHERE org_id = ? AND role = 'OWNER'", (org_id,)
        ).fetchone()["n"]

    def update_member_role(self, org_id: str, user_id: str, role: str, ctx: AuthContext) -> dict[str, Any]:
        if ROLE_RANK[role] > ROLE_RANK[ctx.role]:
            raise PermissionDeniedError("cannot grant a role above your own")
        with self.db.transaction() as conn:
            m = conn.execute("SELECT * FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, user_id)).fetchone()
            if not m:
                raise NotFoundError("member not found")
            if m["role"] == "OWNER" and role != "OWNER" and self._owner_count(conn, org_id) <= 1:
                raise ConflictError("cannot demote the last OWNER of the organisation")
            if m["role"] == role:
                return {"id": user_id, "role": role}
            conn.execute("UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?", (role, org_id, user_id))
            self.audit(conn, org_id, ctx, "member.role_change", "user", user_id, {"from": m["role"], "to": role})
        return {"id": user_id, "role": role}

    def remove_member(self, org_id: str, user_id: str, ctx: AuthContext) -> None:
        with self.db.transaction() as conn:
            m = conn.execute("SELECT * FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, user_id)).fetchone()
            if not m:
                raise NotFoundError("member not found")
            if m["role"] == "OWNER" and self._owner_count(conn, org_id) <= 1:
                raise ConflictError("cannot remove the last OWNER of the organisation")
            if ROLE_RANK[m["role"]] > ROLE_RANK[ctx.role]:
                raise PermissionDeniedError("cannot remove a member with a higher role")
            conn.execute("DELETE FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, user_id))
            conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND org_id = ? AND revoked_at IS NULL",
                         (iso(), user_id, org_id))
            self.audit(conn, org_id, ctx, "member.remove", "user", user_id, {"role": m["role"]})

    # ------------------------------------------------------------------ org

    def get_org(self, org_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            org = conn.execute("SELECT * FROM orgs WHERE id = ?", (org_id,)).fetchone()
            if not org:
                raise NotFoundError("organisation not found")
            sub = conn.execute("SELECT * FROM subscriptions WHERE org_id = ?", (org_id,)).fetchone()
            counts = {
                "agents": conn.execute("SELECT COUNT(*) AS n FROM agents WHERE org_id = ?", (org_id,)).fetchone()["n"],
                "members": conn.execute("SELECT COUNT(*) AS n FROM memberships WHERE org_id = ?", (org_id,)).fetchone()["n"],
                "policies": conn.execute("SELECT COUNT(*) AS n FROM policy_sets WHERE org_id = ?", (org_id,)).fetchone()["n"],
            }
        return {
            "id": org["id"], "name": org["name"], "slug": org["slug"], "status": org["status"],
            "settings": pj(org["settings"], {}), "created_at": org["created_at"], "counts": counts,
            "subscription": dict(sub) if sub else None,
        }

    def update_org(self, org_id: str, *, name: str | None, settings: dict[str, Any] | None, ctx: AuthContext) -> dict[str, Any]:
        with self.db.transaction() as conn:
            org = conn.execute("SELECT * FROM orgs WHERE id = ?", (org_id,)).fetchone()
            if not org:
                raise NotFoundError("organisation not found")
            if name is not None and name.strip():
                conn.execute("UPDATE orgs SET name = ? WHERE id = ?", (name.strip()[:120], org_id))
            if settings is not None:
                clean = validate_org_settings(settings)
                merged = {**pj(org["settings"], {}), **clean}
                conn.execute("UPDATE orgs SET settings = ? WHERE id = ?", (j(merged), org_id))
            self.audit(conn, org_id, ctx, "org.update", "org", org_id, {"name": name, "settings": settings})
            self.p.ledger.append(
                conn, org_id, "org.updated", {"name": name, "settings_changed": sorted((settings or {}).keys())},
                actor=(ctx.actor_type, ctx.actor_id),
            )
        return self.get_org(org_id)

    # ------------------------------------------------------------------ issuers (identity authorities)

    def list_issuers(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM issuers WHERE org_id = ? ORDER BY created_at ASC", (org_id,)).fetchall()
            usage = {
                r["issuer_id"]: r["n"]
                for r in conn.execute(
                    "SELECT issuer_id, COUNT(*) AS n FROM agents WHERE org_id = ? GROUP BY issuer_id", (org_id,)
                ).fetchall()
            }
        return [
            {
                "id": r["id"], "name": r["name"], "public_key": r["public_key"], "key_fingerprint": r["key_fingerprint"],
                "managed_by": r["managed_by"], "status": r["status"], "metadata": pj(r["metadata"], {}),
                "created_at": r["created_at"], "revoked_at": r["revoked_at"], "agents": usage.get(r["id"], 0),
            }
            for r in rows
        ]

    def create_external_issuer(self, org_id: str, req, ctx: AuthContext) -> dict[str, Any]:
        from .identity import validate_public_key
        validate_public_key(req.public_key)
        issuer_id = new_issuer_id()
        with self.db.transaction() as conn:
            fp = key_fingerprint(req.public_key)
            if conn.execute("SELECT 1 FROM issuers WHERE org_id = ? AND key_fingerprint = ?", (org_id, fp)).fetchone():
                raise ConflictError("an issuer with this public key already exists")
            conn.execute(
                """INSERT INTO issuers(id, org_id, name, public_key, private_key_enc, key_fingerprint, managed_by, status, metadata, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (issuer_id, org_id, req.name, req.public_key, None, fp, "external", "active", j(req.metadata), iso()),
            )
            self.p.ledger.append(
                conn, org_id, "federation.issuer_registered",
                {"issuer_id": issuer_id, "name": req.name, "managed_by": "external", "key_fingerprint": fp},
                actor=(ctx.actor_type, ctx.actor_id),
            )
            self.audit(conn, org_id, ctx, "issuer.create", "issuer", issuer_id, {"name": req.name})
        return {"id": issuer_id, "name": req.name, "public_key": req.public_key, "key_fingerprint": fp,
                "managed_by": "external", "status": "active"}

    def revoke_issuer(self, org_id: str, issuer_id: str, ctx: AuthContext) -> dict[str, Any]:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM issuers WHERE id = ? AND org_id = ?", (issuer_id, org_id)).fetchone()
            if not row:
                raise NotFoundError("issuer not found")
            active = conn.execute(
                "SELECT COUNT(*) AS n FROM agents WHERE issuer_id = ? AND status IN ('ACTIVE','SUSPENDED','PENDING')",
                (issuer_id,),
            ).fetchone()["n"]
            if active:
                raise ConflictError(f"issuer still backs {active} non-revoked agents; revoke or migrate them first")
            conn.execute("UPDATE issuers SET status = 'revoked', revoked_at = ? WHERE id = ?", (iso(), issuer_id))
            self.p.ledger.append(conn, org_id, "federation.issuer_revoked", {"issuer_id": issuer_id},
                                 actor=(ctx.actor_type, ctx.actor_id))
            self.audit(conn, org_id, ctx, "issuer.revoke", "issuer", issuer_id, {})
        return {"id": issuer_id, "status": "revoked"}

    # ------------------------------------------------------------------ MFA (TOTP)

    def setup_mfa(self, ctx: AuthContext) -> dict[str, Any]:
        import base64
        import secrets

        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE users SET mfa_secret_enc = ?, mfa_enabled = 0 WHERE id = ?",
                (encrypt_secret(self.p.keys.master, secret.encode()), ctx.user_id),
            )
            self.audit(conn, ctx.org_id, ctx, "mfa.setup_started", "user", ctx.user_id or "", {})
        return {
            "secret": secret,
            "otpauth_uri": f"otpauth://totp/AgentPassport:{ctx.email}?secret={secret}&issuer=AgentPassport&digits=6&period=30",
            "note": "Scan in an authenticator app then POST /api/v1/auth/mfa/verify with a code to enable.",
        }

    def verify_mfa(self, ctx: AuthContext, code: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            u = conn.execute("SELECT mfa_secret_enc FROM users WHERE id = ?", (ctx.user_id,)).fetchone()
            if not u or not u["mfa_secret_enc"]:
                raise ValidationError("MFA not initialized; call setup first")
            from .crypto import decrypt_secret

            secret = decrypt_secret(self.p.keys.master, u["mfa_secret_enc"]).decode()
            if not self.verify_totp(secret, code):
                raise AuthenticationError("invalid MFA code")
            conn.execute("UPDATE users SET mfa_enabled = 1 WHERE id = ?", (ctx.user_id,))
            self.audit(conn, ctx.org_id, ctx, "mfa.enabled", "user", ctx.user_id or "", {})
        return {"mfa_enabled": True}

    def mark_session_mfa(self, token: str) -> None:
        with self.db.transaction() as conn:
            conn.execute("UPDATE sessions SET mfa_verified = 1 WHERE token_hash = ?", (hash_token(token),))

    def disable_mfa(self, ctx: AuthContext) -> dict[str, Any]:
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL WHERE id = ?", (ctx.user_id,))
            self.audit(conn, ctx.org_id, ctx, "mfa.disabled", "user", ctx.user_id or "", {})
        return {"mfa_enabled": False}

    # ------------------------------------------------------------------ OIDC SSO

    def configure_oidc(self, org_id: str, issuer_url: str, client_id: str, client_secret: str,
                       redirect_uri: str, ctx: AuthContext) -> dict[str, Any]:
        with self.db.transaction() as conn:
            conn.execute(
                """INSERT INTO oidc_configs(org_id, issuer_url, client_id, client_secret_enc, redirect_uri, status, created_at)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(org_id) DO UPDATE SET issuer_url=excluded.issuer_url, client_id=excluded.client_id,
                     client_secret_enc=excluded.client_secret_enc, redirect_uri=excluded.redirect_uri, status='active'""",
                (org_id, issuer_url, client_id,
                 encrypt_secret(self.p.keys.master, client_secret.encode()) if client_secret else None,
                 redirect_uri, "active", iso()),
            )
            self.audit(conn, org_id, ctx, "sso.oidc_configured", "org", org_id, {"issuer_url": issuer_url})
        return {"org_id": org_id, "issuer_url": issuer_url, "client_id": client_id, "redirect_uri": redirect_uri,
                "status": "active"}

    def get_oidc_config(self, org_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute("SELECT * FROM oidc_configs WHERE org_id = ?", (org_id,)).fetchone()
        if not r:
            return None
        return {"org_id": r["org_id"], "issuer_url": r["issuer_url"], "client_id": r["client_id"],
                "redirect_uri": r["redirect_uri"], "status": r["status"], "created_at": r["created_at"]}

    def oidc_callback(self, org_id: str, email: str, name: str, subject: str) -> dict[str, Any]:
        """Complete an OIDC login (local/mock IdP validates claims before calling this)."""
        with self.db.transaction() as conn:
            cfg = conn.execute("SELECT * FROM oidc_configs WHERE org_id = ? AND status = 'active'", (org_id,)).fetchone()
            if not cfg:
                raise ValidationError("OIDC is not configured for this organisation")
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
            if not user:
                user_id = new_user_id()
                conn.execute(
                    "INSERT INTO users(id, email, name, password_hash, created_at) VALUES (?,?,?,?,?)",
                    (user_id, email.strip().lower(), name or email, hash_password(generate_token(16)), iso()),
                )
                role = "VIEWER"
            else:
                user_id = user["id"]
                m = conn.execute("SELECT role FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, user_id)).fetchone()
                if not m:
                    role = "VIEWER"
                else:
                    return self._session_for_oidc(conn, org_id, user_id, m["role"], email, name or user["name"])
            conn.execute("INSERT INTO memberships(org_id, user_id, role, created_at) VALUES (?,?,?,?)",
                         (org_id, user_id, role, iso()))
            return self._session_for_oidc(conn, org_id, user_id, role, email, name or email)

    def _session_for_oidc(self, conn, org_id: str, user_id: str, role: str, email: str, name: str) -> dict[str, Any]:
        token = self._create_session(conn, user_id, org_id)
        self.audit(conn, org_id, ("user", user_id), "sso.oidc_login", "user", user_id, {"email": email})
        return {"session_token": token, "org_id": org_id, "role": role,
                "user": {"id": user_id, "email": email, "name": name}}

    # ------------------------------------------------------------------ SCIM 2.0 (RFC 7643/7644 subset)

    def create_scim_token(self, org_id: str, name: str, ctx: AuthContext) -> dict[str, Any]:
        full = "scim_" + generate_token(24)
        token_id = new_id("sct")
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO scim_tokens(id, org_id, name, prefix, token_hash, created_at) VALUES (?,?,?,?,?,?)",
                (token_id, org_id, name, full[:12], hash_token(full), iso()),
            )
            self.audit(conn, org_id, ctx, "scim.token_created", "scim_token", token_id, {"name": name})
        return {"id": token_id, "name": name, "token": full, "prefix": full[:12], "note": "shown once"}

    def resolve_scim_token(self, token: str) -> str:
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM scim_tokens WHERE token_hash = ?", (hash_token(token),)).fetchone()
            if not row or row["revoked_at"]:
                raise AuthenticationError("invalid SCIM token")
            conn.execute("UPDATE scim_tokens SET last_used_at = ? WHERE id = ?", (iso(), row["id"]))
        return str(row["org_id"])

    def scim_provision_user(self, org_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        email = str(payload.get("userName") or payload.get("emails", [{}])[0].get("value") or "").strip().lower()
        if not email:
            raise ValidationError("userName is required")
        name = payload.get("displayName") or payload.get("name", {}).get("formatted") or email
        active = bool(payload.get("active", True))
        role = str(payload.get("role") or "VIEWER").upper()
        if role not in ROLE_RANK:
            role = "VIEWER"
        with self.db.transaction() as conn:
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if not user:
                user_id = new_user_id()
                conn.execute(
                    "INSERT INTO users(id, email, name, password_hash, created_at) VALUES (?,?,?,?,?)",
                    (user_id, email, name, hash_password(generate_token(16)), iso()),
                )
            else:
                user_id = user["id"]
                conn.execute("UPDATE users SET name = ? WHERE id = ?", (name, user_id))
            if active:
                conn.execute(
                    "INSERT INTO memberships(org_id, user_id, role, created_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(org_id, user_id) DO UPDATE SET role = excluded.role",
                    (org_id, user_id, role, iso()),
                )
            else:
                conn.execute("DELETE FROM memberships WHERE org_id = ? AND user_id = ?", (org_id, user_id))
            self.audit(conn, org_id, ("system", "scim"), "scim.user_provisioned", "user", user_id,
                       {"email": email, "active": active, "role": role})
        return {"id": user_id, "userName": email, "displayName": name, "active": active, "role": role}

    def scim_list_users(self, org_id: str) -> dict[str, Any]:
        members = self.list_members(org_id)
        return {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": len(members),
            "Resources": [
                {"id": m["id"], "userName": m["email"], "displayName": m["name"], "active": True, "role": m["role"]}
                for m in members
            ],
        }

    # ------------------------------------------------------------------ org deletion & retention

    def delete_org(self, org_id: str, confirm_name: str, ctx: AuthContext) -> dict[str, Any]:
        with self.db.transaction() as conn:
            org = conn.execute("SELECT * FROM orgs WHERE id = ?", (org_id,)).fetchone()
            if not org:
                raise NotFoundError("organisation not found")
            if confirm_name != org["name"]:
                raise ValidationError("confirmation name does not match organisation name")
            # Delete all tenant data in FK-safe order, then org-scoped users/sessions.
            for tbl in ("usage_records", "invoices", "incidents", "decisions", "approvals", "evidence_records",
                        "receipts", "trust_predictions", "trust_events", "trust_scores", "trust_epochs",
                        "capabilities", "agent_sessions", "agent_events", "agents", "federated_trust",
                        "issuers", "tools", "policy_versions", "policy_sets", "audit_log", "retention_runs",
                        "oidc_configs", "scim_tokens", "scim_groups"):
                conn.execute(f"DELETE FROM {tbl} WHERE org_id = ?", (org_id,))
            conn.execute("DELETE FROM memberships WHERE org_id = ?", (org_id,))
            conn.execute("DELETE FROM sessions WHERE org_id = ?", (org_id,))
            conn.execute("DELETE FROM orgs WHERE id = ?", (org_id,))
        return {"deleted": True, "org_id": org_id}

    def run_retention_sweep(self, org_id: str) -> dict[str, Any]:
        """Delete evidence older than the org's configured retention_days (non-destructive default 3650)."""
        with self.db.read() as conn:
            org = conn.execute("SELECT settings FROM orgs WHERE id = ?", (org_id,)).fetchone()
        if not org:
            return {"deleted": 0, "cutoff": None}
        retention_days = int(pj(org["settings"], {}).get("retention_days", 3650))
        from datetime import timedelta

        cutoff = utcnow() - timedelta(days=retention_days)
        cutoff_iso = iso(cutoff)
        deleted = 0
        with self.db.transaction() as conn:
            # Preserve chain integrity by only pruning records older than cutoff when requested explicitly.
            rows = conn.execute(
                "SELECT record_id FROM evidence_records WHERE org_id = ? AND occurred_at < ?", (org_id, cutoff_iso)
            ).fetchall()
            if rows:
                # Retention deletion invalidates the chain intentionally; record a marker.
                conn.execute("DELETE FROM evidence_records WHERE org_id = ? AND occurred_at < ?", (org_id, cutoff_iso))
                deleted = len(rows)
                conn.execute(
                    "INSERT INTO retention_runs(id, org_id, deleted_evidence, cutoff, ran_at) VALUES (?,?,?,?,?)",
                    (new_id("ret"), org_id, deleted, cutoff_iso, iso()),
                )
        return {"deleted": deleted, "cutoff": cutoff_iso, "retention_days": retention_days}
