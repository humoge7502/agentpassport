"""Enterprise control plane: organisations, users, RBAC, sessions, API keys, audit."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .crypto import (
    decrypt_secret,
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
    "org:billing": {"OWNER"},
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
            except (TypeError, ValueError):
                raise ValidationError(f"setting {k} must be numeric")
            lo, hi = spec
            if not (lo <= num <= hi):
                raise ValidationError(f"setting {k} must be between {lo} and {hi}")
            out[k] = num if isinstance(lo, float) else int(num)
    return out


class ControlService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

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
        from datetime import datetime, timezone
        conn.execute(
            "INSERT INTO sessions(token_hash, user_id, org_id, created_at, expires_at) VALUES (?,?,?,?,?)",
            (hash_token(token), user_id, org_id, iso(now), iso(datetime.fromtimestamp(expires, tz=timezone.utc))),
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

    def switch_org(self, token: str, org_id: str) -> dict[str, Any]:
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
