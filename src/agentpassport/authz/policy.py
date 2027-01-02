"""Policy management: versioned organisation policies (deny-overrides resolution)."""

from __future__ import annotations

import re
from typing import Any

from ..db import Database, iso, j, pj
from ..errors import ConflictError, NotFoundError, PolicyError
from ..ids import new_id, new_policy_id

REASON_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,79}$")
VALID_EFFECTS = ("ALLOW", "DENY", "HUMAN_APPROVAL", "REVERIFY")


def validate_definition(defn: dict[str, Any]) -> None:
    if defn.get("effect") not in VALID_EFFECTS:
        raise PolicyError("invalid effect")
    reason = defn.get("reason_code", "")
    if not REASON_RE.match(reason):
        raise PolicyError("reason_code must be UPPER_SNAKE_CASE (3-80 chars)")
    for field in ("actions", "resources"):
        patterns = defn.get(field) or ["*"]
        if not isinstance(patterns, list) or not patterns:
            raise PolicyError(f"{field} must be a non-empty list")
        if any(not isinstance(p, str) or not p for p in patterns):
            raise PolicyError(f"{field} entries must be non-empty strings")
    cond = defn.get("conditions") or {}
    for amt_field in ("amount_gte", "amount_lt"):
        if cond.get(amt_field) is not None:
            try:
                float(str(cond[amt_field]))
            except ValueError as exc:
                raise PolicyError(f"conditions.{amt_field} must be numeric") from exc
    trust = cond.get("trust")
    if trust is not None:
        if not isinstance(trust, dict):
            raise PolicyError("conditions.trust must be an object of dimension -> minimum")
        for dim, minimum in trust.items():
            if not isinstance(minimum, (int, float)) or not (0 <= float(minimum) <= 1):
                raise PolicyError(f"conditions.trust.{dim} must be between 0 and 1")
    if isinstance(defn.get("agents"), list) and not defn["agents"]:
        raise PolicyError("agents must be null or a non-empty list")


class PolicyService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ queries

    def active_policies(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                """SELECT ps.id AS policy_id, ps.name, pv.version, pv.priority, pv.effect, pv.definition
                   FROM policy_sets ps
                   JOIN policy_versions pv ON pv.policy_id = ps.id AND pv.version = ps.active_version
                   WHERE ps.org_id = ? AND ps.active_version > 0
                   ORDER BY pv.priority DESC, ps.name ASC""",
                (org_id,),
            ).fetchall()
        out = []
        for r in rows:
            defn = pj(r["definition"], {})
            out.append(
                {
                    "policy_id": r["policy_id"], "name": r["name"], "version": r["version"],
                    "priority": r["priority"], "effect": r["effect"],
                    "actions": defn.get("actions", ["*"]), "resources": defn.get("resources", ["*"]),
                    "agents": defn.get("agents"), "conditions": defn.get("conditions", {}),
                    "reason_code": defn.get("reason_code", "POLICY_RULE"),
                }
            )
        return out

    def list(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                """SELECT ps.*, pv.version AS active_version_num, pv.priority, pv.effect, pv.definition
                   FROM policy_sets ps
                   LEFT JOIN policy_versions pv ON pv.policy_id = ps.id AND pv.version = ps.active_version
                   WHERE ps.org_id = ? ORDER BY ps.created_at DESC""",
                (org_id,),
            ).fetchall()
            counts = {
                r["policy_id"]: r["n"]
                for r in conn.execute(
                    "SELECT policy_id, COUNT(*) AS n FROM policy_versions WHERE org_id = ? GROUP BY policy_id", (org_id,)
                ).fetchall()
            }
        out = []
        for r in rows:
            defn = pj(r["definition"], {}) if r["definition"] else {}
            out.append(
                {
                    "id": r["id"], "name": r["name"], "active_version": r["active_version"],
                    "version_count": counts.get(r["id"], 0), "created_at": r["created_at"],
                    "effect": r["effect"], "priority": r["priority"], "definition": defn,
                    "is_active": r["active_version"] > 0,
                }
            )
        return out

    def get(self, org_id: str, policy_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            ps = conn.execute(
                "SELECT * FROM policy_sets WHERE id = ? AND org_id = ?", (policy_id, org_id)
            ).fetchone()
            if not ps:
                raise NotFoundError("policy not found")
            versions = conn.execute(
                "SELECT * FROM policy_versions WHERE policy_id = ? AND org_id = ? ORDER BY version DESC", (policy_id, org_id)
            ).fetchall()
        return {
            "id": ps["id"], "name": ps["name"], "active_version": ps["active_version"],
            "created_at": ps["created_at"],
            "versions": [
                {
                    "version": v["version"], "priority": v["priority"], "effect": v["effect"],
                    "definition": pj(v["definition"], {}), "created_at": v["created_at"],
                    "created_by": v["created_by"], "active": v["version"] == ps["active_version"],
                }
                for v in versions
            ],
        }

    # ------------------------------------------------------------------ mutations

    def create(self, org_id: str, name: str, definition: dict[str, Any], *, actor: str) -> dict[str, Any]:
        validate_definition(definition)
        with self.db.transaction() as conn:
            dup = conn.execute("SELECT id FROM policy_sets WHERE org_id = ? AND name = ?", (org_id, name)).fetchone()
            if dup:
                raise ConflictError(f"policy named {name!r} already exists")
            pid = new_policy_id()
            now = iso()
            conn.execute(
                "INSERT INTO policy_sets(id, org_id, name, active_version, created_at) VALUES (?,?,?,?,?)",
                (pid, org_id, name, 1, now),
            )
            conn.execute(
                """INSERT INTO policy_versions(id, org_id, policy_id, version, priority, effect, definition, created_by, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (new_id("pv"), org_id, pid, 1, int(definition.get("priority", 100)), definition["effect"],
                 j(definition), actor, now),
            )
            self.p.ledger.append(
                conn, org_id, "policy.created",
                {"policy_id": pid, "name": name, "version": 1, "effect": definition["effect"],
                 "reason_code": definition["reason_code"]},
                actor=actor,
            )
        return self.get(org_id, pid)

    def add_version(
        self, org_id: str, policy_id: str, definition: dict[str, Any], *, actor: str, activate: bool = True
    ) -> dict[str, Any]:
        validate_definition(definition)
        with self.db.transaction() as conn:
            ps = conn.execute(
                "SELECT * FROM policy_sets WHERE id = ? AND org_id = ?", (policy_id, org_id)
            ).fetchone()
            if not ps:
                raise NotFoundError("policy not found")
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM policy_versions WHERE policy_id = ?", (policy_id,)
            ).fetchone()
            version = row["v"] + 1
            conn.execute(
                """INSERT INTO policy_versions(id, org_id, policy_id, version, priority, effect, definition, created_by, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (new_id("pv"), org_id, policy_id, version, int(definition.get("priority", 100)),
                 definition["effect"], j(definition), actor, iso()),
            )
            if activate:
                conn.execute(
                    "UPDATE policy_sets SET active_version = ? WHERE id = ? AND org_id = ?", (version, policy_id, org_id)
                )
            self.p.ledger.append(
                conn, org_id, "policy.version_created",
                {"policy_id": policy_id, "name": ps["name"], "version": version, "effect": definition["effect"],
                 "activated": activate, "reason_code": definition["reason_code"]},
                actor=actor,
            )
        return self.get(org_id, policy_id)

    def activate_version(self, org_id: str, policy_id: str, version: int, *, actor: str) -> dict[str, Any]:
        with self.db.transaction() as conn:
            ps = conn.execute("SELECT * FROM policy_sets WHERE id = ? AND org_id = ?", (policy_id, org_id)).fetchone()
            if not ps:
                raise NotFoundError("policy not found")
            v = conn.execute(
                "SELECT * FROM policy_versions WHERE policy_id = ? AND org_id = ? AND version = ?",
                (policy_id, org_id, version),
            ).fetchone()
            if not v:
                raise NotFoundError("policy version not found")
            conn.execute(
                "UPDATE policy_sets SET active_version = ? WHERE id = ? AND org_id = ?", (version, policy_id, org_id)
            )
            self.p.ledger.append(
                conn, org_id, "policy.version_activated",
                {"policy_id": policy_id, "name": ps["name"], "version": version, "effect": v["effect"]},
                actor=actor,
            )
        return self.get(org_id, policy_id)

    def disable(self, org_id: str, policy_id: str, *, actor: str) -> dict[str, Any]:
        """Deactivate a policy (active_version = 0) without deleting its history."""
        with self.db.transaction() as conn:
            ps = conn.execute("SELECT * FROM policy_sets WHERE id = ? AND org_id = ?", (policy_id, org_id)).fetchone()
            if not ps:
                raise NotFoundError("policy not found")
            conn.execute("UPDATE policy_sets SET active_version = 0 WHERE id = ? AND org_id = ?", (policy_id, org_id))
            self.p.ledger.append(
                conn, org_id, "policy.disabled", {"policy_id": policy_id, "name": ps["name"]}, actor=actor
            )
        return self.get(org_id, policy_id)
