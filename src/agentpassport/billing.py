"""Billing infrastructure: plans, quotas, metering, subscriptions, draft invoices.

Payment processing is intentionally disabled: no merchant credentials exist. Plan
changes and invoices are recorded locally and every invoice stays in ``draft``
until a billing provider is configured (``BillingProvider`` interface below).
"""

from __future__ import annotations

from typing import Any

from .db import Database, iso, j, pj, utcnow
from .errors import NotFoundError, PermissionDeniedError, QuotaExceededError, ValidationError
from .ids import new_id, new_invoice_id

PLANS: dict[str, dict[str, Any]] = {
    "community": {
        "name": "Community", "price_cents_month": 0, "currency": "USD", "self_serve": True,
        "limits": {"agents": 3, "protected_executions_per_month": 10_000, "members": 3, "policies": 10,
                   "issuers": 1, "evidence_retention_days": 30},
        "features": ["Agent identity (Ed25519)", "Capability authorization", "Runtime gateway",
                     "Evidence ledger", "Community support"],
    },
    "developer": {
        "name": "Developer", "price_cents_month": 4900, "currency": "USD", "self_serve": True,
        "limits": {"agents": 25, "protected_executions_per_month": 100_000, "members": 10, "policies": 50,
                   "issuers": 3, "evidence_retention_days": 90},
        "features": ["Everything in Community", "90-day evidence retention", "Policy simulator history",
                     "Email support"],
    },
    "startup": {
        "name": "Startup", "price_cents_month": 19900, "currency": "USD", "self_serve": True,
        "limits": {"agents": 100, "protected_executions_per_month": 1_000_000, "members": 25, "policies": 200,
                   "issuers": 10, "evidence_retention_days": 180},
        "features": ["Everything in Developer", "SSO (OIDC)", "Federation trust policies", "Priority support"],
    },
    "business": {
        "name": "Business", "price_cents_month": 99900, "currency": "USD", "self_serve": True,
        "limits": {"agents": 1000, "protected_executions_per_month": 10_000_000, "members": 100, "policies": 1000,
                   "issuers": 50, "evidence_retention_days": 365},
        "features": ["Everything in Startup", "SCIM provisioning", "Custom retention", "99.9% SLA (contract)"],
    },
    "enterprise": {
        "name": "Enterprise", "price_cents_month": None, "currency": "USD", "self_serve": False,
        "limits": {"agents": -1, "protected_executions_per_month": -1, "members": -1, "policies": -1,
                   "issuers": -1, "evidence_retention_days": 3650},
        "features": ["Private deployment", "Bring-your-own KMS", "Custom integrations", "Dedicated support",
                     "Security review support"],
    },
}

PROTECTED_EXECUTIONS = "protected_executions"
AGENTS_REGISTERED = "agents_registered"


class BillingProvider:
    """Interface for a real payment provider. Disabled until credentials exist."""

    name = "none"
    configured = False

    def create_checkout(self, org_id: str, plan_id: str) -> dict[str, Any]:
        raise NotImplementedError("billing provider not configured")

    def charge(self, org_id: str, amount_cents: int, reference: str) -> dict[str, Any]:
        raise NotImplementedError("billing provider not configured")


class DisabledBillingProvider(BillingProvider):
    pass


class BillingService:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db
        self.provider: BillingProvider = DisabledBillingProvider()

    # ------------------------------------------------------------------ plan lookup

    def _subscription(self, conn, org_id: str):
        return conn.execute("SELECT * FROM subscriptions WHERE org_id = ?", (org_id,)).fetchone()

    def plan_for(self, conn, org_id: str) -> dict[str, Any]:
        sub = self._subscription(conn, org_id)
        plan_id = sub["plan_id"] if sub else "community"
        return PLANS.get(plan_id, PLANS["community"])

    def plan_id_for(self, conn, org_id: str) -> str:
        sub = self._subscription(conn, org_id)
        return sub["plan_id"] if sub else "community"

    def _limit(self, plan: dict[str, Any], key: str) -> int:
        return int(plan["limits"].get(key, 0))

    # ------------------------------------------------------------------ meter + usage

    def meter(self, conn, org_id: str, metric: str, quantity: int = 1, ref: str | None = None) -> None:
        conn.execute(
            "INSERT INTO usage_records(id, org_id, metric, quantity, ref, occurred_at) VALUES (?,?,?,?,?,?)",
            (new_id("usg"), org_id, metric, quantity, ref, iso()),
        )

    def usage(self, conn, org_id: str, metric: str, *, period_start: str | None = None) -> int:
        if period_start:
            row = conn.execute(
                "SELECT COALESCE(SUM(quantity), 0) AS n FROM usage_records WHERE org_id = ? AND metric = ? AND occurred_at >= ?",
                (org_id, metric, period_start),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT COALESCE(SUM(quantity), 0) AS n FROM usage_records WHERE org_id = ? AND metric = ?",
                (org_id, metric),
            ).fetchone()
        return int(row["n"])

    @staticmethod
    def _period_start(now=None) -> str:
        now = now or utcnow()
        return iso(now.replace(day=1, hour=0, minute=0, second=0, microsecond=0))

    # ------------------------------------------------------------------ enforcement

    def enforce_agent_quota(self, conn, org_id: str) -> None:
        plan = self.plan_for(conn, org_id)
        limit = self._limit(plan, "agents")
        if limit < 0:
            return
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM agents WHERE org_id = ? AND status != 'ARCHIVED'", (org_id,)
        ).fetchone()["n"]
        if count >= limit:
            raise QuotaExceededError(
                f"agent quota reached ({count}/{limit}) for the {plan['name']} plan; upgrade to register more agents",
                code="AGENT_QUOTA_EXCEEDED",
            )

    def enforce_member_quota(self, conn, org_id: str) -> None:
        plan = self.plan_for(conn, org_id)
        limit = self._limit(plan, "members")
        if limit < 0:
            return
        count = conn.execute("SELECT COUNT(*) AS n FROM memberships WHERE org_id = ?", (org_id,)).fetchone()["n"]
        if count >= limit:
            raise QuotaExceededError(f"member quota reached ({count}/{limit}) for the {plan['name']} plan",
                                     code="MEMBER_QUOTA_REACHED")

    def enforce_policy_quota(self, conn, org_id: str) -> None:
        plan = self.plan_for(conn, org_id)
        limit = self._limit(plan, "policies")
        if limit < 0:
            return
        count = conn.execute("SELECT COUNT(*) AS n FROM policy_sets WHERE org_id = ?", (org_id,)).fetchone()["n"]
        if count >= limit:
            raise QuotaExceededError(f"policy quota reached ({count}/{limit}) for the {plan['name']} plan",
                                     code="POLICY_QUOTA_REACHED")

    def enforce_execution_quota(self, conn, org_id: str) -> None:
        plan = self.plan_for(conn, org_id)
        limit = self._limit(plan, "protected_executions_per_month")
        if limit < 0:
            return
        used = self.usage(conn, org_id, PROTECTED_EXECUTIONS, period_start=self._period_start())
        if used >= limit:
            raise QuotaExceededError(
                f"monthly protected execution quota reached ({used}/{limit}) for the {plan['name']} plan",
                code="EXECUTION_QUOTA_EXCEEDED",
            )

    # ------------------------------------------------------------------ views

    def summary(self, org_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            sub = self._subscription(conn, org_id)
            if not sub:
                raise NotFoundError("subscription not found")
            plan_id = sub["plan_id"]
            plan = PLANS.get(plan_id, PLANS["community"])
            period_start = self._period_start()
            monthly = {
                PROTECTED_EXECUTIONS: self.usage(conn, org_id, PROTECTED_EXECUTIONS, period_start=period_start),
                AGENTS_REGISTERED: self.usage(conn, org_id, AGENTS_REGISTERED, period_start=period_start),
            }
            current = {
                "agents": conn.execute("SELECT COUNT(*) AS n FROM agents WHERE org_id = ? AND status != 'ARCHIVED'", (org_id,)).fetchone()["n"],
                "members": conn.execute("SELECT COUNT(*) AS n FROM memberships WHERE org_id = ?", (org_id,)).fetchone()["n"],
                "policies": conn.execute("SELECT COUNT(*) AS n FROM policy_sets WHERE org_id = ?", (org_id,)).fetchone()["n"],
                "issuers": conn.execute("SELECT COUNT(*) AS n FROM issuers WHERE org_id = ? AND status = 'active'", (org_id,)).fetchone()["n"],
            }
            invoices = conn.execute(
                "SELECT * FROM invoices WHERE org_id = ? ORDER BY created_at DESC LIMIT 24", (org_id,)
            ).fetchall()
        return {
            "subscription": dict(sub),
            "plan": {"id": plan_id, **plan},
            "plans": {pid: {"name": p["name"], "price_cents_month": p["price_cents_month"], "limits": p["limits"],
                            "features": p["features"], "self_serve": p["self_serve"]} for pid, p in PLANS.items()},
            "usage": {"period_start": period_start, "monthly": monthly, "current": current},
            "limits": plan["limits"],
            "billing_provider": {"name": self.provider.name, "configured": self.provider.configured,
                                 "note": "Payment collection is disabled until merchant credentials are configured."},
            "invoices": [self._invoice_dict(r) for r in invoices],
        }

    @staticmethod
    def _invoice_dict(r) -> dict[str, Any]:
        return {"id": r["id"], "number": r["number"], "amount_cents": r["amount_cents"], "currency": r["currency"],
                "status": r["status"], "lines": pj(r["lines"], []), "period_start": r["period_start"],
                "period_end": r["period_end"], "created_at": r["created_at"]}

    def list_invoices(self, org_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute("SELECT * FROM invoices WHERE org_id = ? ORDER BY created_at DESC", (org_id,)).fetchall()
        return [self._invoice_dict(r) for r in rows]

    # ------------------------------------------------------------------ mutations

    def change_plan(self, org_id: str, plan_id: str, *, actor) -> dict[str, Any]:
        if plan_id not in PLANS:
            raise ValidationError("unknown plan")
        plan = PLANS[plan_id]
        if not plan["self_serve"]:
            raise ValidationError("Enterprise plans are configured through a contract; contact sales")
        now = iso()
        with self.db.transaction() as conn:
            sub = self._subscription(conn, org_id)
            if not sub:
                raise NotFoundError("subscription not found")
            if sub["plan_id"] == plan_id:
                return self.summary(org_id)
            conn.execute(
                "UPDATE subscriptions SET plan_id = ?, status = 'active', started_at = ? WHERE org_id = ?",
                (plan_id, now, org_id),
            )
            self.p.ledger.append(
                conn, org_id, "billing.plan_changed",
                {"from": sub["plan_id"], "to": plan_id, "price_cents_month": plan["price_cents_month"],
                 "payment_collected": False},
                actor=actor if isinstance(actor, tuple) else (getattr(actor, "actor_type", "system"), getattr(actor, "actor_id", str(actor))),
            )
            if plan["price_cents_month"]:
                number = f"AP-{utcnow().strftime('%Y%m')}-{new_id('x', 6).upper()}"
                conn.execute(
                    "INSERT INTO invoices(id, org_id, number, amount_cents, currency, status, lines, period_start, period_end, created_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (new_invoice_id(), org_id, number, plan["price_cents_month"], plan["currency"], "draft",
                     j([{"description": f"{plan['name']} plan — monthly subscription", "amount_cents": plan["price_cents_month"]}]),
                     self._period_start(), iso(utcnow().replace(month=utcnow().month % 12 + 1, day=1)), now),
                )
            if isinstance(actor, tuple) and actor[0] == "user":
                self.p.control.audit(conn, org_id, actor, "billing.change_plan", "subscription", org_id,
                                     {"from": sub["plan_id"], "to": plan_id})
        return self.summary(org_id)
