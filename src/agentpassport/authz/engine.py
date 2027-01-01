"""The policy decision engine: combine authority, policy, trust and risk into a decision.

Resolution order is deny-overrides: DENY > HUMAN_APPROVAL > REVERIFY > ALLOW.
When no policy matches, the organisation default applies (default: UNKNOWN, which
the gateway treats as a fail-closed DENY — UNKNOWN never silently becomes ALLOW).
"""

from __future__ import annotations

import time
from decimal import Decimal, InvalidOperation
from typing import Any

from ..db import Database, iso, j, parse_iso, pj, utcnow
from ..ids import new_decision_id
from .capabilities import pattern_matches

EFFECT_RANK = {"DENY": 4, "HUMAN_APPROVAL": 3, "REVERIFY": 2, "ALLOW": 1}
VALID_DEFAULT_EFFECTS = ("UNKNOWN", "DENY", "HUMAN_APPROVAL", "REVERIFY")
DECISION_TTL_SECONDS = 300


def _d(value: Any) -> Decimal | None:
    if value is None:
        return None
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError):
        return None


class DecisionEngine:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ matching helpers

    def _match(self, policy: dict[str, Any], agent_id: str, action: str, resource: str) -> bool:
        if policy.get("agents") and agent_id not in policy["agents"]:
            return False
        if not any(pattern_matches(p, action) for p in policy.get("actions", ["*"])):
            return False
        if not any(pattern_matches(p, resource) for p in policy.get("resources", ["*"])):
            return False
        return True

    def _conditions(
        self,
        cond: dict[str, Any],
        ctx: dict[str, Any],
        trust_dims: dict[str, dict[str, Any]],
        agent_labels: list[str],
        delegation_depth: int,
    ) -> tuple[bool, list[str], dict[str, Any]]:
        """Return (met, failed_conditions, observed_values)."""
        failed: list[str] = []
        observed: dict[str, Any] = {}
        if cond.get("environments") is not None:
            observed["environment"] = ctx.get("environment")
            if ctx.get("environment") not in cond["environments"]:
                failed.append("environments")
        amount = _d(ctx.get("amount"))
        if cond.get("amount_gte") is not None:
            observed["amount"] = ctx.get("amount")
            gte = _d(cond["amount_gte"])
            if amount is None or gte is None or amount < gte:
                failed.append("amount_gte")
        if cond.get("amount_lt") is not None:
            observed["amount"] = ctx.get("amount")
            lt = _d(cond["amount_lt"])
            if amount is None or lt is None or amount >= lt:
                failed.append("amount_lt")
        if cond.get("trust"):
            observed["trust"] = {}
            for dim, minimum in cond["trust"].items():
                actual = trust_dims.get(dim, {}).get("value", 0.0)
                observed["trust"][dim] = actual
                if actual < float(minimum):
                    failed.append(f"trust:{dim}")
        if cond.get("purposes") is not None:
            observed["purpose"] = ctx.get("purpose")
            if ctx.get("purpose") not in cond["purposes"]:
                failed.append("purposes")
        if cond.get("delegation_depth_gte") is not None:
            observed["delegation_depth"] = delegation_depth
            if delegation_depth < int(cond["delegation_depth_gte"]):
                failed.append("delegation_depth_gte")
        if cond.get("agent_labels") is not None:
            if not set(agent_labels).intersection(set(cond["agent_labels"])):
                failed.append("agent_labels")
        if cond.get("requires_delegation") is True and delegation_depth < 1:
            failed.append("requires_delegation")
        return (not failed, failed, observed)

    # ------------------------------------------------------------------ risk

    def _risk(
        self, org_id: str, agent_id: str, action: str, ctx: dict[str, Any], trust: dict[str, Any],
        epoch: dict[str, Any] | None, now,
    ) -> dict[str, Any]:
        signals: list[dict[str, Any]] = []
        amount = _d(ctx.get("amount"))
        if amount is not None and amount >= Decimal("1000"):
            signals.append({"code": "HIGH_AMOUNT", "weight": 0.2, "detail": f"amount {ctx.get('amount')} >= 1000"})
        with self.db.read() as conn:
            prior = conn.execute(
                "SELECT COUNT(*) AS n FROM receipts WHERE org_id = ? AND agent_id = ? AND action = ?",
                (org_id, agent_id, action),
            ).fetchone()["n"]
            recent_denials = conn.execute(
                "SELECT COUNT(*) AS n FROM decisions WHERE org_id = ? AND agent_id = ? AND decision IN ('DENY','REVERIFY','UNKNOWN') AND created_at >= ?",
                (org_id, agent_id, iso(_shift(now, -3600))),
            ).fetchone()["n"]
            recent_anomalies = conn.execute(
                "SELECT COUNT(*) AS n FROM evidence_records WHERE org_id = ? AND subject = ? AND type = 'security.anomaly' AND seq > COALESCE((SELECT MAX(seq) - 200 FROM evidence_records WHERE org_id = ?), 0)",
                (org_id, agent_id, org_id),
            ).fetchone()["n"]
        if prior == 0:
            signals.append({"code": "FIRST_TIME_CAPABILITY", "weight": 0.1, "detail": f"no prior receipts for {action}"})
        overall = trust.get("overall", {}).get("value", 0.5)
        if overall < 0.4:
            signals.append({"code": "LOW_TRUST", "weight": 0.2, "detail": f"overall trust {overall} < 0.4"})
        if epoch and epoch.get("status") == "reverification_required":
            signals.append({"code": "EPOCH_REVERIFICATION_PENDING", "weight": 0.3,
                            "detail": f"epoch {epoch.get('epoch')} awaits reverification after {epoch.get('trigger_type')}"})
        if recent_denials >= 3:
            signals.append({"code": "REPEATED_DENIALS", "weight": 0.2, "detail": f"{recent_denials} denials in the last hour"})
        if recent_anomalies > 0:
            signals.append({"code": "RECENT_ANOMALIES", "weight": 0.2, "detail": f"{recent_anomalies} recent anomaly records"})
        score = round(min(1.0, sum(s["weight"] for s in signals)), 4)
        level = "high" if score >= 0.6 else ("medium" if score >= 0.25 else "low")
        return {"score": score, "level": level, "signals": signals}

    # ------------------------------------------------------------------ evaluate

    def evaluate(
        self,
        org_id: str,
        agent_id: str,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
        *,
        authority: dict[str, Any] | None = None,
        trust_snapshot: dict[str, Any] | None = None,
        precheck_failure: dict[str, str] | None = None,
        simulate: bool = False,
        now=None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        now = now or utcnow()
        ctx = dict(context or {})
        with self.db.read() as conn:
            org = conn.execute("SELECT * FROM orgs WHERE id = ?", (org_id,)).fetchone()
            agent = conn.execute("SELECT * FROM agents WHERE id = ? AND org_id = ?", (agent_id, org_id)).fetchone()
            epoch = conn.execute(
                "SELECT * FROM trust_epochs WHERE org_id = ? AND agent_id = ? ORDER BY epoch DESC LIMIT 1", (org_id, agent_id)
            ).fetchone()
            recent_denial_count = conn.execute(
                "SELECT COUNT(*) AS n FROM decisions WHERE org_id = ? AND agent_id = ? AND decision IN ('DENY','REVERIFY','UNKNOWN') AND created_at >= ?",
                (org_id, agent_id, iso(_shift(now, -3600))),
            ).fetchone()["n"]
        settings = pj(org["settings"], {}) if org else {}
        agent_labels = pj(agent["labels"], []) if agent else []
        epoch_dict = dict(epoch) if epoch else None

        reason_codes: list[str] = []
        applicable: list[dict[str, Any]] = []
        explanation_lines: list[str] = []
        risk: dict[str, Any] = {"score": 0.0, "level": "low", "signals": []}
        authority_chain = (authority or {}).get("chain", []) if authority else []
        capability = (authority or {}).get("capability") if authority else None
        delegation_depth = int((capability or {}).get("delegation_depth", 0)) if capability else 0

        if precheck_failure:
            decision = "DENY"
            reason_codes = [precheck_failure.get("code", "PRECHECK_FAILED")]
            explanation_lines.append(
                f"DENIED before policy evaluation: {precheck_failure.get('code')} — {precheck_failure.get('detail', '')}"
            )
            trust = trust_snapshot or {"dimensions": {}, "overall": {"value": 0.0, "confidence": 0.0}}
        else:
            trust = trust_snapshot or self.p.trust.snapshot(org_id, agent_id, action, persist=not simulate)
            dims = trust.get("dimensions", {})

            policies = self.p.policies.active_policies(org_id)
            for pol in policies:
                if not self._match(pol, agent_id, action, resource):
                    continue
                met, failed, observed = self._conditions(
                    pol.get("conditions", {}), ctx, dims, agent_labels, delegation_depth
                )
                if not met:
                    continue
                applicable.append(
                    {
                        "policy_id": pol["policy_id"], "name": pol["name"], "version": pol["version"],
                        "effect": pol["effect"], "reason_code": pol["reason_code"], "priority": pol["priority"],
                        "observed": observed,
                    }
                )
                explanation_lines.append(
                    f"Matched policy {pol['name']}@v{pol['version']} (priority {pol['priority']}) -> {pol['effect']} [{pol['reason_code']}]"
                )

            if applicable:
                best = max(EFFECT_RANK[p["effect"]] for p in applicable)
                decision = next(e for e, r in EFFECT_RANK.items() if r == best)
                reason_codes = [p["reason_code"] for p in applicable if p["effect"] == decision]
            else:
                default_effect = str(settings.get("default_effect", "UNKNOWN")).upper()
                if default_effect not in VALID_DEFAULT_EFFECTS:
                    default_effect = "UNKNOWN"
                decision = default_effect
                reason_codes = ["NO_MATCHING_POLICY", f"DEFAULT_{default_effect}"]
                explanation_lines.append(
                    f"No policy matched; organisation default effect is {default_effect}. "
                    "UNKNOWN is treated as fail-closed DENY by the gateway."
                )

            # ---- trust epoch gate: a material change suspends automatic trust
            epoch_enforcement = str(settings.get("epoch_enforcement", "reverify")).lower()
            if epoch and epoch["status"] == "reverification_required" and decision in ("ALLOW", "UNKNOWN"):
                if epoch_enforcement == "warn":
                    explanation_lines.append(
                        f"Epoch {epoch['epoch']} is pending reverification (trigger: {epoch['trigger_type']}); warn-only mode."
                    )
                    reason_codes.append("EPOCH_REVERIFICATION_PENDING_WARN")
                elif epoch_enforcement == "deny":
                    decision = "DENY"
                    reason_codes = ["TRUST_EPOCH_REVERIFICATION_REQUIRED"]
                    explanation_lines.append(
                        f"Epoch {epoch['epoch']} awaits reverification after {epoch['trigger_type']} change; enforcement=deny."
                    )
                else:
                    decision = "HUMAN_APPROVAL" if epoch_enforcement == "human_approval" else "REVERIFY"
                    reason_codes = ["TRUST_EPOCH_REVERIFICATION_REQUIRED"]
                    explanation_lines.append(
                        f"Epoch {epoch['epoch']} awaits reverification after {epoch['trigger_type']} change."
                    )

            # ---- capability-level approval requirement
            cc = (capability or {}).get("constraints", {}) if capability else {}
            if decision == "ALLOW" and cc.get("requires_approval"):
                decision = "HUMAN_APPROVAL"
                reason_codes = ["CAPABILITY_REQUIRES_APPROVAL"]
                explanation_lines.append("Capability constraints require human approval for this action.")

            # ---- risk escalation (never overrides a DENY)
            risk = self._risk(org_id, agent_id, action, ctx, trust, epoch_dict, now)
            threshold = float(settings.get("risk_escalation_threshold", 0.7))
            if decision == "ALLOW" and risk["score"] >= threshold:
                decision = "HUMAN_APPROVAL"
                reason_codes = ["RISK_THRESHOLD_EXCEEDED"]
                explanation_lines.append(
                    f"Risk score {risk['score']} >= threshold {threshold}: escalated to human approval."
                )

        policy_version = ",".join(f"{p['name']}@v{p['version']}" for p in applicable) or None
        expires_at = iso(_shift(now, DECISION_TTL_SECONDS))
        truthy_snapshot = {
            "overall": trust.get("overall", {"value": 0.0, "confidence": 0.0}),
            "dimensions": {
                k: {"value": v["value"], "confidence": v["confidence"]}
                for k, v in trust.get("dimensions", {}).items()
            },
            "epoch": trust.get("epoch", {}),
        }
        evidence_refs: list[str] = []
        for d in trust.get("dimensions", {}).values():
            for ref in d.get("evidence_refs", []):
                if ref not in evidence_refs:
                    evidence_refs.append(ref)
        evidence_refs = evidence_refs[:20]

        decision_id = new_decision_id() if not simulate else "sim_" + new_decision_id().split("_", 1)[1]
        explanation_lines.append(f"Final decision: {decision} (reasons: {', '.join(reason_codes)}).")
        if risk["signals"]:
            explanation_lines.append(
                "Risk signals: " + "; ".join(f"{s['code']}({s['weight']})" for s in risk["signals"]) + "."
            )
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        result = {
            "decision_id": decision_id, "org_id": org_id, "agent_id": agent_id, "action": action,
            "resource": resource, "decision": decision, "reason_codes": reason_codes,
            "policy_version": policy_version, "applicable_policies": applicable,
            "authority_chain": authority_chain, "evidence_refs": evidence_refs,
            "trust": truthy_snapshot, "risk": risk, "explanation": "\n".join(explanation_lines),
            "enforcement_status": "simulated" if simulate else "pending", "expires_at": expires_at,
            "created_at": iso(now), "latency_ms": latency_ms, "simulated": simulate,
        }
        if not simulate:
            with self.db.transaction() as conn:
                conn.execute(
                    """INSERT INTO decisions
                       (id, org_id, agent_id, action, resource, decision, reason_codes, policy_version,
                        applicable_policies, authority_chain, evidence_refs, trust_snapshot, risk, explanation,
                        enforcement_status, simulated, expires_at, latency_ms, created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        decision_id, org_id, agent_id, action, resource, decision, j(reason_codes), policy_version,
                        j(applicable), j(authority_chain), j(evidence_refs), j(truthy_snapshot), j(risk),
                        result["explanation"], "pending", 0, expires_at, latency_ms, iso(now),
                    ),
                )
                self.p.ledger.append(
                    conn, org_id, "decision.made",
                    {"decision_id": decision_id, "agent_id": agent_id, "action": action, "resource": resource,
                     "decision": decision, "reason_codes": reason_codes, "policy_version": policy_version,
                     "risk_score": risk.get("score", 0.0), "trust_overall": truthy_snapshot["overall"].get("value"),
                     "delegation_depth": delegation_depth,
                     "capability_id": (capability or {}).get("id") if capability else None},
                    evidence_class="platform_observed", subject=agent_id, actor="engine",
                )
        return result

    # ------------------------------------------------------------------ persistence helpers

    def update_enforcement(self, conn, decision_id: str, status: str) -> None:
        conn.execute("UPDATE decisions SET enforcement_status = ? WHERE id = ?", (status, decision_id))

    def get(self, org_id: str, decision_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute("SELECT * FROM decisions WHERE id = ? AND org_id = ?", (decision_id, org_id)).fetchone()
        return self._decode(r) if r else None

    def list(self, org_id: str, *, limit: int = 100, before: str | None = None, decision: str | None = None,
             agent_id: str | None = None) -> list[dict[str, Any]]:
        q = "SELECT * FROM decisions WHERE org_id = ?"
        params: list[Any] = [org_id]
        if agent_id:
            q += " AND agent_id = ?"
            params.append(agent_id)
        if decision:
            q += " AND decision = ?"
            params.append(decision)
        if before:
            q += " AND created_at < ?"
            params.append(before)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(min(limit, 500))
        with self.db.read() as conn:
            rows = conn.execute(q, params).fetchall()
        return [self._decode(r) for r in rows]

    @staticmethod
    def _decode(r) -> dict[str, Any]:
        d = dict(r)
        for k, default in (("reason_codes", []), ("applicable_policies", []), ("authority_chain", []),
                           ("evidence_refs", []), ("trust_snapshot", {}), ("risk", {})):
            d[k] = pj(d.get(k), default)
        return d


def _shift(dt, seconds: int):
    from datetime import timedelta
    return dt + timedelta(seconds=seconds)
