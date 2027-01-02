"""Multi-dimensional, capability-conditioned trust engine with trust epochs.

Every dimension reports value (0..1), confidence (0..1), evidence count, evidence
references, methodology and timestamp. No single opaque score exists; the
``overall`` figure is an explicitly weighted, confidence-weighted aggregation
provided only as a convenience and is always accompanied by its dimensions.
"""

from __future__ import annotations

from typing import Any

from ..db import Database, iso, j, parse_iso, pj, utcnow
from ..errors import NotFoundError, ValidationError
from ..evidence.ledger import CLASS_WEIGHTS
from ..ids import new_epoch_id, new_id

HALF_LIFE_DAYS = 30.0

DIMENSION_INFO: dict[str, dict[str, str]] = {
    "identity_assurance": {
        "meaning": "Strength of verified identity: issuer registration, agent status and key hygiene.",
        "methodology": "Deterministic check of issuer status/mode, agent lifecycle state and revoked-key count.",
    },
    "execution_reliability": {
        "meaning": "Fraction of protected executions that completed successfully, evidence-weighted.",
        "methodology": "Recency-decayed, evidence-class-weighted Laplace estimate over execution receipts.",
    },
    "security_behaviour": {
        "meaning": "Absence of policy violations and security anomalies.",
        "methodology": "1 - weighted(anomalies + denied decisions) / weighted(decisions + 4), clamped to [0,1].",
    },
    "policy_compliance": {
        "meaning": "Share of evaluated requests that were permitted by policy.",
        "methodology": "Smoothed ratio of allowed to total policy decisions, recency-decayed.",
    },
    "task_outcome_quality": {
        "meaning": "Quality of outcomes confirmed by tools or independent verifiers.",
        "methodology": "Success ratio restricted to tool_confirmed and independently_verified evidence.",
    },
    "evidence_quality": {
        "meaning": "Average provenance strength of evidence attached to the agent.",
        "methodology": "Weighted mean of evidence-class weights (agent_reported 0.2 .. independently_verified 1.0).",
    },
    "counterparty_verification": {
        "meaning": "External verification received from federated trust partners.",
        "methodology": "0.4 baseline + 0.2 per federation.credential_verified record, capped at 1.",
    },
    "behavioural_anomaly": {
        "meaning": "Inverse anomaly density observed for this agent (higher is better).",
        "methodology": "1 - weighted(security.anomaly) / (weighted(all evidence) + 1), clamped to [0,1].",
    },
    "recency": {
        "meaning": "How recently the agent produced evidence or activity.",
        "methodology": "Exponential decay of time since last evidence: 0.5 ** (days / 30).",
    },
    "issuer_reliability": {
        "meaning": "Reliability attributed to the identity issuer that vouches for the agent.",
        "methodology": "0.9 own managed issuer, 0.7 own external issuer, 0.5 federated trusted, 0.2 unknown.",
    },
}

OVERALL_WEIGHTS = {
    "identity_assurance": 0.15,
    "execution_reliability": 0.15,
    "security_behaviour": 0.15,
    "policy_compliance": 0.15,
    "task_outcome_quality": 0.10,
    "evidence_quality": 0.10,
    "behavioural_anomaly": 0.10,
    "recency": 0.05,
    "issuer_reliability": 0.025,
    "counterparty_verification": 0.025,
}

COMPUTED_DIMENSIONS = (
    "execution_reliability", "security_behaviour", "policy_compliance", "task_outcome_quality",
    "evidence_quality", "counterparty_verification", "behavioural_anomaly", "recency",
)
STATIC_DIMENSIONS = ("identity_assurance", "issuer_reliability")


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, v))


def _decay(ts: str, now) -> float:
    age_days = max(0.0, (now - parse_iso(ts)).total_seconds() / 86400.0)
    return 0.5 ** (age_days / HALF_LIFE_DAYS)


def action_scope(action: str | None) -> str:
    """Capability scope for an action, e.g. ``payments.charge`` -> ``payments``."""
    if not action:
        return "*"
    if "." in action:
        prefix = action.split(".", 1)[0]
        return prefix if prefix else "*"
    return action


class TrustEngine:
    def __init__(self, platform):
        self.p = platform
        self.db: Database = platform.db

    # ------------------------------------------------------------------ snapshot

    def snapshot(self, org_id: str, agent_id: str, action: str | None = None, *, persist: bool = True) -> dict[str, Any]:
        now = utcnow()
        with self.db.read() as conn:
            agent = conn.execute("SELECT * FROM agents WHERE id = ? AND org_id = ?", (agent_id, org_id)).fetchone()
            if not agent:
                raise NotFoundError("agent not found")
            ev_rows = conn.execute(
                "SELECT record_id, seq, type, evidence_class, occurred_at, payload FROM evidence_records "
                "WHERE org_id = ? AND subject = ? ORDER BY seq DESC LIMIT 2000",
                (org_id, agent_id),
            ).fetchall()
            epoch = conn.execute(
                "SELECT * FROM trust_epochs WHERE org_id = ? AND agent_id = ? ORDER BY epoch DESC LIMIT 1",
                (org_id, agent_id),
            ).fetchone()
            issuer = conn.execute(
                "SELECT * FROM issuers WHERE id = ? AND org_id = ?", (agent["issuer_id"], org_id)
            ).fetchone()
            revoked_keys = conn.execute(
                "SELECT COUNT(*) AS n FROM agent_keys WHERE agent_id = ? AND status = 'revoked'", (agent_id,)
            ).fetchone()["n"]
            fed = conn.execute(
                "SELECT COUNT(*) AS n FROM federated_trust WHERE org_id = ? AND status = 'trusted'", (org_id,)
            ).fetchone()["n"]

        evidence = [
            {
                "record_id": r["record_id"], "seq": r["seq"], "type": r["type"], "class": r["evidence_class"],
                "occurred_at": r["occurred_at"], "payload": pj(r["payload"], {}),
            }
            for r in ev_rows
        ]

        scopes = ["*"]
        if action:
            s = action_scope(action)
            if s != "*":
                scopes.append(s)

        results: dict[str, dict[str, Any]] = {}
        for scope in scopes:
            scoped = evidence if scope == "*" else [
                e for e in evidence if str(e["payload"].get("action", "")).startswith(scope + ".")
            ]
            dims = self._dimensions(agent, issuer, revoked_keys, fed, scoped, now, scoped_by_action=scope != "*")
            overall = self._overall(dims)
            results[scope] = {"dimensions": dims, "overall": overall}
            if persist:
                self._persist(org_id, agent_id, scope, dims, now)

        main = results["*"]
        out = {
            "agent_id": agent_id,
            "computed_at": iso(now),
            "scope": "*",
            "dimensions": main["dimensions"],
            "overall": main["overall"],
            "capability_scopes": {k: v for k, v in results.items() if k != "*"},
            "epoch": {
                "epoch": epoch["epoch"] if epoch else agent["current_epoch"],
                "status": epoch["status"] if epoch else "unknown",
                "trigger_type": epoch["trigger_type"] if epoch else None,
                "continuity": epoch["continuity"] if epoch else None,
            },
            "weights": OVERALL_WEIGHTS,
            "note": "Trust is evidence-weighted and capability-conditioned; it never overrides explicit policy DENY.",
        }
        return out

    def _dimensions(
        self, agent, issuer, revoked_keys: int, federated_count: int, evidence: list[dict[str, Any]], now, *, scoped_by_action: bool
    ) -> dict[str, dict[str, Any]]:
        dims: dict[str, dict[str, Any]] = {}

        def add(name: str, value: float, confidence: float, refs: list[str], count: int, extra_method: str = "") -> None:
            info = DIMENSION_INFO[name]
            dims[name] = {
                "value": round(_clamp(value), 4),
                "confidence": round(_clamp(confidence), 4),
                "evidence_count": count,
                "evidence_refs": refs[:10],
                "meaning": info["meaning"],
                "methodology": info["methodology"] + ((" " + extra_method) if extra_method else ""),
                "updated_at": iso(now),
            }

        # ---- static identity/issuer dimensions
        id_conf = 0.8
        if agent["status"] == "ACTIVE":
            if issuer and issuer["status"] == "active":
                id_val = 0.9 if issuer["managed_by"] == "platform" else 0.75
            else:
                id_val = 0.2
        elif agent["status"] in ("PENDING", "SUSPENDED"):
            id_val = 0.3
        else:
            id_val = 0.0
        id_val = max(0.0, id_val - 0.1 * revoked_keys)
        add("identity_assurance", id_val, id_conf, [], 1)

        if issuer and issuer["status"] == "active" and issuer["org_id"] == agent["org_id"]:
            issuer_val = 0.9 if issuer["managed_by"] == "platform" else 0.7
        elif federated_count > 0:
            issuer_val = 0.5
        else:
            issuer_val = 0.2
        add("issuer_reliability", issuer_val, 0.8, [], 1)

        # ---- weighted evidence slices
        def w(e: dict[str, Any]) -> float:
            return CLASS_WEIGHTS.get(e["class"], 0.2) * _decay(e["occurred_at"], now)

        executions = [e for e in evidence if e["type"] in ("execution.completed", "execution.failed")]
        decisions = [e for e in evidence if e["type"] == "decision.made"]
        anomalies = [e for e in evidence if e["type"] == "security.anomaly"]
        fed_verified = [e for e in evidence if e["type"] == "federation.credential_verified"]

        # execution reliability
        succ_w = sum(w(e) for e in executions if e["payload"].get("outcome") == "succeeded")
        tot_w = sum(w(e) for e in executions)
        val = (succ_w + 1.0) / (tot_w + 2.0) if executions else 0.5
        conf = min(1.0, tot_w / (tot_w + 5.0)) if executions else 0.0
        add("execution_reliability", val if executions else 0.5, conf,
            [e["record_id"] for e in executions[:10]], len(executions))

        # policy compliance
        allowed_w = sum(w(e) for e in decisions if e["payload"].get("decision") == "ALLOW")
        denied_w = sum(w(e) for e in decisions if e["payload"].get("decision") in ("DENY", "REVERIFY", "UNKNOWN"))
        val = (allowed_w + 1.0) / (allowed_w + denied_w + 2.0) if decisions else 0.5
        conf = min(1.0, (allowed_w + denied_w) / (allowed_w + denied_w + 5.0)) if decisions else 0.0
        add("policy_compliance", val, conf, [e["record_id"] for e in decisions[:10]], len(decisions))

        # security behaviour
        anom_w = sum(w(e) for e in anomalies)
        val = 1.0 - min(1.0, (anom_w + 0.5 * denied_w) / (allowed_w + denied_w + anom_w + 4.0))
        conf = min(1.0, len(decisions + anomalies) / 10.0)
        add("security_behaviour", val, conf if (decisions or anomalies) else 0.2,
            [e["record_id"] for e in (anomalies + decisions)[:10]], len(anomalies))

        # task outcome quality (confirmed outcomes only)
        confirmed = [e for e in executions if e["class"] in ("tool_confirmed", "independently_verified")]
        c_succ = sum(w(e) for e in confirmed if e["payload"].get("outcome") == "succeeded")
        c_tot = sum(w(e) for e in confirmed)
        val = (c_succ + 1.0) / (c_tot + 2.0) if confirmed else 0.5
        conf = min(1.0, c_tot / (c_tot + 5.0)) if confirmed else 0.0
        add("task_outcome_quality", val, conf, [e["record_id"] for e in confirmed[:10]], len(confirmed))

        # evidence quality
        if evidence:
            ew = sum(CLASS_WEIGHTS.get(e["class"], 0.2) for e in evidence)
            val = ew / len(evidence)
            conf = min(1.0, len(evidence) / 10.0)
        else:
            val, conf = 0.3, 0.0
        add("evidence_quality", val, conf, [e["record_id"] for e in evidence[:10]], len(evidence))

        # counterparty verification
        n_fed = len(fed_verified)
        add("counterparty_verification", min(1.0, 0.4 + 0.2 * n_fed), min(1.0, 0.2 + 0.2 * n_fed),
            [e["record_id"] for e in fed_verified[:10]], n_fed)

        # behavioural anomaly (inverse density)
        tot_all_w = sum(w(e) for e in evidence)
        val = 1.0 - min(1.0, anom_w / (tot_all_w + 1.0)) if evidence else 0.7
        add("behavioural_anomaly", val, min(1.0, len(evidence) / 10.0) if evidence else 0.2,
            [e["record_id"] for e in anomalies[:10]], len(anomalies))

        # recency
        if evidence:
            latest = max(parse_iso(e["occurred_at"]) for e in evidence)
            days = max(0.0, (now - latest).total_seconds() / 86400.0)
            val = 0.5 ** (days / HALF_LIFE_DAYS)
            add("recency", val, 0.9, [], len(evidence))
        else:
            add("recency", 0.5, 0.2, [], 0)

        extra = f" Scope: {'action family ' + (evidence[0]['payload'].get('action','').split('.')[0] if evidence else '?') if scoped_by_action else 'global (*)'}."
        for d in dims.values():
            d["methodology"] += extra
        return dims

    @staticmethod
    def _overall(dims: dict[str, dict[str, Any]]) -> dict[str, Any]:
        num = 0.0
        den = 0.0
        conf_num = 0.0
        for name, weight in OVERALL_WEIGHTS.items():
            d = dims[name]
            c = max(d["confidence"], 0.05)
            num += d["value"] * weight * c
            den += weight * c
            conf_num += d["confidence"] * weight
        value = num / den if den else 0.5
        return {
            "value": round(_clamp(value), 4),
            "confidence": round(_clamp(conf_num), 4),
            "methodology": "confidence-weighted mean of the 10 dimensions using OVERALL_WEIGHTS",
        }

    def _persist(self, org_id: str, agent_id: str, scope: str, dims: dict[str, dict[str, Any]], now) -> None:
        with self.db.transaction() as conn:
            old = {
                r["dimension"]: r["value"]
                for r in conn.execute(
                    "SELECT dimension, value FROM trust_scores WHERE org_id = ? AND agent_id = ? AND capability_scope = ?",
                    (org_id, agent_id, scope),
                ).fetchall()
            }
            for name, d in dims.items():
                conn.execute(
                    """INSERT INTO trust_scores
                       (org_id, agent_id, capability_scope, dimension, value, confidence, evidence_count,
                        evidence_refs, methodology, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(org_id, agent_id, capability_scope, dimension) DO UPDATE SET
                         value=excluded.value, confidence=excluded.confidence, evidence_count=excluded.evidence_count,
                         evidence_refs=excluded.evidence_refs, methodology=excluded.methodology, updated_at=excluded.updated_at""",
                    (org_id, agent_id, scope, name, d["value"], d["confidence"], d["evidence_count"],
                     j(d["evidence_refs"]), d["methodology"], iso(now)),
                )
                prev = old.get(name)
                if prev is None or abs(prev - d["value"]) >= 0.05:
                    conn.execute(
                        "INSERT INTO trust_events(id, org_id, agent_id, dimension, old_value, new_value, reason, evidence_id, created_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?)",
                        (new_id("tev"), org_id, agent_id, name, prev, d["value"], "recomputed", None, iso(now)),
                    )

    def stored_scores(self, org_id: str, agent_id: str, scope: str = "*") -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM trust_scores WHERE org_id = ? AND agent_id = ? AND capability_scope = ? ORDER BY dimension",
                (org_id, agent_id, scope),
            ).fetchall()
        return [
            {
                "dimension": r["dimension"], "value": r["value"], "confidence": r["confidence"],
                "evidence_count": r["evidence_count"], "evidence_refs": pj(r["evidence_refs"], []),
                "methodology": r["methodology"], "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def history(self, org_id: str, agent_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM trust_events WHERE org_id = ? AND agent_id = ? ORDER BY created_at DESC LIMIT ?",
                (org_id, agent_id, min(limit, 500)),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ epochs

    def list_epochs(self, org_id: str, agent_id: str) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM trust_epochs WHERE org_id = ? AND agent_id = ? ORDER BY epoch DESC", (org_id, agent_id)
            ).fetchall()
        return [
            {
                "id": r["id"], "epoch": r["epoch"], "trigger_type": r["trigger_type"],
                "trigger_detail": pj(r["trigger_detail"], {}), "status": r["status"], "continuity": r["continuity"],
                "created_at": r["created_at"], "closed_at": r["closed_at"],
            }
            for r in rows
        ]

    def active_epoch(self, org_id: str, agent_id: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            r = conn.execute(
                "SELECT * FROM trust_epochs WHERE org_id = ? AND agent_id = ? ORDER BY epoch DESC LIMIT 1",
                (org_id, agent_id),
            ).fetchone()
        return dict(r) if r else None

    def create_initial_epoch(self, conn, org_id: str, agent_id: str, occurred_at: str) -> None:
        conn.execute(
            """INSERT INTO trust_epochs(id, org_id, agent_id, epoch, trigger_type, trigger_detail, status, continuity, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (new_epoch_id(), org_id, agent_id, 1, "created", j({"note": "initial identity issuance"}),
             "active", "full", occurred_at),
        )

    def open_epoch(self, conn, org_id: str, agent_id: str, trigger_type: str, detail: dict[str, Any]) -> dict[str, Any]:
        """Open a new trust epoch after a material change. Caller holds the transaction."""
        row = conn.execute(
            "SELECT epoch FROM trust_epochs WHERE org_id = ? AND agent_id = ? ORDER BY epoch DESC LIMIT 1",
            (org_id, agent_id),
        ).fetchone()
        next_epoch = (row["epoch"] + 1) if row else 1
        now = iso()
        conn.execute(
            "UPDATE trust_epochs SET status = 'superseded', closed_at = ? WHERE org_id = ? AND agent_id = ? AND status != 'superseded'",
            (now, org_id, agent_id),
        )
        epoch_id = new_epoch_id()
        conn.execute(
            """INSERT INTO trust_epochs(id, org_id, agent_id, epoch, trigger_type, trigger_detail, status, continuity, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (epoch_id, org_id, agent_id, next_epoch, trigger_type, j(detail), "reverification_required", "none", now),
        )
        conn.execute("UPDATE agents SET current_epoch = ?, updated_at = ? WHERE id = ? AND org_id = ?",
                     (next_epoch, now, agent_id, org_id))
        self.p.ledger.append(
            conn, org_id, "trust.epoch.opened",
            {"agent_id": agent_id, "epoch": next_epoch, "trigger_type": trigger_type, "detail": detail,
             "status": "reverification_required"},
            subject=agent_id,
        )
        return {"id": epoch_id, "epoch": next_epoch, "trigger_type": trigger_type, "status": "reverification_required"}

    def reverify(self, org_id: str, agent_id: str, *, actor: str, note: str = "", continuity: str = "full") -> dict[str, Any]:
        if continuity not in ("none", "partial", "full"):
            raise ValidationError("continuity must be none, partial or full")
        with self.db.transaction() as conn:
            agent = conn.execute("SELECT * FROM agents WHERE id = ? AND org_id = ?", (agent_id, org_id)).fetchone()
            if not agent:
                raise NotFoundError("agent not found")
            epoch = conn.execute(
                "SELECT * FROM trust_epochs WHERE org_id = ? AND agent_id = ? ORDER BY epoch DESC LIMIT 1",
                (org_id, agent_id),
            ).fetchone()
            now = iso()
            if not epoch:
                raise ValidationError("agent has no trust epoch")
            conn.execute(
                "UPDATE trust_epochs SET status = 'active', continuity = ?, closed_at = NULL WHERE id = ?",
                (continuity, epoch["id"]),
            )
            conn.execute("UPDATE agents SET updated_at = ? WHERE id = ? AND org_id = ?", (now, agent_id, org_id))
            self.p.ledger.append(
                conn, org_id, "trust.reverified",
                {"agent_id": agent_id, "epoch": epoch["epoch"], "continuity": continuity, "note": note,
                 "trigger_type": epoch["trigger_type"]},
                actor=actor, subject=agent_id,
            )
        return {
            "agent_id": agent_id, "epoch": epoch["epoch"], "status": "active", "continuity": continuity,
            "reverified_by": actor, "reverified_at": now,
        }

    # ------------------------------------------------------------------ calibration

    def record_prediction(
        self, conn, org_id: str, agent_id: str, capability: str, predicted: float, confidence: float,
        decision_id: str,
    ) -> str:
        pid = new_id("prd")
        conn.execute(
            "INSERT INTO trust_predictions(id, org_id, agent_id, capability, predicted, confidence, outcome, decision_id, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (pid, org_id, agent_id, capability, predicted, confidence, None, decision_id, iso()),
        )
        return pid

    def resolve_prediction(self, conn, decision_id: str, outcome: int) -> None:
        conn.execute(
            "UPDATE trust_predictions SET outcome = ?, resolved_at = ? WHERE decision_id = ? AND outcome IS NULL",
            (outcome, iso(), decision_id),
        )

    def calibration(self, org_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT predicted, confidence, outcome FROM trust_predictions WHERE org_id = ? AND outcome IS NOT NULL",
                (org_id,),
            ).fetchall()
            drift_rows = conn.execute(
                "SELECT created_at, outcome FROM trust_predictions WHERE org_id = ? AND outcome IS NOT NULL ORDER BY created_at ASC",
                (org_id,),
            ).fetchall()
        n = len(rows)
        if n == 0:
            return {"n": 0, "brier_score": None, "ece": None, "buckets": [],
                    "confidence_interval_95": [0.0, 0.0], "false_acceptance_rate": 0.0,
                    "false_rejection_rate": 0.0, "uncertainty_std": 0.0, "drift": 0.0,
                    "note": "No resolved predictions yet. Metrics are computed from real observed outcomes only."}
        brier = sum((r["predicted"] - r["outcome"]) ** 2 for r in rows) / n
        buckets = []
        ece = 0.0
        for i in range(10):
            lo, hi = i / 10, (i + 1) / 10
            b = [r for r in rows if (lo <= r["predicted"] < hi) or (i == 9 and r["predicted"] == 1.0)]
            if not b:
                continue
            avg_pred = sum(r["predicted"] for r in b) / len(b)
            acc = sum(r["outcome"] for r in b) / len(b)
            ece += (len(b) / n) * abs(acc - avg_pred)
            buckets.append({"range": [lo, hi], "count": len(b), "avg_predicted": round(avg_pred, 4),
                            "observed_rate": round(acc, 4)})
        # Statistical uncertainty: Wilson score interval for observed success rate
        p = sum(r["outcome"] for r in rows) / n
        z = 1.96
        denom = 1 + z * z / n
        center = (p + z * z / (2 * n)) / denom
        margin = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / denom
        ci = [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]
        # False acceptance (predicted >=0.7 but outcome 0) and false rejection (predicted <0.3 but outcome 1)
        fa = [r for r in rows if r["predicted"] >= 0.7 and r["outcome"] == 0]
        fr = [r for r in rows if r["predicted"] < 0.3 and r["outcome"] == 1]
        pred_hi = [r for r in rows if r["predicted"] >= 0.7]
        pred_lo = [r for r in rows if r["predicted"] < 0.3]
        far = round(len(fa) / len(pred_hi), 4) if pred_hi else 0.0
        frr = round(len(fr) / len(pred_lo), 4) if pred_lo else 0.0
        # Drift: absolute difference between first half and second half observed outcome rate
        half = n // 2
        drift = 0.0
        if half >= 1 and n - half >= 1:
            first = sum(r["outcome"] for r in drift_rows[:half]) / half
            second = sum(r["outcome"] for r in drift_rows[half:]) / (n - half)
            drift = round(abs(second - first), 4)
        return {
            "n": n,
            "brier_score": round(brier, 4),
            "ece": round(ece, 4),
            "mean_confidence": round(sum(r["confidence"] for r in rows) / n, 4),
            "buckets": buckets,
            "confidence_interval_95": ci,
            "uncertainty_std": round((p * (1 - p) / n) ** 0.5, 4),
            "false_acceptance_rate": far,
            "false_rejection_rate": frr,
            "drift": drift,
            "note": "Brier score, ECE, Wilson 95% CI, FAR/FRR and drift computed over resolved gateway predictions only.",
        }
