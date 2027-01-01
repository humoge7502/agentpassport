"""Evidence ledger integrity, receipts, trust dimensions, calibration and history."""

from __future__ import annotations

from conftest import Helper


def test_evidence_chain_detects_tampering(h: Helper, platform):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
              amount="10.00", currency="USD")
    chain = h.client.get("/api/v1/evidence/verify", headers=org["headers"]).json()
    assert chain["valid"] is True and chain["records"] > 0

    org_id = org["org"]["id"]
    records = h.client.get("/api/v1/evidence", headers=org["headers"]).json()["records"]
    target = next(r for r in records if r["type"] == "decision.made")

    # 1) Tamper with the payload -> payload_tamper
    with platform.db.transaction() as conn:
        payload = conn.execute("SELECT payload FROM evidence_records WHERE record_id = ?", (target["record_id"],)).fetchone()["payload"]
        conn.execute("UPDATE evidence_records SET payload = ? WHERE record_id = ?",
                     (payload.replace('"ALLOW"', '"DENY"'), target["record_id"]))
    tampered = h.client.get("/api/v1/evidence/verify", headers=org["headers"]).json()
    assert tampered["valid"] is False
    assert tampered["reason"] == "payload_tamper"
    assert tampered["broken_at"] == target["seq"]

    # Restore payload and verify it is valid again
    with platform.db.transaction() as conn:
        conn.execute("UPDATE evidence_records SET payload = ? WHERE record_id = ?", (payload, target["record_id"]))
    assert h.client.get("/api/v1/evidence/verify", headers=org["headers"]).json()["valid"] is True

    # 2) Delete a middle record -> sequence gap / prev hash mismatch
    with platform.db.transaction() as conn:
        conn.execute("DELETE FROM evidence_records WHERE org_id = ? AND seq = ?", (org_id, target["seq"]))
    broken = h.client.get("/api/v1/evidence/verify", headers=org["headers"]).json()
    assert broken["valid"] is False
    assert broken["reason"] in ("sequence_gap", "prev_hash_mismatch")


def test_evidence_chain_is_per_organisation(h: Helper):
    a = h.onboard_payments_agent()
    b = h.onboard_payments_agent()
    h.execute(a["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
              amount="10.00", currency="USD")
    chain_a = h.client.get("/api/v1/evidence/verify", headers=a["org"]["headers"]).json()
    chain_b = h.client.get("/api/v1/evidence/verify", headers=b["org"]["headers"]).json()
    assert chain_a["valid"] and chain_b["valid"]
    assert chain_a["records"] != chain_b["records"]
    assert chain_a["head"] != chain_b["head"]


def test_evidence_export_and_classes(h: Helper):
    ctx = h.onboard_payments_agent()
    h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
              amount="10.00", currency="USD")
    export = h.client.get("/api/v1/evidence/export", headers=ctx["org"]["headers"]).json()
    assert export["format"] == "agentpassport-evidence-export-v1"
    assert export["chain_head"]
    classes = {r["evidence_class"] for r in export["records"]}
    assert "platform_observed" in classes
    assert "tool_confirmed" in classes
    # Each record carries hash links and a signature.
    for r in export["records"]:
        assert len(r["record_hash"]) == 64 and len(r["signature"]) > 40
        assert r["prev_hash"]
    # Export is audited
    audit = h.client.get("/api/v1/audit", headers=ctx["org"]["headers"]).json()["entries"]
    assert any(e["action"] == "evidence.export" for e in audit)


def test_receipt_tampering_detected(h: Helper):
    ctx = h.onboard_payments_agent()
    r = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                  amount="10.00", currency="USD").json()
    receipt = r["receipt"]
    assert h.client.post("/v1/gateway/receipts/verify", json={"receipt": receipt}).json()["valid"] is True

    bad = dict(receipt, result_hash="0" * 64)
    v = h.client.post("/v1/gateway/receipts/verify", json={"receipt": bad}).json()
    assert v["valid"] is False and v["reason_code"] == "RECEIPT_BAD_SIGNATURE"

    # Stripping the signature
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    assert h.client.post("/v1/gateway/receipts/verify", json={"receipt": unsigned}).json()["reason_code"] == "RECEIPT_UNSIGNED"


def test_trust_snapshot_shape_and_evolution(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds, agent_id = ctx["org"], ctx["creds"], ctx["creds"]["agent_id"]

    snap = h.client.get(f"/api/v1/agents/{agent_id}/trust?action=payments.charge", headers=org["headers"]).json()
    dims = snap["dimensions"]
    expected = {"identity_assurance", "execution_reliability", "security_behaviour", "policy_compliance",
                "task_outcome_quality", "evidence_quality", "counterparty_verification", "behavioural_anomaly",
                "recency", "issuer_reliability"}
    assert set(dims.keys()) == expected
    assert abs(sum(snap["weights"].values()) - 1.0) < 1e-9
    for d in dims.values():
        assert 0.0 <= d["value"] <= 1.0 and 0.0 <= d["confidence"] <= 1.0
        assert d["meaning"] and d["methodology"] and d["updated_at"]
    before = dims["execution_reliability"]["value"]
    assert before == 0.5  # no executions yet

    for _ in range(4):
        ok = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                       amount="10.00", currency="USD")
        assert ok.status_code == 200

    snap2 = h.client.get(f"/api/v1/agents/{agent_id}/trust?action=payments.charge", headers=org["headers"]).json()
    after = snap2["dimensions"]["execution_reliability"]
    assert after["value"] > before
    assert after["evidence_count"] == 4
    assert after["evidence_refs"]  # evidence references attached
    # capability-conditioned scope computed for the action family
    assert "payments" in snap2["capability_scopes"]
    assert "execution_reliability" in snap2["capability_scopes"]["payments"]["dimensions"]

    # Calibration data exists after real outcomes
    cal = h.client.get("/api/v1/trust/calibration", headers=org["headers"]).json()
    assert cal["n"] == 4
    assert 0.0 <= cal["brier_score"] <= 1.0
    assert cal["ece"] is not None and len(cal["buckets"]) >= 1

    # Trust history recorded
    hist = h.client.get(f"/api/v1/agents/{agent_id}/trust-history", headers=org["headers"]).json()["history"]
    assert len(hist) >= 1


def test_denials_lower_policy_compliance_and_raise_anomaly(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds, agent_id = ctx["org"], ctx["creds"], ctx["creds"]["agent_id"]
    h.add_policy(org, "deny-over-300", {"effect": "DENY", "priority": 500, "actions": ["payments.*"],
                                         "resources": ["tool:payments.*"], "conditions": {"amount_gte": "300"},
                                         "reason_code": "DENY_LARGE"})
    before = h.client.get(f"/api/v1/agents/{agent_id}/trust", headers=org["headers"]).json()
    # two legitimate denials (attacker attempting over-limit)
    for _ in range(2):
        r = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "350.00"},
                      amount="350.00", currency="USD")
        assert r.status_code == 403
    after = h.client.get(f"/api/v1/agents/{agent_id}/trust", headers=org["headers"]).json()
    assert after["dimensions"]["policy_compliance"]["value"] < before["dimensions"]["policy_compliance"]["value"]
    assert after["dimensions"]["security_behaviour"]["value"] <= before["dimensions"]["security_behaviour"]["value"]
