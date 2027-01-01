"""End-to-end: register -> identity -> capability -> policy -> gateway -> receipt -> evidence."""

from __future__ import annotations

from conftest import Helper


def test_health_and_meta(client):
    assert client.get("/healthz").json()["status"] == "ok"
    assert client.get("/livez").json()["status"] == "alive"
    assert client.get("/readyz").json()["status"] == "ready"
    meta = client.get("/api/v1/meta").json()
    assert meta["api_version"] == "v1"
    assert "gateway" in meta["gateway_execute_url"]
    metrics = client.get("/metrics").text
    assert "agentpassport_decisions_total" in metrics


def test_full_gateway_flow(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]

    resp = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "42.00"},
                     amount="42.00", currency="USD", purpose="invoice", environment="production")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["allowed"] is True
    assert body["decision"]["decision"] == "ALLOW"
    assert body["decision"]["reason_codes"] == ["POLICY_ALLOW_PAYMENTS"]
    assert body["result"]["status"] == "succeeded"
    assert body["result"]["simulated"] is True
    receipt = body["receipt"]
    assert receipt["outcome"] == "succeeded"
    assert receipt["agent_id"] == creds["agent_id"]

    # Receipt verifies publicly, statelessly.
    v = h.client.post("/v1/gateway/receipts/verify", json={"receipt": receipt}).json()
    assert v["valid"] is True

    # Receipt verifies against the ledger inside the tenant.
    rv = h.client.get(f"/api/v1/receipts/{receipt['receipt_id']}/verify", headers=org["headers"]).json()
    assert rv["valid"] is True
    assert rv["checks"] == {"signature": True, "evidence_link": True, "ledger_chain": True}

    # Evidence chain is valid and contains the decision + execution.
    chain = h.client.get("/api/v1/evidence/verify", headers=org["headers"]).json()
    assert chain["valid"] is True
    records = h.client.get("/api/v1/evidence", headers=org["headers"]).json()["records"]
    types = [r["type"] for r in records]
    assert "decision.made" in types
    assert "execution.completed" in types
    exec_rec = next(r for r in records if r["type"] == "execution.completed")
    assert exec_rec["evidence_class"] == "tool_confirmed"

    # Decision recorded with full fields.
    dec = h.client.get(f"/api/v1/decisions/{body['decision']['decision_id']}", headers=org["headers"]).json()
    assert dec["enforcement_status"] == "executed"
    assert dec["policy_version"] == "allow-payments@v1"
    assert dec["trust_snapshot"]["overall"]["value"] >= 0


def test_registration_returns_private_key_once_and_identity_doc_is_signed(h: Helper):
    org = h.register_org()
    agent = h.register_agent(org)
    creds = agent["credentials"]
    assert creds["private_key"] and len(creds["private_key"]) > 20

    doc = agent["identity_document"]
    assert doc["payload"]["agent_id"] == creds["agent_id"]
    assert doc["payload"]["key_id"] == creds["key_id"]

    # Verify identity document signature with the issuer public key.
    from agentpassport.crypto import canonical_json, verify_bytes
    from agentpassport.identity import IDENTITY_DOC_DOMAIN

    assert verify_bytes(doc["issuer_public_key"], IDENTITY_DOC_DOMAIN + canonical_json(doc["payload"]), doc["signature"])

    # The private key is never retrievable again.
    fetched = h.client.get(f"/api/v1/agents/{creds['agent_id']}", headers=org["headers"]).json()
    assert "private_key" not in str(fetched)


def test_policy_deny_overrides_allow(h: Helper):
    ctx = h.onboard_payments_agent()
    h.add_policy(ctx["org"], "deny-high-value", {
        "effect": "DENY", "priority": 500, "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"amount_gte": "300"}, "reason_code": "POLICY_DENY_HIGH_VALUE",
    })
    resp = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "350.00"},
                     amount="350.00", currency="USD", environment="production")
    assert resp.status_code == 403
    body = resp.json()
    assert body["allowed"] is False
    assert body["decision"]["decision"] == "DENY"
    assert "POLICY_DENY_HIGH_VALUE" in body["decision"]["reason_codes"]

    # Same agent, lower amount, still allowed by the allow policy.
    ok = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "50.00"},
                   amount="50.00", currency="USD", environment="production")
    assert ok.status_code == 200, ok.text


def test_no_matching_policy_fails_closed(h: Helper):
    ctx = h.onboard_payments_agent(policy=False)
    resp = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                     amount="10.00", currency="USD", environment="production")
    assert resp.status_code == 403
    body = resp.json()
    assert body["status"] == "denied_fail_closed"
    assert body["decision"]["decision"] == "UNKNOWN"
    assert "NO_MATCHING_POLICY" in body["decision"]["reason_codes"]


def test_capability_limits_are_enforced_before_policy(h: Helper):
    ctx = h.onboard_payments_agent(constraints={"max_amount": "100.00", "currency": "USD"})
    resp = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "250.00"},
                     amount="250.00", currency="USD", environment="production")
    assert resp.status_code == 403
    assert resp.json()["decision"]["reason_codes"] == ["CAPABILITY_AMOUNT_EXCEEDED"]

    # Action outside the capability.
    resp = h.execute(ctx["creds"], "payments.refund", "tool:payments.charge", params={})
    assert resp.status_code == 403
    assert resp.json()["decision"]["reason_codes"] == ["CAPABILITY_ACTION_NOT_PERMITTED"]
