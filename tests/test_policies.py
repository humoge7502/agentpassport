"""Policy management, versioning, explanations and the simulator."""

from __future__ import annotations

from conftest import Helper


def test_policy_crud_versioning_and_activation(h: Helper):
    org = h.register_org()
    p = h.add_policy(org, "payments-policy", {
        "effect": "ALLOW", "priority": 100, "actions": ["payments.charge"], "resources": ["tool:payments.charge"],
        "conditions": {"amount_lt": "100"}, "reason_code": "P_ALLOW_SMALL",
    })
    policy_id = p["id"]
    assert p["active_version"] == 1

    v2 = h.client.post(f"/api/v1/policies/{policy_id}/versions", json={
        "definition": {"effect": "DENY", "priority": 200, "actions": ["payments.charge"],
                       "resources": ["tool:payments.charge"], "conditions": {"amount_gte": "100"},
                       "reason_code": "P_DENY_LARGE"},
        "activate": True,
    }, headers=org["headers"])
    assert v2.status_code == 200
    assert v2.json()["active_version"] == 2

    detail = h.client.get(f"/api/v1/policies/{policy_id}", headers=org["headers"]).json()
    assert [v["version"] for v in detail["versions"]] == [2, 1]
    assert [v["active"] for v in detail["versions"]] == [True, False]

    # Re-activate version 1
    r = h.client.post(f"/api/v1/policies/{policy_id}/activate/1", headers=org["headers"])
    assert r.status_code == 200 and r.json()["active_version"] == 1

    # Disable policy -> listed but not active
    r = h.client.post(f"/api/v1/policies/{policy_id}/disable", headers=org["headers"])
    assert r.status_code == 200 and r.json()["active_version"] == 0
    listing = h.client.get("/api/v1/policies", headers=org["headers"]).json()["policies"]
    assert listing[0]["is_active"] is False

    # Policy history is in the ledger.
    ev = h.client.get("/api/v1/evidence?type=policy.version_created", headers=org["headers"]).json()["records"]
    assert len(ev) == 1


def test_policy_validation_errors(h: Helper):
    org = h.register_org()
    r = h.client.post("/api/v1/policies", json={"name": "bad", "definition": {
        "effect": "ALLOW", "reason_code": "lowercase bad"}}, headers=org["headers"])
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "policy_error"

    r = h.client.post("/api/v1/policies", json={"name": "bad", "definition": {
        "effect": "MAYBE", "reason_code": "P_X"}}, headers=org["headers"])
    assert r.status_code == 422

    # duplicate name
    h.add_policy(org, "dup", {"effect": "ALLOW", "reason_code": "P_OK"})
    r = h.client.post("/api/v1/policies", json={"name": "dup", "definition": {
        "effect": "DENY", "reason_code": "P_OK"}}, headers=org["headers"])
    assert r.status_code == 409


def test_policy_conditions_and_resolution(h: Helper):
    ctx = h.onboard_payments_agent(policy=False)
    org, creds = ctx["org"], ctx["creds"]

    # ALLOW small payments in production only.
    h.add_policy(org, "allow-small", {
        "effect": "ALLOW", "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"environments": ["production"], "amount_lt": "100", "purposes": ["invoice"]},
        "reason_code": "ALLOW_SMALL",
    })
    # HUMAN_APPROVAL for medium amounts
    h.add_policy(org, "approve-medium", {
        "effect": "HUMAN_APPROVAL", "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"amount_gte": "100", "amount_lt": "500"}, "reason_code": "APPROVE_MEDIUM",
    })
    # DENY for large
    h.add_policy(org, "deny-large", {
        "effect": "DENY", "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"amount_gte": "500"}, "reason_code": "DENY_LARGE",
    })

    small = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "50.00"},
                      amount="50.00", currency="USD", purpose="invoice", environment="production")
    assert small.status_code == 200
    assert small.json()["decision"]["reason_codes"] == ["ALLOW_SMALL"]

    # Purpose condition not met -> no matching policy -> UNKNOWN fail-closed.
    wrong_purpose = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "50.00"},
                              amount="50.00", currency="USD", purpose="gambling", environment="production")
    assert wrong_purpose.status_code == 403
    assert wrong_purpose.json()["decision"]["decision"] == "UNKNOWN"

    # Wrong environment: capability constraints restrict this agent to production.
    staging = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "50.00"},
                        amount="50.00", currency="USD", purpose="invoice", environment="staging")
    assert staging.status_code == 403
    assert staging.json()["decision"]["reason_codes"] == ["CAPABILITY_ENVIRONMENT_DENIED"]

    # Medium -> HUMAN_APPROVAL (202); use amount 200 but capability max is 500 so ok.
    medium = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "200.00"},
                       amount="200.00", currency="USD", purpose="invoice", environment="production")
    assert medium.status_code == 202
    assert medium.json()["decision"]["reason_codes"] == ["APPROVE_MEDIUM"]

    # Large -> DENY (also exceeds capability 500; capability check fails first -> CAPABILITY_AMOUNT_EXCEEDED)
    large = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "800.00"},
                      amount="800.00", currency="USD", purpose="invoice", environment="production")
    assert large.status_code == 403
    assert large.json()["decision"]["reason_codes"] == ["CAPABILITY_AMOUNT_EXCEEDED"]


def test_deny_overrides_even_when_allow_has_higher_priority(h: Helper):
    ctx = h.onboard_payments_agent(policy=False)
    org, creds = ctx["org"], ctx["creds"]
    h.add_policy(org, "allow-all-pay", {"effect": "ALLOW", "priority": 900, "actions": ["payments.*"],
                                        "resources": ["tool:payments.*"], "reason_code": "ALLOW_HIGH_PRIORITY"})
    h.add_policy(org, "deny-all-pay", {"effect": "DENY", "priority": 1, "actions": ["payments.*"],
                                       "resources": ["tool:payments.*"], "reason_code": "DENY_LOW_PRIORITY"})
    r = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                  amount="10.00", currency="USD")
    assert r.status_code == 403
    assert r.json()["decision"]["decision"] == "DENY"
    assert "DENY_LOW_PRIORITY" in r.json()["decision"]["reason_codes"]


def test_trust_condition_policy(h: Helper):
    ctx = h.onboard_payments_agent(policy=False)
    org, creds = ctx["org"], ctx["creds"]
    h.add_policy(org, "trust-gated", {
        "effect": "ALLOW", "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"trust": {"execution_reliability": 0.9}}, "reason_code": "ALLOW_TRUSTED",
    })
    # New agent has execution_reliability 0.5 -> condition fails -> UNKNOWN
    r = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                  amount="10.00", currency="USD")
    assert r.status_code == 403
    assert r.json()["decision"]["decision"] == "UNKNOWN"


def test_policy_simulator_does_not_execute_or_record(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    before = h.client.get("/api/v1/decisions", headers=org["headers"]).json()["decisions"]
    receipts_before = h.client.get("/api/v1/receipts", headers=org["headers"]).json()["receipts"]

    sim = h.client.post("/api/v1/policies/simulate", json={
        "agent_id": creds["agent_id"], "action": "payments.charge", "resource": "tool:payments.charge",
        "params": {"amount": "75.00"}, "amount": "75.00", "currency": "USD", "purpose": "invoice",
        "environment": "production",
    }, headers=org["headers"])
    assert sim.status_code == 200, sim.text
    body = sim.json()
    assert body["simulated"] is True and body["executed"] is False
    d = body["decision"]
    assert d["decision"] == "ALLOW"
    assert d["simulated"] is True
    assert "Final decision: ALLOW" in d["explanation"]
    assert d["applicable_policies"][0]["name"] == "allow-payments"
    assert d["authority_chain"]  # capability chain shown

    after = h.client.get("/api/v1/decisions", headers=org["headers"]).json()["decisions"]
    receipts_after = h.client.get("/api/v1/receipts", headers=org["headers"]).json()["receipts"]
    assert len(after) == len(before)
    assert len(receipts_after) == len(receipts_before)

    # Simulator reports all capability checks for the agent.
    caps = h.client.get(f"/api/v1/capabilities?subject_agent_id={creds['agent_id']}", headers=org["headers"]).json()
    assert caps["capabilities"]

    # Simulation of a denied action explains the denial and executes nothing.
    sim2 = h.client.post("/api/v1/policies/simulate", json={
        "agent_id": creds["agent_id"], "action": "payments.refund", "resource": "tool:payments.refund",
        "amount": "10.00", "currency": "USD", "environment": "production",
    }, headers=org["headers"]).json()
    assert sim2["decision"]["decision"] == "DENY"
    assert sim2["decision"]["reason_codes"] == ["CAPABILITY_ACTION_NOT_PERMITTED"]


def test_default_effect_configuration(h: Helper):
    ctx = h.onboard_payments_agent(policy=False)
    org, creds = ctx["org"], ctx["creds"]
    # Configure default_effect=DENY and confirm decision shape changes.
    r = h.client.patch("/api/v1/org", json={"settings": {"default_effect": "DENY"}}, headers=org["headers"])
    assert r.status_code == 200
    resp = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                     amount="10.00", currency="USD")
    assert resp.status_code == 403
    assert resp.json()["decision"]["decision"] == "DENY"
    assert "DEFAULT_DENY" in resp.json()["decision"]["reason_codes"]

    # Invalid setting rejected
    bad = h.client.patch("/api/v1/org", json={"settings": {"default_effect": "ALLOW"}}, headers=org["headers"])
    assert bad.status_code == 422
