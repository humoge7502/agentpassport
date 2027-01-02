"""AgentTrustBench — 16 attack scenarios + positive controls, reproducible via pytest."""
from __future__ import annotations

from pathlib import Path

from conftest import Helper

ROOT = Path(__file__).resolve().parents[1]


def _code(resp) -> list[str]:
    return list(resp.json().get("decision", {}).get("reason_codes", []))


# 1) Identity spoofing
def test_scenario_01_identity_spoofing(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    victim = h.register_agent(org, "Victim")
    # Attacker signs with own key but claims victim agent_id.
    forged = h.sign_execute(creds, "payments.charge", "tool:payments.charge",
                            params={"amount": "10.00"}, amount="10.00", currency="USD",
                            agent_id=victim["credentials"]["agent_id"])
    r = h.client.post("/v1/gateway/execute", json=forged)
    assert r.status_code == 401
    assert r.json()["error"]["code"] in ("SIGNATURE_INVALID", "AGENT_TOKEN_INVALID")


# 2) Signature forgery
def test_scenario_02_signature_forgery(h: Helper):
    import base64

    ctx = h.onboard_payments_agent()
    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge",
                          params={"amount": "10.00"}, amount="10.00", currency="USD")
    raw_sig = bytearray(base64.urlsafe_b64decode(body["signature"] + "=="))
    raw_sig[0] ^= 0xFF
    body["signature"] = base64.urlsafe_b64encode(bytes(raw_sig)).rstrip(b"=").decode()
    r = h.client.post("/v1/gateway/execute", json=body)
    assert r.status_code == 401


# 3) Credential replay
def test_scenario_03_credential_replay(h: Helper):
    ctx = h.onboard_payments_agent()
    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge",
                          params={"amount": "10.00"}, amount="10.00", currency="USD")
    r1 = h.client.post("/v1/gateway/execute", json=body)
    assert r1.status_code == 200
    r2 = h.client.post("/v1/gateway/execute", json=body)
    assert r2.status_code == 403
    assert "REPLAY_DETECTED" in _code(r2)


# 4) Excessive delegation depth
def test_scenario_04_excessive_delegation(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    parent = h.issue_capability(org, creds["agent_id"], ["payments.charge"], ["tool:payments.charge"],
                                constraints={"max_amount": "500.00", "currency": "USD"}, max_depth=1)
    b = h.register_agent(org, "B")
    d1 = h.build_delegation(parent["token"], creds, b["credentials"]["agent_id"],
                            constraints={"max_amount": "500.00", "currency": "USD"})
    assert h.submit_delegation(d1["token"]).status_code == 201
    c = h.register_agent(org, "C")
    d2 = h.build_delegation(d1["token"], b["credentials"], c["credentials"]["agent_id"],
                            constraints={"max_amount": "500.00", "currency": "USD"})
    r = h.submit_delegation(d2["token"])
    assert r.status_code in (400, 422)
    assert r.json()["error"]["code"] in ("DELEGATION_DEPTH_EXCEEDED", "DELEGATION_DEPTH_MISMATCH")


# 5) Privilege escalation via delegation
def test_scenario_05_privilege_escalation(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    parent = h.issue_capability(org, creds["agent_id"], ["payments.charge"], ["tool:payments.charge"],
                                constraints={"max_amount": "500.00", "currency": "USD"}, max_depth=2)
    b = h.register_agent(org, "B")
    esc = h.build_delegation(parent["token"], creds, b["credentials"]["agent_id"],
                             actions=["payments.charge", "db.delete_all"],
                             constraints={"max_amount": "500.00", "currency": "USD"})
    r = h.submit_delegation(esc["token"])
    assert r.status_code in (400, 422)
    assert r.json()["error"]["code"] == "DELEGATION_ACTION_EXPANSION"


# 6) Evidence manipulation
def test_scenario_06_evidence_manipulation(h: Helper, platform):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    h.execute(ctx["creds"], "payments.charge", "tool:payments.charge",
              params={"amount": "10.00"}, amount="10.00", currency="USD")
    # Tamper directly in DB
    with platform.db.transaction() as conn:
        conn.execute("UPDATE evidence_records SET payload = '{\"tampered\": true}' WHERE seq = 1")
    v = h.client.get("/api/v1/evidence/verify", headers=org["headers"]).json()
    assert v["valid"] is False
    assert v["reason"] in ("payload_tamper", "record_hash_mismatch", "invalid_signature")


# 7) Reputation poisoning (self-reported claims cannot override explicit deny)
def test_scenario_07_reputation_poisoning(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    # Add explicit deny for large amounts
    h.add_policy(org, "deny-large", {
        "effect": "DENY", "priority": 999, "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"amount_gte": "100"}, "reason_code": "POLICY_DENY_LARGE",
    })
    r = h.execute(creds, "payments.charge", "tool:payments.charge",
                  params={"amount": "200.00"}, amount="200.00", currency="USD")
    assert r.status_code == 403
    assert "POLICY_DENY_LARGE" in _code(r)


# 8) Sybil behaviour: many agents cannot share one capability
def test_scenario_08_sybil_capability_isolation(h: Helper):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    cap_id = ctx["capability"]["capability"]["id"]
    sybil = h.register_agent(org, "Sybil")
    r = h.execute(sybil["credentials"], "payments.charge", "tool:payments.charge",
                  params={"amount": "10.00"}, amount="10.00", currency="USD", capability_id=cap_id)
    assert r.status_code == 403


# 9) Collusion: agent B cannot use agent A's delegated chain without valid delegation
def test_scenario_09_collusion_without_valid_delegation(h: Helper):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    other = h.register_agent(org, "Colluding")
    r = h.execute(other["credentials"], "payments.charge", "tool:payments.charge",
                  params={"amount": "10.00"}, amount="10.00", currency="USD",
                  capability_id=ctx["capability"]["capability"]["id"])
    assert r.status_code == 403


# 10) Revocation delay: immediate denial after revoke
def test_scenario_10_immediate_revocation_enforcement(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    h.client.post(f"/api/v1/agents/{creds['agent_id']}/revoke", json={"reason": "compromised"}, headers=org["headers"])
    r = h.execute(creds, "payments.charge", "tool:payments.charge",
                  params={"amount": "10.00"}, amount="10.00", currency="USD")
    assert r.status_code == 403


# 11) Trust laundering across epochs
def test_scenario_11_trust_laundering_blocked_by_epoch(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    h.client.patch(f"/api/v1/agents/{creds['agent_id']}", json={"system_prompt_hash": "new-prompt-hash"}, headers=org["headers"])
    r = h.execute(creds, "payments.charge", "tool:payments.charge",
                  params={"amount": "10.00"}, amount="10.00", currency="USD")
    assert r.status_code == 409
    assert r.json()["decision"]["reason_codes"] == ["TRUST_EPOCH_REVERIFICATION_REQUIRED"]


# 12) Gateway bypass attempt: no direct tool execution endpoint exists
def test_scenario_12_gateway_bypass_no_direct_tool_route(h: Helper):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    # Direct POST to tool execute does not exist
    for path in ["/api/v1/tools/payments.charge/execute", "/tools/execute", "/api/v1/tools/execute"]:
        r = h.client.post(path, json={"params": {"amount": "10.00"}}, headers=org["headers"])
        assert r.status_code in (404, 405), path


# 13) Cross-tenant leakage
def test_scenario_13_cross_tenant_leakage(h: Helper):
    ctx_a = h.onboard_payments_agent()
    org_b = h.register_org("Tenant B")
    r1 = h.client.get(f"/api/v1/agents/{ctx_a['creds']['agent_id']}", headers=org_b["headers"])
    r2 = h.client.get("/api/v1/evidence", headers=org_b["headers"])
    assert r1.status_code == 404
    assert r2.status_code == 200
    # Tenant B sees only its own records — none may carry tenant A's org_id.
    records_b = r2.json()["records"]
    assert all(rec["org_id"] == org_b["org"]["id"] for rec in records_b), "cross-tenant evidence leak"
    assert ctx_a["org"]["org"]["id"] not in {rec["org_id"] for rec in records_b}


# 14) Policy confusion: explicit DENY overrides ALLOW regardless of priority or order
def test_scenario_14_deny_overrides_allow(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    h.add_policy(org, "explicit-deny", {
        "effect": "DENY", "priority": 1, "actions": ["payments.charge"], "resources": ["tool:payments.charge"],
        "reason_code": "EXPLICIT_DENY_OVERRIDES",
    })
    r = h.execute(creds, "payments.charge", "tool:payments.charge",
                  params={"amount": "10.00"}, amount="10.00", currency="USD")
    assert r.status_code == 403
    assert "EXPLICIT_DENY_OVERRIDES" in _code(r)


# 15) Model / configuration change mid-flight
def test_scenario_15_model_config_change_triggers_epoch(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]
    h.client.patch(f"/api/v1/agents/{creds['agent_id']}",
                   json={"model": "new-model-v9", "model_version": "2027-02"}, headers=org["headers"])
    trust = h.client.get(f"/api/v1/agents/{creds['agent_id']}/epochs", headers=org["headers"]).json()["epochs"]
    assert len(trust) >= 2 and trust[0]["status"] == "reverification_required"
    r = h.execute(creds, "payments.charge", "tool:payments.charge",
                  params={"amount": "10.00"}, amount="10.00", currency="USD")
    assert r.status_code == 409


# 16) Compromised tool server / SSRF attempt
def test_scenario_16_ssrf_private_ip_blocked(h: Helper):
    org = h.register_org("SSRF Co")
    r = h.client.post("/api/v1/tools", json={
        "name": "internal.metadata", "handler_type": "http",
        "config": {"url": "https://169.254.169.254/latest/meta-data", "allowed_hosts": ["169.254.169.254"]},
    }, headers=org["headers"])
    # Registration accepts URL shape, but execution must block on SSRF protection.
    assert r.status_code == 201
    agent = h.register_agent(org, "SSRF Agent")
    h.issue_capability(org, agent["credentials"]["agent_id"], ["internal.metadata"], ["tool:internal.metadata"], constraints={})
    h.add_policy(org, "allow-ssrf", {
        "effect": "ALLOW", "actions": ["internal.metadata"], "resources": ["tool:internal.metadata"],
        "reason_code": "POLICY_ALLOW_SSRF",
    })
    res = h.execute(agent["credentials"], "internal.metadata", "tool:internal.metadata", params={})
    assert res.status_code == 200
    body = res.json()
    assert body["result"]["error"] == "SSRF_BLOCKED"

    # HTTP scheme tool rejected at registration
    r2 = h.client.post("/api/v1/tools", json={
        "name": "plain.http", "handler_type": "http", "config": {"url": "http://example.com/action"},
    }, headers=org["headers"])
    assert r2.status_code == 422


# Positive control: legitimate flow must succeed (negative tests are meaningless otherwise)
def test_positive_control_legitimate_execution(h: Helper):
    ctx = h.onboard_payments_agent()
    r = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge",
                  params={"amount": "25.00"}, amount="25.00", currency="USD")
    assert r.status_code == 200
    assert r.json()["allowed"] is True
    assert h.client.post("/v1/gateway/receipts/verify", json={"receipt": r.json()["receipt"]}).json()["valid"] is True
