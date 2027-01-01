"""Billing plans/quotas and federation trust."""

from __future__ import annotations

from conftest import Helper


def test_community_agent_quota_and_upgrade(h: Helper):
    org = h.register_org("Quota Co")
    for i in range(3):
        h.register_agent(org, f"agent-{i}")
    r = h.client.post("/api/v1/agents", json={"name": "agent-3"}, headers=org["headers"])
    assert r.status_code == 402
    assert r.json()["error"]["code"] == "AGENT_QUOTA_EXCEEDED"

    summary = h.client.get("/api/v1/billing", headers=org["headers"]).json()
    assert summary["plan"]["id"] == "community"
    assert summary["usage"]["current"]["agents"] == 3
    assert summary["billing_provider"]["configured"] is False

    # Upgrade to developer -> quota raised (25), draft invoice recorded, payment NOT collected.
    r = h.client.post("/api/v1/billing/plan", json={"plan_id": "developer"}, headers=org["headers"])
    assert r.status_code == 200, r.text
    s = r.json()
    assert s["subscription"]["plan_id"] == "developer"
    assert s["invoices"] and s["invoices"][0]["status"] == "draft"
    assert s["invoices"][0]["amount_cents"] == 4900

    r = h.client.post("/api/v1/agents", json={"name": "agent-3"}, headers=org["headers"])
    assert r.status_code == 201

    # Enterprise is not self-serve.
    r = h.client.post("/api/v1/billing/plan", json={"plan_id": "enterprise"}, headers=org["headers"])
    assert r.status_code == 422


def test_usage_metering(h: Helper):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
              amount="10.00", currency="USD")
    s = h.client.get("/api/v1/billing", headers=org["headers"]).json()
    assert s["usage"]["monthly"]["protected_executions"] == 1
    assert s["usage"]["monthly"]["agents_registered"] >= 1


def test_quota_exceeded_for_executions(h: Helper, platform):
    ctx = h.onboard_payments_agent()
    org = ctx["org"]
    with platform.db.transaction() as conn:
        conn.execute("UPDATE subscriptions SET plan_id = 'community' WHERE org_id = ?", (org["org"]["id"],))
        conn.execute(
            "INSERT INTO usage_records(id, org_id, metric, quantity, ref, occurred_at) VALUES (?,?,?,?,?,?)",
            ("usg_fill", org["org"]["id"], "protected_executions", 10_000, None, "2027-01-01T00:00:00.000Z"),
        )
    r = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                  amount="10.00", currency="USD")
    assert r.status_code == 402
    assert r.json()["error"]["code"] == "EXECUTION_QUOTA_EXCEEDED"


def _build_external_issuer(org_b: dict, platform):
    """Create an external issuer keypair + token for federation tests."""
    from agentpassport.authz.capabilities import encode_token
    from agentpassport.crypto import generate_keypair
    from agentpassport.ids import new_issuer_id

    priv, pub = generate_keypair()
    issuer_id = new_issuer_id()
    payload = {
        "v": 1, "id": "cap_external_0001", "org_id": org_b["org"]["id"], "subject_agent_id": "agt_external_agent",
        "issuer_type": "issuer", "issuer_id": issuer_id, "issuer_public_key": pub,
        "actions": ["payments.charge"], "resources": ["tool:payments.charge"],
        "constraints": {"max_amount": "100.00", "currency": "USD"},
        "issued_at": "2027-01-01T00:00:00.000Z", "expires_at": "2027-01-02T00:00:00.000Z",
        "delegation_depth": 0, "max_depth": 0, "parent_id": None,
    }
    return {"issuer_id": issuer_id, "public_key": pub, "private_key": priv, "token": encode_token(payload, priv),
            "payload": payload}


def test_federation_trust_verification(h: Helper, platform):
    org_a = h.register_org("Verifier Co")
    org_b = h.register_org("Issuer Co")
    ext = _build_external_issuer(org_b, platform)

    # Untrusted issuer -> rejected.
    r = h.client.post("/api/v1/federation/verify-credential", json={"token": ext["token"]}, headers=org_a["headers"])
    assert r.status_code == 200
    assert r.json()["valid"] is False and r.json()["reason_code"] == "ISSUER_NOT_TRUSTED"

    # Trust the issuer (correct key) -> accepted.
    t = h.client.post("/api/v1/federation/trust", json={
        "issuer_id": ext["issuer_id"], "name": "Issuer Co Authority", "issuer_public_key": ext["public_key"],
        "issuer_org_id": org_b["org"]["id"], "purpose": "agent_identity",
    }, headers=org_a["headers"])
    assert t.status_code == 201, t.text
    trust_id = t.json()["id"]

    ok = h.client.post("/api/v1/federation/verify-credential", json={"token": ext["token"]}, headers=org_a["headers"]).json()
    assert ok["valid"] is True
    assert ok["reason_code"] == "CREDENTIAL_TRUSTED"
    assert ok["issuer_name"] == "Issuer Co Authority"

    # Independent verification is recorded as evidence in the verifying org.
    ev = h.client.get("/api/v1/evidence?type=federation.credential_verified", headers=org_a["headers"]).json()["records"]
    assert ev and ev[0]["evidence_class"] == "independently_verified"

    # A different purpose is not covered by the same trust record.
    other = h.client.post("/api/v1/federation/verify-credential", json={"token": ext["token"], "purpose": "evidence"},
                          headers=org_a["headers"]).json()
    assert other["valid"] is False and other["reason_code"] == "ISSUER_NOT_TRUSTED"

    # Wrong key for the same issuer id -> key mismatch.
    from agentpassport.crypto import generate_keypair
    _, pub2 = generate_keypair()
    h.client.post("/api/v1/federation/trust", json={
        "issuer_id": "isr_wrongkey", "name": "Wrong Key", "issuer_public_key": pub2,
    }, headers=org_a["headers"])
    forged_payload = dict(ext["payload"], issuer_id="isr_wrongkey", issuer_public_key=ext["public_key"])
    from agentpassport.authz.capabilities import encode_token
    forged = encode_token(forged_payload, ext["private_key"])
    wrong = h.client.post("/api/v1/federation/verify-credential", json={"token": forged},
                          headers=org_a["headers"]).json()
    assert wrong["valid"] is False and wrong["reason_code"] == "ISSUER_KEY_MISMATCH"

    # Expired credential rejected.
    expired_payload = dict(ext["payload"], id="cap_expired_ext", expires_at="2020-01-01T00:00:00.000Z")
    expired = encode_token(expired_payload, ext["private_key"])
    ex = h.client.post("/api/v1/federation/verify-credential", json={"token": expired}, headers=org_a["headers"]).json()
    assert ex["valid"] is False and ex["reason_code"] == "CREDENTIAL_EXPIRED"

    # Revoking trust immediately blocks further verification.
    assert h.client.post(f"/api/v1/federation/trust/{trust_id}/revoke", headers=org_a["headers"]).status_code == 200
    after = h.client.post("/api/v1/federation/verify-credential", json={"token": ext["token"]},
                          headers=org_a["headers"]).json()
    assert after["valid"] is False and after["reason_code"] == "ISSUER_NOT_TRUSTED"

    listing = h.client.get("/api/v1/federation", headers=org_a["headers"]).json()
    assert any(t["issuer_id"] == ext["issuer_id"] and t["status"] == "revoked" for t in listing["trust"])


def test_external_issuer_registration_and_revocation(h: Helper):
    org = h.register_org("External Issuers Co")
    from agentpassport.crypto import generate_keypair
    _, pub = generate_keypair()
    r = h.client.post("/api/v1/issuers", json={"name": "Partner Authority", "public_key": pub}, headers=org["headers"])
    assert r.status_code == 201, r.text
    issuer_id = r.json()["id"]
    listing = h.client.get("/api/v1/issuers", headers=org["headers"]).json()["issuers"]
    assert any(i["id"] == issuer_id and i["managed_by"] == "external" for i in listing)
    # No agents use it -> revoke allowed.
    assert h.client.post(f"/api/v1/issuers/{issuer_id}/revoke", headers=org["headers"]).status_code == 200
    # The default platform issuer cannot be revoked while agents exist.
    default = next(i for i in listing if i["managed_by"] == "platform")
    h.register_agent(org, "uses-default")
    assert h.client.post(f"/api/v1/issuers/{default['id']}/revoke", headers=org["headers"]).status_code == 409
