"""Enterprise SSO, SCIM, MFA, org deletion, retention, KMS metadata, and calibration API tests."""
from __future__ import annotations

from conftest import Helper


def test_oidc_configure_and_callback_login(h: Helper):
    org = h.register_org("OIDC Co")
    r = h.client.post("/api/v1/org/oidc", json={
        "issuer_url": "https://idp.example.test", "client_id": "ap-client",
        "client_secret": "super-secret-value", "redirect_uri": "https://app.example.test/callback",
    }, headers=org["headers"])
    assert r.status_code == 200, r.text
    cfg = h.client.get("/api/v1/org/oidc", headers=org["headers"]).json()["config"]
    assert cfg["issuer_url"] == "https://idp.example.test"
    # OIDC callback provisions/links user and returns a session
    cb = h.client.post("/api/v1/auth/oidc/callback", json={
        "org_id": org["org"]["id"], "email": "sso-user@example.test", "name": "SSO User", "sub": "sub-123",
    })
    assert cb.status_code == 200, cb.text
    token = cb.json()["session_token"]
    me = h.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}).json()
    assert me["org"]["id"] == org["org"]["id"]
    assert me["actor"]["email"] == "sso-user@example.test"


def test_totp_mfa_setup_and_verification(h: Helper, client):
    org = h.register_org("MFA Co")
    setup = h.client.post("/api/v1/auth/mfa/setup", headers=org["headers"])
    assert setup.status_code == 200
    secret = setup.json()["secret"]
    assert "otpauth://" in setup.json()["otpauth_uri"]
    # Generate valid TOTP code
    import time

    from agentpassport.control import ControlService

    code = ControlService._totp_code(secret, int(time.time() // 30))
    verify = h.client.post("/api/v1/auth/mfa/verify", json={"code": code}, headers=org["headers"])
    assert verify.status_code == 200, verify.text
    assert verify.json()["mfa_enabled"] is True
    # New login without MFA code cannot access protected endpoints
    login = h.client.post("/api/v1/auth/login", json={
        "email": org["user"]["email"], "password": "correct-horse-battery",
    })
    assert login.status_code == 200
    new_headers = {"Authorization": f"Bearer {login.json()['session_token']}"}
    blocked = h.client.get("/api/v1/org", headers=new_headers)
    assert blocked.status_code == 401
    # Verify with fresh valid code
    code2 = ControlService._totp_code(secret, int(time.time() // 30))
    ok = h.client.post("/api/v1/auth/mfa/verify", json={"code": code2}, headers=new_headers)
    assert ok.status_code == 200
    assert h.client.get("/api/v1/org", headers=new_headers).status_code == 200


def test_scim_provisioning(h: Helper):
    org = h.register_org("SCIM Co")
    tok = h.client.post("/api/v1/scim/tokens", json={"name": "okta"}, headers=org["headers"])
    assert tok.status_code == 201
    scim_token = tok.json()["token"]
    scim_headers = {"Authorization": f"Bearer {scim_token}"}
    created = h.client.post("/api/v1/scim/v2/Users", json={
        "userName": "scim.user@example.test", "displayName": "SCIM User", "active": True, "role": "ANALYST",
    }, headers=scim_headers)
    assert created.status_code == 201, created.text
    assert created.json()["role"] == "ANALYST"
    listed = h.client.get("/api/v1/scim/v2/Users", headers=scim_headers).json()
    assert any(u["userName"] == "scim.user@example.test" for u in listed["Resources"])
    deleted = h.client.delete(f"/api/v1/scim/v2/Users/{created.json()['id']}", headers=scim_headers)
    assert deleted.status_code == 200


def test_org_delete_requires_name_confirmation(h: Helper):
    org = h.register_org("Delete Me Co")
    bad = h.client.post("/api/v1/org/delete", json={"confirm_name": "Wrong Name"}, headers=org["headers"])
    assert bad.status_code == 422
    ok = h.client.post("/api/v1/org/delete", json={"confirm_name": "Delete Me Co"}, headers=org["headers"])
    assert ok.status_code == 200
    # Session is now invalid because user/org deleted
    assert h.client.get("/api/v1/org", headers=org["headers"]).status_code == 401


def test_retention_sweep(h: Helper, platform):
    org = h.register_org("Retention Co")
    ctx = h.onboard_payments_agent(org=org)
    h.execute(ctx["creds"], "payments.charge", "tool:payments.charge",
              params={"amount": "10.00"}, amount="10.00", currency="USD")
    # Set retention to 1 day and backdate all evidence
    with platform.db.transaction() as conn:
        conn.execute("UPDATE evidence_records SET occurred_at = '2020-01-01T00:00:00.000Z' WHERE org_id = ?",
                     (org["org"]["id"],))
    h.client.patch("/api/v1/org", json={"settings": {"retention_days": 1}}, headers=org["headers"])
    r = h.client.post("/api/v1/org/retention/run", headers=org["headers"])
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] > 0


def test_calibration_includes_uncertainty_and_rates(h: Helper):
    ctx = h.onboard_payments_agent()
    h.execute(ctx["creds"], "payments.charge", "tool:payments.charge",
              params={"amount": "10.00"}, amount="10.00", currency="USD")
    cal = h.client.get("/api/v1/trust/calibration", headers=ctx["org"]["headers"]).json()
    assert cal["n"] >= 1
    for key in ("brier_score", "ece", "confidence_interval_95", "false_acceptance_rate",
                "false_rejection_rate", "uncertainty_std", "drift"):
        assert key in cal


def test_kms_provider_reported_in_meta(h: Helper, client):
    meta = h.client.get("/api/v1/meta").json()
    assert meta["key_provider"]["provider"] == "local-aes-gcm"
