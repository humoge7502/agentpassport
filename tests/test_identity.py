"""Identity lifecycle: states, rotation, revocation, challenge-response, tokens."""

from __future__ import annotations

import base64

from conftest import Helper, future_iso


def _sign_challenge(creds: dict, nonce: str, agent_id: str) -> str:
    from agentpassport.crypto import load_private_key, sign_bytes
    msg = b"agentpassport-auth-v1\n" + f"{nonce}\n{agent_id}".encode()
    return sign_bytes(load_private_key(creds["private_key"]), msg)


def test_lifecycle_transitions_and_gateway_enforcement(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds, agent_id = ctx["org"], ctx["creds"], ctx["creds"]["agent_id"]

    # ACTIVE agent executes
    ok = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                   amount="10.00", currency="USD")
    assert ok.status_code == 200

    # SUSPENDED agent is denied before policy evaluation
    r = h.client.post(f"/api/v1/agents/{agent_id}/suspend", json={"reason": "investigation"}, headers=org["headers"])
    assert r.status_code == 200 and r.json()["status"] == "SUSPENDED"
    denied = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                       amount="10.00", currency="USD")
    assert denied.status_code == 403
    assert denied.json()["decision"]["reason_codes"] == ["AGENT_SUSPENDED"]

    # Reactivate
    r = h.client.post(f"/api/v1/agents/{agent_id}/activate", headers=org["headers"])
    assert r.status_code == 200 and r.json()["status"] == "ACTIVE"
    ok2 = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                    amount="10.00", currency="USD")
    assert ok2.status_code == 200

    # Revoke: capabilities are revoked and the agent is permanently denied
    r = h.client.post(f"/api/v1/agents/{agent_id}/revoke", json={"reason": "compromised"}, headers=org["headers"])
    assert r.status_code == 200 and r.json()["status"] == "REVOKED"
    denied = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                       amount="10.00", currency="USD")
    assert denied.status_code == 403
    assert denied.json()["decision"]["reason_codes"] == ["AGENT_REVOKED"]

    caps = h.client.get(f"/api/v1/capabilities?subject_agent_id={agent_id}", headers=org["headers"]).json()["capabilities"]
    assert all(c["status"] == "revoked" for c in caps)

    # Revoked agents cannot be re-activated or modified
    r = h.client.post(f"/api/v1/agents/{agent_id}/activate", headers=org["headers"])
    assert r.status_code == 409
    r = h.client.patch(f"/api/v1/agents/{agent_id}", json={"name": "x"}, headers=org["headers"])
    assert r.status_code == 409

    # Archive after revoke
    r = h.client.post(f"/api/v1/agents/{agent_id}/archive", headers=org["headers"])
    assert r.status_code == 200 and r.json()["status"] == "ARCHIVED"


def test_key_rotation_invalidates_old_key_and_requires_reverification(h: Helper):
    ctx = h.onboard_payments_agent()
    org, agent_id = ctx["org"], ctx["creds"]["agent_id"]
    old_creds = ctx["creds"]

    r = h.client.post(f"/api/v1/agents/{agent_id}/rotate-key", headers=org["headers"])
    assert r.status_code == 200, r.text
    new_creds = r.json()["credentials"]
    assert new_creds["key_id"] != old_creds["key_id"]
    assert new_creds["private_key"]

    # Old key can no longer authenticate requests.
    old_try = h.execute(old_creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                        amount="5.00", currency="USD")
    assert old_try.status_code == 401
    assert old_try.json()["error"]["code"] == "SIGNATURE_INVALID"

    # New key authenticates, but rotation opened an epoch requiring reverification.
    new_try = h.execute(new_creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                        amount="5.00", currency="USD")
    assert new_try.status_code == 409
    assert new_try.json()["status"] == "reverify_required"
    assert "TRUST_EPOCH_REVERIFICATION_REQUIRED" in new_try.json()["decision"]["reason_codes"]

    epochs = h.client.get(f"/api/v1/agents/{agent_id}/epochs", headers=org["headers"]).json()["epochs"]
    assert epochs[0]["epoch"] == 2
    assert epochs[0]["trigger_type"] == "key_material"
    assert epochs[0]["status"] == "reverification_required"
    assert epochs[1]["status"] == "superseded"

    # Admin reverifies -> execution allowed again.
    rv = h.client.post(f"/api/v1/agents/{agent_id}/reverify", json={"note": "rotation verified", "continuity": "full"},
                       headers=org["headers"])
    assert rv.status_code == 200 and rv.json()["status"] == "active"
    ok = h.execute(new_creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                   amount="5.00", currency="USD")
    assert ok.status_code == 200, ok.text

    # Export contains keys but never private keys.
    export = h.client.get(f"/api/v1/agents/{agent_id}/export", headers=org["headers"]).json()
    assert export["agent"]["keys"] and "private_key" not in str(export)


def test_challenge_response_and_short_lived_agent_token(h: Helper):
    ctx = h.onboard_payments_agent()
    creds = ctx["creds"]
    agent_id = creds["agent_id"]

    ch = h.client.post("/v1/gateway/challenge", json={"agent_id": agent_id})
    assert ch.status_code == 200
    data = ch.json()
    sig = _sign_challenge(creds, data["nonce"], agent_id)
    auth = h.client.post("/v1/gateway/authenticate", json={
        "agent_id": agent_id, "key_id": creds["key_id"], "challenge_id": data["challenge_id"], "signature": sig,
    }).json()
    assert auth["authenticated"] is True
    token = auth["agent_token"]

    # Replaying the same challenge fails.
    again = h.client.post("/v1/gateway/authenticate", json={
        "agent_id": agent_id, "key_id": creds["key_id"], "challenge_id": data["challenge_id"], "signature": sig,
    }).json()
    assert again["authenticated"] is False

    # Execute using the short-lived token instead of a per-request signature.
    body = h.sign_execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "12.00"},
                          amount="12.00", currency="USD")
    body["signature"] = None
    body["agent_token"] = token
    resp = h.client.post("/v1/gateway/execute", json=body)
    assert resp.status_code == 200, resp.text

    # A token for a different agent is rejected.
    other = h.onboard_payments_agent(org=ctx["org"], policy=False, tool=False)
    body2 = h.sign_execute(other["creds"], "payments.charge", "tool:payments.charge", params={"amount": "12.00"},
                           amount="12.00", currency="USD")
    body2["signature"] = None
    body2["agent_token"] = token
    resp2 = h.client.post("/v1/gateway/execute", json=body2)
    assert resp2.status_code == 401
    assert resp2.json()["error"]["code"] == "AGENT_TOKEN_INVALID"


def test_unsigned_and_bad_signature_requests_rejected(h: Helper):
    ctx = h.onboard_payments_agent()

    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                          amount="5.00", currency="USD")
    body["signature"] = None
    r = h.client.post("/v1/gateway/execute", json=body)
    assert r.status_code == 401 and r.json()["error"]["code"] == "AUTH_REQUIRED"

    # Tamper the amount after signing.
    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                          amount="5.00", currency="USD")
    body["amount"] = "5.01"
    r = h.client.post("/v1/gateway/execute", json=body)
    assert r.status_code == 401 and r.json()["error"]["code"] == "SIGNATURE_INVALID"

    # Unknown agent
    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge", agent_id="agt_doesnotexist")
    r = h.client.post("/v1/gateway/execute", json=body)
    assert r.status_code == 401 and r.json()["error"]["code"] == "AGENT_UNKNOWN"


def test_epoch_triggers_on_material_change(h: Helper):
    ctx = h.onboard_payments_agent()
    org, agent_id, creds = ctx["org"], ctx["creds"]["agent_id"], ctx["creds"]

    r = h.client.patch(f"/api/v1/agents/{agent_id}", json={"model": "gpt-6", "model_version": "2027-01"},
                       headers=org["headers"])
    assert r.status_code == 200
    assert r.json()["current_epoch"] == 2
    assert r.json()["epoch"]["status"] == "reverification_required"

    resp = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                     amount="5.00", currency="USD")
    assert resp.status_code == 409

    # Reverify with partial continuity records the continuity assessment.
    h.client.post(f"/api/v1/agents/{agent_id}/reverify", json={"continuity": "partial", "note": "model kwnown"},
                  headers=org["headers"])
    epochs = h.client.get(f"/api/v1/agents/{agent_id}/epochs", headers=org["headers"]).json()["epochs"]
    assert epochs[0]["continuity"] == "partial"
    assert epochs[0]["status"] == "active"
    ok = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                   amount="5.00", currency="USD")
    assert ok.status_code == 200
