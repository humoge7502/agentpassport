"""Gateway protections: replay, skew, rate limit, approvals, fail-closed, receipts."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from conftest import Helper


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def test_replay_is_rejected(h: Helper):
    ctx = h.onboard_payments_agent()
    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                          amount="5.00", currency="USD")
    first = h.client.post("/v1/gateway/execute", json=body)
    assert first.status_code == 200
    replay = h.client.post("/v1/gateway/execute", json=body)
    assert replay.status_code == 403  # recorded as a DENY decision (identity verified)
    assert "REPLAY_DETECTED" in replay.json()["decision"]["reason_codes"]

    # The replay is recorded as a security anomaly in the ledger.
    ev = h.client.get("/api/v1/evidence?type=security.anomaly", headers=ctx["org"]["headers"]).json()["records"]
    assert any(r["payload"].get("code") == "NONCE_REPLAY" for r in ev)


def test_timestamp_skew_rejected(h: Helper):
    ctx = h.onboard_payments_agent()
    old = _iso(datetime.now(timezone.utc) - timedelta(hours=2))
    body = h.sign_execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                          amount="5.00", currency="USD", timestamp=old)
    r = h.client.post("/v1/gateway/execute", json=body)
    assert r.status_code == 403
    assert r.json()["decision"]["reason_codes"] == ["REQUEST_TIMESTAMP_OUT_OF_RANGE"]


def test_rate_limit_enforced(h: Helper, platform):
    platform.settings.rate_limit_per_minute = 2
    ctx = h.onboard_payments_agent()
    for _ in range(2):
        ok = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "1.00"},
                       amount="1.00", currency="USD")
        assert ok.status_code == 200
    limited = h.execute(ctx["creds"], "payments.charge", "tool:payments.charge", params={"amount": "1.00"},
                        amount="1.00", currency="USD")
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "RATE_LIMITED"
    platform.settings.rate_limit_per_minute = 5000


def test_human_approval_full_flow(h: Helper):
    ctx = h.onboard_payments_agent(constraints={"max_amount": "500.00", "currency": "USD", "requires_approval": True})
    org, creds = ctx["org"], ctx["creds"]

    first = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "42.00", "invoice": "INV-1"},
                      amount="42.00", currency="USD")
    assert first.status_code == 202, first.text
    body = first.json()
    assert body["status"] == "approval_required"
    approval_id = body["approval"]["id"]
    assert body["approval"]["status"] == "pending"

    # Pending approval appears in the queue; analyst cannot decide it, security engineer can.
    queue = h.client.get("/api/v1/approvals?status=pending", headers=org["headers"]).json()["approvals"]
    assert any(a["id"] == approval_id for a in queue)

    r = h.decide_approval(org, approval_id, "approved", "verified invoice")
    assert r.status_code == 200 and r.json()["status"] == "approved"
    assert r.json()["decided_by"]

    # Agent retries with the approval id -> executes.
    second = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "42.00", "invoice": "INV-1"},
                       amount="42.00", currency="USD", approval_id=approval_id)
    assert second.status_code == 200, second.text
    assert second.json()["decision"]["enforcement_status"] == "executed_with_approval"

    # Approval is single-use.
    third = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "42.00", "invoice": "INV-1"},
                      amount="42.00", currency="USD", approval_id=approval_id)
    assert third.status_code == 403
    assert third.json()["error"]["code"] == "APPROVAL_INVALID"

    approvals = h.client.get("/api/v1/approvals", headers=org["headers"]).json()["approvals"]
    assert next(a for a in approvals if a["id"] == approval_id)["status"] == "consumed"


def test_approval_cannot_be_reused_for_a_different_request(h: Helper):
    ctx = h.onboard_payments_agent(constraints={"max_amount": "500.00", "currency": "USD", "requires_approval": True})
    org, creds = ctx["org"], ctx["creds"]
    first = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "40.00"},
                      amount="40.00", currency="USD").json()
    approval_id = first["approval"]["id"]
    h.decide_approval(org, approval_id, "approved")

    # Different amount -> request hash differs -> approval rejected.
    tampered = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "400.00"},
                         amount="400.00", currency="USD", approval_id=approval_id)
    assert tampered.status_code == 403
    assert tampered.json()["error"]["code"] == "APPROVAL_INVALID"
    assert "does not match" in tampered.json()["error"]["message"]


def test_denied_approval_blocks_and_deny_policy_overrides_approval(h: Helper):
    ctx = h.onboard_payments_agent(constraints={"max_amount": "500.00", "currency": "USD", "requires_approval": True})
    org, creds = ctx["org"], ctx["creds"]

    first = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "40.00"},
                      amount="40.00", currency="USD").json()
    approval_id = first["approval"]["id"]
    h.decide_approval(org, approval_id, "denied", "suspicious vendor")
    denied = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "40.00"},
                       amount="40.00", currency="USD", approval_id=approval_id)
    assert denied.status_code == 403

    # New approval, approved, but a DENY policy is added afterwards: explicit deny still wins.
    second = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "45.00"},
                       amount="45.00", currency="USD").json()
    approval2 = second["approval"]["id"]
    h.decide_approval(org, approval2, "approved")
    h.add_policy(org, "hard-deny", {
        "effect": "DENY", "priority": 1000, "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {}, "reason_code": "POLICY_DENY_ALL_PAYMENTS",
    })
    blocked = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "45.00"},
                        amount="45.00", currency="USD", approval_id=approval2)
    assert blocked.status_code == 403
    assert blocked.json()["decision"]["decision"] == "DENY"
    assert "POLICY_DENY_ALL_PAYMENTS" in blocked.json()["decision"]["reason_codes"]


def test_approval_expiry(h: Helper, platform):
    ctx = h.onboard_payments_agent(constraints={"max_amount": "500.00", "currency": "USD", "requires_approval": True})
    org, creds = ctx["creds"]["agent_id"], ctx["creds"]
    first = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "40.00"},
                      amount="40.00", currency="USD").json()
    approval_id = first["approval"]["id"]
    h.decide_approval(ctx["org"], approval_id, "approved")
    # Force expiry in the database.
    with platform.db.transaction() as conn:
        conn.execute("UPDATE approvals SET expires_at = ? WHERE id = ?",
                     ("2020-01-01T00:00:00.000Z", approval_id))
    expired = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "40.00"},
                        amount="40.00", currency="USD", approval_id=approval_id)
    assert expired.status_code == 403
    assert expired.json()["error"]["code"] == "APPROVAL_INVALID"


def test_epoch_enforcement_modes(h: Helper):
    ctx = h.onboard_payments_agent()
    org, creds, agent_id = ctx["org"], ctx["creds"], ctx["creds"]["agent_id"]

    # Trigger an epoch via a model change.
    h.client.patch(f"/api/v1/agents/{agent_id}", json={"model": "claude-next"}, headers=org["headers"])

    # Default (reverify) -> 409
    assert h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                     amount="5.00", currency="USD").status_code == 409

    # warn-only -> allowed with a warning reason code
    h.client.patch("/api/v1/org", json={"settings": {"epoch_enforcement": "warn"}}, headers=org["headers"])
    warned = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                       amount="5.00", currency="USD")
    assert warned.status_code == 200
    assert "EPOCH_REVERIFICATION_PENDING_WARN" in warned.json()["decision"]["reason_codes"]

    # human_approval -> 202
    h.client.patch("/api/v1/org", json={"settings": {"epoch_enforcement": "human_approval"}}, headers=org["headers"])
    assert h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                     amount="5.00", currency="USD").status_code == 202

    # deny -> 403
    h.client.patch("/api/v1/org", json={"settings": {"epoch_enforcement": "deny"}}, headers=org["headers"])
    denied = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                       amount="5.00", currency="USD")
    assert denied.status_code == 403
    assert denied.json()["decision"]["reason_codes"] == ["TRUST_EPOCH_REVERIFICATION_REQUIRED"]


def test_risk_escalation_to_human_approval(h: Helper):
    # Lower the threshold so the first-time-capability signal (0.1) is not enough,
    # but a high amount (0.2) + first time (0.1) = 0.3 >= 0.25 threshold.
    ctx = h.onboard_payments_agent(constraints={"max_amount": "5000.00", "currency": "USD"})
    org, creds = ctx["org"], ctx["creds"]
    h.client.patch("/api/v1/org", json={"settings": {"risk_escalation_threshold": 0.25}}, headers=org["headers"])
    h.allow_payments_policy(org, name="allow-big-payments", conditions={"amount_lt": "100000"})
    r = h.execute(creds, "payments.charge", "tool:payments.charge", params={"amount": "1500.00"},
                  amount="1500.00", currency="USD")
    assert r.status_code == 202
    assert "RISK_THRESHOLD_EXCEEDED" in r.json()["decision"]["reason_codes"]
    assert r.json()["decision"]["risk"]["score"] >= 0.25


def test_tool_errors_produce_failed_receipts_and_never_allow_silently(h: Helper):
    ctx = h.onboard_payments_agent()
    # Register a tool whose handler always fails: payments.refund without amount -> validation error.
    h.create_tool(ctx["org"], "payments.refund")
    h.allow_payments_policy(ctx["org"], name="allow-refunds", actions=["payments.refund"], resources=["tool:payments.refund"],
                            conditions={"environments": ["production"], "amount_lt": "1000"})
    cap = h.issue_capability(ctx["org"], ctx["creds"]["agent_id"], ["payments.refund"], ["tool:payments.refund"],
                             constraints={"max_amount": "500.00", "currency": "USD"})
    r = h.execute(ctx["creds"], "payments.refund", "tool:payments.refund", params={}, amount="10.00", currency="USD")
    assert r.status_code == 200
    body = r.json()
    assert body["receipt"]["outcome"] == "failed"
    assert body["result"]["error"] == "validation_error"
    assert body["decision"]["enforcement_status"] == "failed"


def test_unknown_tool_resource_is_rejected(h: Helper):
    ctx = h.onboard_payments_agent()
    r = h.execute(ctx["creds"], "payments.charge", "tool:does.not.exist", params={"amount": "1.00"},
                  amount="1.00", currency="USD")
    assert r.status_code == 403
    assert r.json()["decision"]["reason_codes"] == ["CAPABILITY_RESOURCE_NOT_PERMITTED"]
