"""Capability tokens: delegation, attenuation, forgery resistance, cascading revocation."""

from __future__ import annotations

from conftest import Helper, future_iso, now_iso


def _setup_chain(h: Helper):
    """Org with root capability for agent A (max_depth 2), allow policy, payments tool."""
    org = h.register_org()
    h.create_tool(org, "payments.charge")
    a = h.register_agent(org, "Agent A")
    b = h.register_agent(org, "Agent B")
    c = h.register_agent(org, "Agent C")
    cap = h.issue_capability(
        org, a["credentials"]["agent_id"], ["payments.charge"], ["tool:payments.charge"],
        constraints={"max_amount": "500.00", "currency": "USD", "environments": ["production"]},
        max_depth=2,
    )
    h.allow_payments_policy(org)
    return {"org": org, "a": a["credentials"], "b": b["credentials"], "c": c["credentials"],
            "root": cap, "root_token": cap["token"]}


def test_valid_delegation_requires_reverification_then_executes(h: Helper):
    s = _setup_chain(h)
    org, a, b = s["org"], s["a"], s["b"]
    child = h.build_delegation(s["root_token"], a, b["agent_id"], actions=["payments.charge"],
                               resources=["tool:payments.charge"],
                               constraints={"max_amount": "200.00", "currency": "USD", "environments": ["production"]})
    r = h.submit_delegation(child["token"])
    assert r.status_code == 201, r.text
    assert r.json()["capability"]["delegation_depth"] == 1

    # Delegation changed B's delegation chain -> new epoch requires reverification.
    denied = h.execute(b, "payments.charge", "tool:payments.charge", params={"amount": "100.00"},
                       amount="100.00", currency="USD")
    assert denied.status_code == 409
    h.client.post(f"/api/v1/agents/{b['agent_id']}/reverify", json={"continuity": "full"}, headers=org["headers"])

    ok = h.execute(b, "payments.charge", "tool:payments.charge", params={"amount": "100.00"},
                   amount="100.00", currency="USD")
    assert ok.status_code == 200, ok.text
    chain = ok.json()["decision"]["applicable_policies"]
    assert chain  # policy evaluated
    dec = h.client.get(f"/api/v1/decisions/{ok.json()['decision']['decision_id']}", headers=org["headers"]).json()
    assert len(dec["authority_chain"]) == 2
    assert dec["authority_chain"][0]["delegation_depth"] == 1
    assert dec["authority_chain"][1]["delegation_depth"] == 0

    # Delegated child cap is stricter than the parent.
    over = h.execute(b, "payments.charge", "tool:payments.charge", params={"amount": "300.00"},
                     amount="300.00", currency="USD")
    assert over.status_code == 403
    assert over.json()["decision"]["reason_codes"] == ["CAPABILITY_AMOUNT_EXCEEDED"]


def test_delegation_action_expansion_rejected(h: Helper):
    s = _setup_chain(h)
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"], actions=["payments.*"])
    r = h.submit_delegation(child["token"])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "DELEGATION_ACTION_EXPANSION"


def test_delegation_resource_expansion_rejected(h: Helper):
    s = _setup_chain(h)
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"], resources=["tool:payments.*"])
    r = h.submit_delegation(child["token"])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "DELEGATION_RESOURCE_EXPANSION"


def test_delegation_constraint_weakening_rejected(h: Helper):
    s = _setup_chain(h)
    # Higher amount than parent
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"],
                               constraints={"max_amount": "900.00", "currency": "USD", "environments": ["production"]})
    assert h.submit_delegation(child["token"]).json()["error"]["code"] == "DELEGATION_CONSTRAINT_WEAKENING"
    # No amount cap at all
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"],
                               constraints={"currency": "USD", "environments": ["production"]})
    assert h.submit_delegation(child["token"]).json()["error"]["code"] == "DELEGATION_CONSTRAINT_WEAKENING"
    # Wider environments
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"],
                               constraints={"max_amount": "100.00", "currency": "USD",
                                            "environments": ["production", "staging"]})
    assert h.submit_delegation(child["token"]).json()["error"]["code"] == "DELEGATION_CONSTRAINT_WEAKENING"
    # Expiry beyond parent
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"], expires_at=future_iso(60 * 60 * 48))
    assert h.submit_delegation(child["token"]).json()["error"]["code"] == "DELEGATION_EXPIRY_EXCEEDS_PARENT"


def test_delegation_depth_limits(h: Helper):
    s = _setup_chain(h)
    # root max_depth=2 -> depth 1 ok, depth 2 ok, depth 3 rejected
    d1 = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"],
                            constraints={"max_amount": "400.00", "currency": "USD", "environments": ["production"]})
    assert h.submit_delegation(d1["token"]).status_code == 201
    # depth 2: b delegates to c
    d2 = h.build_delegation(d1["token"], s["b"], s["c"]["agent_id"],
                            constraints={"max_amount": "300.00", "currency": "USD", "environments": ["production"]},
                            max_depth=2)
    assert h.submit_delegation(d2["token"]).status_code == 201
    # depth 3: c delegates back to a -> exceeds max_depth 2
    d3 = h.build_delegation(d2["token"], s["c"], s["a"]["agent_id"],
                            constraints={"max_amount": "200.00", "currency": "USD", "environments": ["production"]})
    r = h.submit_delegation(d3["token"])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "DELEGATION_DEPTH_EXCEEDED"


def test_delegation_wildcard_child_cannot_widen_scope(h: Helper):
    s = _setup_chain(h)
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"], actions=["payments.*"],
                               constraints={"max_amount": "100.00", "currency": "USD", "environments": ["production"]})
    r = h.submit_delegation(child["token"])
    assert r.status_code == 422


def test_forged_signature_rejected(h: Helper):
    s = _setup_chain(h)
    child = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"])
    # Tamper with the payload body (change amount limit) without re-signing.
    from agentpassport.authz.capabilities import decode_token
    import base64
    payload, sig = decode_token(child["token"])
    payload["constraints"]["max_amount"] = "9999.00"
    raw = base64.urlsafe_b64encode(
        __import__("json").dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).rstrip(b"=").decode()
    forged = f"apcap.{raw}.{child['token'].split('.')[2]}"
    r = h.submit_delegation(forged)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "CAPABILITY_BAD_SIGNATURE"


def test_delegation_impersonation_rejected(h: Helper):
    s = _setup_chain(h)
    # B signs a token that claims A as issuer (wrong key for A) -> key not registered to A.
    child = h.build_delegation(s["root_token"], s["a"], s["c"]["agent_id"], issuer_id=s["a"]["agent_id"],
                               issuer_public_key=s["b"]["public_key"], sign_with=s["b"]["private_key"])
    r = h.submit_delegation(child["token"])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "DELEGATOR_KEY_UNKNOWN"

    # Child claims a parent capability belonging to a different subject chain.
    root_b = h.issue_capability(s["org"], s["b"]["agent_id"], ["payments.charge"], ["tool:payments.charge"],
                                constraints={"max_amount": "100.00"}, max_depth=1)
    child2 = h.build_delegation(root_b["token"], s["a"], s["c"]["agent_id"], parent_id=root_b["capability"]["id"])
    r2 = h.submit_delegation(child2["token"])
    assert r2.status_code == 422
    assert r2.json()["error"]["code"] == "DELEGATION_IMPERSONATION"


def test_cascading_revocation(h: Helper):
    s = _setup_chain(h)
    org = s["org"]
    d1 = h.build_delegation(s["root_token"], s["a"], s["b"]["agent_id"],
                            constraints={"max_amount": "400.00", "currency": "USD", "environments": ["production"]})
    h.submit_delegation(d1["token"])
    h.client.post(f"/api/v1/agents/{s['b']['agent_id']}/reverify", headers=org["headers"])
    ok = h.execute(s["b"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                   amount="10.00", currency="USD")
    assert ok.status_code == 200

    # Revoke the root capability -> delegated child is revoked too.
    r = h.client.post(f"/api/v1/capabilities/{s['root']['capability']['id']}/revoke",
                      json={"reason": "scope withdrawn"}, headers=org["headers"])
    assert r.status_code == 200
    child = h.client.get(f"/api/v1/capabilities/{d1['payload']['id']}", headers=org["headers"]).json()
    assert child["status"] == "revoked"
    assert "parent" in (child.get("revoked_reason") or "")

    denied = h.execute(s["b"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                       amount="10.00", currency="USD")
    assert denied.status_code == 403
    assert denied.json()["decision"]["reason_codes"] == ["CAPABILITY_NOT_FOUND"]


def test_expired_capability_rejected_on_verification(h: Helper, platform):
    s = _setup_chain(h)
    from agentpassport.authz.capabilities import encode_token
    from agentpassport.crypto import load_private_key
    # Build a token signed by the org issuer that expired in the past.
    from agentpassport.authz.capabilities import decode_token
    payload, _ = decode_token(s["root_token"])
    payload = dict(payload)
    payload["id"] = "cap_expired_test"
    payload["expires_at"] = "2020-01-01T00:00:00.000Z"
    payload["constraints"] = dict(payload["constraints"], expires_at="2020-01-01T00:00:00.000Z")
    priv = platform.issue_key(payload["issuer_id"])
    token = encode_token(payload, priv)
    res = platform.capabilities.verify_chain(s["org"]["org"]["id"], token=token)
    assert res.valid is False
    assert res.reason_code == "CAPABILITY_EXPIRED"
