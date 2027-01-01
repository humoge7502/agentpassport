"""RBAC, API keys, membership protections and cross-tenant isolation."""

from __future__ import annotations

from conftest import Helper, Ids


def _login(client, email: str, password: str = "correct-horse-battery") -> dict:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    data = r.json()
    data["headers"] = {"Authorization": f"Bearer {data['session_token']}"}
    return data


def test_role_permissions_matrix(h: Helper):
    org = h.register_org()

    # OWNER can read billing; add a VIEWER, ANALYST and SECURITY_ENGINEER.
    viewer_email = Ids.email("viewer")
    r = h.client.post("/api/v1/users", json={"email": viewer_email, "name": "Vera", "password": "viewer-password-1",
                                              "role": "VIEWER"}, headers=org["headers"])
    assert r.status_code == 201
    analyst_email = Ids.email("analyst")
    h.client.post("/api/v1/users", json={"email": analyst_email, "name": "Ana", "password": "analyst-password-1",
                                          "role": "ANALYST"}, headers=org["headers"])
    se_email = Ids.email("sec")
    # Community plan allows 3 members (owner + 2). The 4th member hits the quota...
    r = h.client.post("/api/v1/users", json={"email": se_email, "name": "Sec", "password": "security-password-1",
                                              "role": "SECURITY_ENGINEER"}, headers=org["headers"])
    assert r.status_code == 402 and r.json()["error"]["code"] == "MEMBER_QUOTA_REACHED"
    # ...until the OWNER upgrades the plan.
    assert h.client.post("/api/v1/billing/plan", json={"plan_id": "developer"}, headers=org["headers"]).status_code == 200
    r = h.client.post("/api/v1/users", json={"email": se_email, "name": "Sec", "password": "security-password-1",
                                              "role": "SECURITY_ENGINEER"}, headers=org["headers"])
    assert r.status_code == 201

    viewer = _login(h.client, viewer_email, "viewer-password-1")
    analyst = _login(h.client, analyst_email, "analyst-password-1")
    se = _login(h.client, se_email, "security-password-1")

    # VIEWER: read yes, write no
    assert h.client.get("/api/v1/agents", headers=viewer["headers"]).status_code == 200
    r = h.client.post("/api/v1/agents", json={"name": "nope"}, headers=viewer["headers"])
    assert r.status_code == 403
    r = h.client.post("/api/v1/policies", json={"name": "nope", "definition": {"effect": "ALLOW", "reason_code": "P_X"}},
                      headers=viewer["headers"])
    assert r.status_code == 403
    assert h.client.get("/api/v1/users", headers=viewer["headers"]).status_code == 403
    assert h.client.get("/api/v1/billing", headers=viewer["headers"]).status_code == 403

    # ANALYST: can simulate, cannot manage agents or policies
    assert h.client.get("/api/v1/agents", headers=analyst["headers"]).status_code == 200
    agent = h.register_agent(org, "sim-agent")
    sim = h.client.post("/api/v1/policies/simulate", json={
        "agent_id": agent["agent"]["id"], "action": "payments.charge", "resource": "tool:payments.charge",
        "amount": "10.00", "environment": "production"}, headers=analyst["headers"])
    assert sim.status_code == 200
    assert h.client.post("/api/v1/agents", json={"name": "x"}, headers=analyst["headers"]).status_code == 403
    assert h.client.post("/api/v1/policies", json={"name": "x", "definition": {"effect": "ALLOW", "reason_code": "P_X"}},
                         headers=analyst["headers"]).status_code == 403

    # SECURITY_ENGINEER: manages policies and agents, but not billing or users
    r = h.client.post("/api/v1/policies", json={"name": "se-policy", "definition": {"effect": "ALLOW", "reason_code": "P_SE"}},
                      headers=se["headers"])
    assert r.status_code == 201
    assert h.client.get("/api/v1/billing", headers=se["headers"]).status_code == 403
    assert h.client.get("/api/v1/users", headers=se["headers"]).status_code == 403
    r = h.client.post("/api/v1/agents", json={"name": "se-agent"}, headers=se["headers"])
    assert r.status_code == 201

    # API key inherits its bound role, not the creator's.
    key = h.client.post("/api/v1/api-keys", json={"name": "viewer-key", "role": "VIEWER"}, headers=org["headers"]).json()
    kh = {"Authorization": f"Bearer {key['key']}"}
    assert h.client.get("/api/v1/agents", headers=kh).status_code == 200
    assert h.client.post("/api/v1/agents", json={"name": "x"}, headers=kh).status_code == 403

    # API key cannot be created with a role above the creator's.
    key_role = h.client.post("/api/v1/api-keys", json={"name": "x", "role": "ADMIN"}, headers=viewer["headers"])
    assert key_role.status_code == 403

    # Revoking the key stops it working immediately.
    assert h.client.delete(f"/api/v1/api-keys/{key['id']}", headers=org["headers"]).status_code == 200
    assert h.client.get("/api/v1/agents", headers=kh).status_code == 401


def test_last_owner_protection(h: Helper):
    org = h.register_org()
    me = h.client.get("/api/v1/auth/me", headers=org["headers"]).json()
    owner_id = me["actor"]["id"]
    r = h.client.patch(f"/api/v1/users/{owner_id}", json={"role": "ADMIN"}, headers=org["headers"])
    assert r.status_code == 409
    r = h.client.delete(f"/api/v1/users/{owner_id}", headers=org["headers"])
    assert r.status_code == 409

    # Add a second owner -> now demotion of the first is allowed, but the last one is still protected.
    second_email = Ids.email("owner2")
    h.client.post("/api/v1/users", json={"email": second_email, "name": "Second", "password": "second-owner-pass",
                                          "role": "OWNER"}, headers=org["headers"])
    second = _login(h.client, second_email, "second-owner-pass")
    second_id = second["user"]["id"]
    assert h.client.patch(f"/api/v1/users/{owner_id}", json={"role": "ADMIN"}, headers=second["headers"]).status_code == 200
    assert h.client.delete(f"/api/v1/users/{second_id}", headers=second["headers"]).status_code == 409


def test_logout_and_session_invalidation(h: Helper):
    org = h.register_org()
    assert h.client.get("/api/v1/org", headers=org["headers"]).status_code == 200
    r = h.client.post("/api/v1/auth/logout", headers=org["headers"])
    assert r.status_code == 200
    assert h.client.get("/api/v1/org", headers=org["headers"]).status_code == 401
    assert h.client.get("/api/v1/agents").status_code == 401
    bad = h.client.post("/api/v1/auth/login", json={"email": "nobody@example.test", "password": "wrong-password-1"})
    assert bad.status_code == 401


def test_tenant_isolation(h: Helper):
    ctx_a = h.onboard_payments_agent()
    org_a, creds_a, agent_a = ctx_a["org"], ctx_a["creds"], ctx_a["creds"]["agent_id"]

    org_b = h.register_org("Globex")
    h.create_tool(org_b, "payments.charge")
    h.allow_payments_policy(org_b)
    agent_b = h.register_agent(org_b, "B agent")
    cap_b = h.issue_capability(org_b, agent_b["credentials"]["agent_id"], ["payments.charge"], ["tool:payments.charge"],
                               constraints={"max_amount": "500.00", "currency": "USD"})

    # Tenant B cannot see or mutate tenant A's agent, capability, or evidence.
    assert h.client.get(f"/api/v1/agents/{agent_a}", headers=org_b["headers"]).status_code == 404
    assert h.client.post(f"/api/v1/agents/{agent_a}/revoke", headers=org_b["headers"]).status_code == 404
    assert h.client.get(f"/api/v1/capabilities/{ctx_a['capability']['capability']['id']}",
                        headers=org_b["headers"]).status_code == 404
    ev_a = h.client.get("/api/v1/evidence", headers=org_a["headers"]).json()["records"]
    ev_b = h.client.get("/api/v1/evidence", headers=org_b["headers"]).json()["records"]
    assert not (set(r["record_id"] for r in ev_a) & set(r["record_id"] for r in ev_b))

    # B's agent cannot spend A's capability, even when passing its id explicitly.
    r = h.execute(agent_b["credentials"], "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                  amount="10.00", currency="USD", capability_id=ctx_a["capability"]["capability"]["id"])
    assert r.status_code == 403
    assert r.json()["decision"]["reason_codes"] == ["CAPABILITY_NOT_FOUND"]

    # A historical decision from tenant A is not readable from tenant B.
    d = h.execute(creds_a, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                  amount="10.00", currency="USD").json()
    dec_id = d["decision"]["decision_id"]
    assert h.client.get(f"/api/v1/decisions/{dec_id}", headers=org_b["headers"]).status_code == 404

    # Approvals are tenant-scoped as well.
    ctx_c = h.onboard_payments_agent(org=org_a, constraints={"max_amount": "500.00", "currency": "USD",
                                                             "requires_approval": True}, policy=False, tool=False)
    ap = h.execute(ctx_c["creds"], "payments.charge", "tool:payments.charge", params={"amount": "20.00"},
                   amount="20.00", currency="USD").json()["approval"]["id"]
    assert h.client.get(f"/api/v1/approvals/{ap}", headers=org_b["headers"]).status_code == 404
    assert h.decide_approval(org_b, ap, "approved").status_code in (404, 400)


def test_multi_org_membership_and_switch(h: Helper):
    org1 = h.register_org("First Org")
    org2 = h.register_org("Second Org")
    # Invite org1's owner into org2 as admin.
    email = "shared@example.test"
    h.client.post("/api/v1/auth/register", json={"org_name": "Dummy", "email": Ids.email("d"), "password": "dummy-password-1",
                                                 "name": "D"})
    org_a = h.register_org("Alpha")
    user_email = Ids.email("multi")
    h.client.post("/api/v1/users", json={"email": user_email, "name": "Multi", "password": "multi-password-1",
                                          "role": "OWNER"}, headers=org_a["headers"])
    # Login user in Alpha, add the same email to org2 (via owner invite path -> new user since not member)
    login = _login(h.client, user_email, "multi-password-1")
    r = h.client.post("/api/v1/users", json={"email": user_email, "name": "Multi", "password": "multi-password-1",
                                              "role": "ADMIN"},
                      headers=org2["headers"])
    # Existing user is attached to org2 without a new account
    assert r.status_code == 201
    me = h.client.get("/api/v1/auth/me", headers=login["headers"]).json()
    org_ids = {m["org_id"] for m in me["memberships"]}
    assert org_a["org"]["id"] in org_ids and org2["org"]["id"] in org_ids
    switched = h.client.post("/api/v1/auth/switch-org", json={"org_id": org2["org"]["id"]}, headers=login["headers"])
    assert switched.status_code == 200
    assert switched.json()["org_id"] == org2["org"]["id"]
    assert switched.json()["role"] == "ADMIN"
    # Not a member of org1? -> forbidden
    assert h.client.post("/api/v1/auth/switch-org", json={"org_id": org1["org"]["id"]},
                         headers=login["headers"]).status_code == 403


def test_cross_tenant_federation_tokens_not_accepted(h: Helper):
    """A capability issued by org A cannot be delegated to an agent of org B."""
    ctx_a = h.onboard_payments_agent()
    ctx_a["capability"] = h.issue_capability(ctx_a["org"], ctx_a["creds"]["agent_id"], ["payments.charge"],
                                             ["tool:payments.charge"],
                                             constraints={"max_amount": "500.00", "currency": "USD"}, max_depth=2)
    org_b = h.register_org("Bravo")
    agent_b = h.register_agent(org_b, "B agent")
    child = h.build_delegation(ctx_a["capability"]["token"], ctx_a["creds"], agent_b["credentials"]["agent_id"])
    r = h.submit_delegation(child["token"])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "CAPABILITY_SUBJECT_WRONG_TENANT"
