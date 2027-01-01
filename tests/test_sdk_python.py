"""SDK tests and the runnable quickstart, against a real uvicorn server."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from agentpassport_sdk import AgentPassportClient, sign_request_payload


@pytest.fixture()
def live_server(tmp_path):
    import uvicorn

    from agentpassport.api.app import create_app
    from agentpassport.config import Settings
    from agentpassport.platform import Platform

    settings = Settings(database_path=str(tmp_path / "live.db"), signup_enabled=True,
                        rate_limit_per_minute=10000)
    app = create_app(settings, Platform(settings))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(200):
        if getattr(server, "started", False):
            break
        time.sleep(0.05)
    assert server.started, "uvicorn did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def test_sdk_full_flow(live_server):
    client = AgentPassportClient.register_org(
        live_server, org_name="SDK Co", email="sdk@example.test", password="sdk-password-123", name="SDK")
    me = client.me()
    assert me["role"] == "OWNER"
    client.create_tool("payments.charge")
    reg = client.register_agent("SDK Agent", framework="python-sdk")
    assert reg.agent["status"] == "ACTIVE"

    dup_email = client.login("sdk@example.test", "sdk-password-123")
    assert dup_email.me()["org"]["name"] == "SDK Co"

    cap = client.issue_capability(reg.agent_id, ["payments.charge"], ["tool:payments.charge"],
                                  constraints={"max_amount": "200.00", "currency": "USD"})
    client.create_policy("allow-pay", effect="ALLOW", actions=["payments.*"], resources=["tool:payments.*"],
                         conditions={"amount_lt": "1000"}, reason_code="POLICY_ALLOW_PAYMENTS")

    ok = client.execute(reg.credentials, "payments.charge", "tool:payments.charge", params={"amount": "30.00"},
                        amount="30.00", currency="USD")
    assert ok.status_code == 200 and ok.allowed
    assert ok.receipt["outcome"] == "succeeded"
    assert client.verify_receipt(ok.receipt)["valid"] is True

    over = client.execute(reg.credentials, "payments.charge", "tool:payments.charge", params={"amount": "300.00"},
                          amount="300.00", currency="USD")
    assert over.status_code == 403
    assert over.decision["reason_codes"] == ["CAPABILITY_AMOUNT_EXCEEDED"]

    # Challenge-response short-lived token
    auth = client.authenticate(reg.credentials)
    assert auth["authenticated"] is True and auth["agent_token"]
    unsigned = sign_request_payload(reg.credentials, "payments.charge", "tool:payments.charge",
                                    params={"amount": "10.00"}, amount="10.00", currency="USD")
    unsigned.pop("signature")
    unsigned["agent_token"] = auth["agent_token"]
    resp = client._client.post("/v1/gateway/execute", json=unsigned)
    assert resp.status_code == 200, resp.text

    # Trust and epochs via SDK
    trust = client.get_trust(reg.agent_id)
    assert len(trust["dimensions"]) == 10
    assert len(client.get_epochs(reg.agent_id)) == 1

    # Rotation via SDK opens an epoch, reverify clears it
    new_creds = client.rotate_key(reg.agent_id)
    blocked = client.execute(new_creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                             amount="5.00", currency="USD")
    assert blocked.status_code == 409
    client.reverify_agent(reg.agent_id)
    ok2 = client.execute(new_creds, "payments.charge", "tool:payments.charge", params={"amount": "5.00"},
                         amount="5.00", currency="USD")
    assert ok2.status_code == 200

    assert client.verify_evidence()["valid"] is True
    client.close()


def test_sdk_delegation_and_approval(live_server):
    client = AgentPassportClient.register_org(
        live_server, org_name="Delegation Co", email="deleg@example.test", password="deleg-password-123", name="D")
    client.create_tool("payments.charge")
    a = client.register_agent("Agent A")
    b = client.register_agent("Agent B")
    cap = client.issue_capability(a.agent_id, ["payments.charge"], ["tool:payments.charge"],
                                  constraints={"max_amount": "500.00", "currency": "USD",
                                               "requires_approval": True}, max_depth=2)
    client.create_policy("allow-pay", effect="ALLOW", actions=["payments.*"], resources=["tool:payments.*"],
                         conditions={"amount_lt": "1000"}, reason_code="POLICY_ALLOW_PAYMENTS")

    # Root capability requires approval
    req = client.execute(a.credentials, "payments.charge", "tool:payments.charge", params={"amount": "42.00"},
                         amount="42.00", currency="USD")
    assert req.status_code == 202 and req.approval
    client.decide_approval(req.approval["id"], "approved", "ok")
    done = client.execute(a.credentials, "payments.charge", "tool:payments.charge", params={"amount": "42.00"},
                          amount="42.00", currency="USD", approval_id=req.approval["id"])
    assert done.status_code == 200

    # Delegate to B (SDK signs the child token)
    child = client.delegate(a.credentials, cap["token"], b.agent_id,
                            constraints={"max_amount": "100.00", "currency": "USD", "requires_approval": True})
    assert child["capability"]["delegation_depth"] == 1
    # B needs reverification after its delegation chain changed
    blocked = client.execute(b.credentials, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                             amount="10.00", currency="USD")
    assert blocked.status_code == 409
    client.reverify_agent(b.agent_id)
    # Still requires approval (inherited from parent constraints)
    ap = client.execute(b.credentials, "payments.charge", "tool:payments.charge", params={"amount": "10.00"},
                        amount="10.00", currency="USD")
    assert ap.status_code == 202

    # Scope expansion through the SDK-built token is rejected by the server
    from agentpassport_sdk import decode_capability_token
    import base64, json
    child_payload = decode_capability_token(child["token"])
    child_payload = dict(child_payload, id="cap_attack_0001", actions=["payments.*"])
    from agentpassport_sdk.client import _encode_capability
    # Attempt scope expansion signed by the *delegator's* key — server must reject
    forged = _encode_capability(child_payload, a.credentials.private_key)
    import httpx
    r = client._client.post("/v1/gateway/delegate", json={"token": forged})
    assert r.status_code == 422 and r.json()["error"]["code"] == "DELEGATION_ACTION_EXPANSION"
    client.close()


def test_quickstart_example(live_server):
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parents[1] / "examples" / "quickstart" / "quickstart.py"
    spec = importlib.util.spec_from_file_location("quickstart_example", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = mod.run(live_server)
    assert out["agent_id"].startswith("agt_")
    assert out["receipt_id"].startswith("rcp_")
    assert out["chain_records"] >= 8
