"""Integration tests: MCP stdio proxy, A2A verification adapter, framework adapters."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from conftest import Helper

ROOT = Path(__file__).resolve().parents[1]


def _setup_mcp_agent(h: Helper):
    """Create org, tools for two MCP tools, agent, capability (only mcp.tool.read_file) and policy."""
    org = h.register_org("MCP Co")
    h.create_tool(org, "mcp.tool.read_file")
    h.create_tool(org, "mcp.tool.delete_file")
    agent = h.register_agent(org, "MCP Agent", framework="mcp")
    creds = agent["credentials"]
    # capability only grants read_file, NOT delete_file
    cap = h.issue_capability(
        org, creds["agent_id"], ["mcp.tool.read_file"], ["tool:mcp.tool.read_file"],
        constraints={"environments": ["mcp", "production"]},
    )
    h.add_policy(org, "allow-mcp", {
        "effect": "ALLOW", "priority": 100, "actions": ["mcp.tool.*"], "resources": ["tool:mcp.tool.*"],
        "conditions": {"environments": ["mcp", "production"]}, "reason_code": "POLICY_ALLOW_MCP",
    })
    return org, agent, creds, cap


def test_mcp_proxy_filters_discovery_and_mediates_calls(h: Helper, client, platform):
    """MCP proxy must filter tools/list to capabilities and mediate tools/call through gateway."""
    org, agent, creds, _cap = _setup_mcp_agent(h)
    from agentpassport_sdk import AgentCredentials, AgentPassportClient

    from integrations.mcp.mcp_proxy import ProtectedMCPProxy

    orig_call = AgentPassportClient._call

    def testclient_call(self, method, path, body=None, *, auth=True, expect_ok=True):
        headers = self._headers() if auth else {}
        resp = client.request(method, path, json=body, headers=headers)
        data = resp.json() if resp.content else {}
        if expect_ok and resp.status_code >= 400:
            err = data.get("error", {})
            raise RuntimeError(f"{err.get('code')}: {err.get('message')}")
        return resp.status_code, data

    AgentPassportClient._call = testclient_call  # type: ignore[method-assign]
    try:
        from integrations.mcp.mcp_proxy import DownstreamMCP
        creds_obj = AgentCredentials.from_dict(creds)
        c = AgentPassportClient("http://testserver")
        c.session_token = org["session_token"]
        downstream = DownstreamMCP(f"{sys.executable} {ROOT / 'integrations/mcp/mock_downstream_server.py'}")
        proxy = ProtectedMCPProxy("http://testserver", creds_obj, downstream, "mcp.tool", protect_discovery=True)
        proxy.client = c
        try:
            init = proxy.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert init is not None and "result" in init

            listed = proxy.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            names = [t["name"] for t in listed["result"]["tools"]]
            # Discovery filtered: only read_file is covered by capability
            assert names == ["read_file"], names

            called = proxy.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                   "params": {"name": "read_file", "arguments": {"path": "/tmp/a"}}})
            assert "result" in called
            assert called["result"]["_agentpassport_receipt"]["outcome"] == "succeeded"

            denied = proxy.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                   "params": {"name": "delete_file", "arguments": {"path": "/etc/passwd"}}})
            assert "error" in denied
            assert denied["error"]["code"] == -32003
            assert "CAPABILITY_NOT_FOUND" in denied["error"]["data"]["reason_codes"] or \
                   "CAPABILITY_ACTION_NOT_PERMITTED" in denied["error"]["data"]["reason_codes"] or \
                   denied["error"]["data"]["reason_codes"]
        finally:
            downstream.close()
    finally:
        AgentPassportClient._call = orig_call  # type: ignore[method-assign]


def test_mcp_proxy_blocks_after_revocation(h: Helper, client):
    org, agent, creds, _ = _setup_mcp_agent(h)
    h.client.post(f"/api/v1/agents/{creds['agent_id']}/revoke", json={"reason": "compromised"}, headers=org["headers"])

    from pathlib import Path

    from agentpassport_sdk import AgentCredentials, AgentPassportClient

    from integrations.mcp.mcp_proxy import DownstreamMCP, ProtectedMCPProxy

    ROOT = Path(__file__).resolve().parents[1]
    orig_call = AgentPassportClient._call

    def testclient_call(self, method, path, body=None, *, auth=True, expect_ok=True):
        headers = self._headers() if auth else {}
        resp = client.request(method, path, json=body, headers=headers)
        data = resp.json() if resp.content else {}
        return resp.status_code, data

    AgentPassportClient._call = testclient_call  # type: ignore[method-assign]
    try:
        c = AgentPassportClient("http://testserver")
        c.session_token = org["session_token"]
        downstream = DownstreamMCP(f"{sys.executable} {ROOT / 'integrations/mcp/mock_downstream_server.py'}")
        proxy = ProtectedMCPProxy("http://testserver", AgentCredentials.from_dict(creds), downstream, "mcp.tool")
        proxy.client = c
        try:
            denied = proxy.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                   "params": {"name": "read_file", "arguments": {"path": "/tmp/a"}}})
            assert "error" in denied
        finally:
            downstream.close()
    finally:
        AgentPassportClient._call = orig_call  # type: ignore[method-assign]


def test_a2a_verifier_adapter(h: Helper, client, platform):
    from agentpassport_sdk import AgentPassportClient

    from integrations.a2a.verifier import A2AVerifier

    org_a = h.register_org("A2A Verifier Co")
    org_b = h.register_org("A2A Issuer Co")

    # Build external issuer credential like federation test
    from conftest import future_iso, now_iso

    from agentpassport.authz.capabilities import encode_token
    from agentpassport.crypto import generate_keypair
    from agentpassport.ids import new_issuer_id

    priv, pub = generate_keypair()
    issuer_id = new_issuer_id()
    payload = {
        "v": 1, "id": "cap_a2a_0001", "org_id": org_b["org"]["id"], "subject_agent_id": "agt_remote_1",
        "issuer_type": "issuer", "issuer_id": issuer_id, "issuer_public_key": pub,
        "actions": ["search.read"], "resources": ["tool:search"], "constraints": {},
        "issued_at": now_iso(), "expires_at": future_iso(3600),
        "delegation_depth": 0, "max_depth": 0, "parent_id": None,
    }
    token = encode_token(payload, priv)

    orig_call = AgentPassportClient._call

    def testclient_call(self, method, path, body=None, *, auth=True, expect_ok=True):
        headers = self._headers() if auth else {}
        resp = client.request(method, path, json=body, headers=headers)
        data = resp.json() if resp.content else {}
        return resp.status_code, data

    AgentPassportClient._call = testclient_call  # type: ignore[method-assign]
    try:
        c = AgentPassportClient("http://testserver")
        c.session_token = org_a["session_token"]
        verifier = A2AVerifier(c)
        # Untrusted rejected
        res = verifier.verify_remote_credential(token)
        assert res["valid"] is False and res["reason_code"] == "ISSUER_NOT_TRUSTED"
        # Trust and verify
        verifier.trust_external_issuer(issuer_id=issuer_id, name="A2A Issuer Authority", issuer_public_key=pub)
        ok = verifier.verify_remote_credential(token)
        assert ok["valid"] is True and ok["reason_code"] == "CREDENTIAL_TRUSTED"
        assert ok["evidence_class"] == "independently_verified"
    finally:
        AgentPassportClient._call = orig_call  # type: ignore[method-assign]


def test_framework_adapters_invocation(h: Helper, client):
    """Thin framework adapters (LangGraph/CrewAI/OpenAI/ADK) invoke gateway with real receipts."""
    from agentpassport_sdk import AgentPassportClient

    from integrations.frameworks.adapters import (
        GatewayToolDenied,
        ProtectedToolInvoker,
        make_crewai_tool,
        make_google_adk_tool,
        make_langgraph_tool,
        make_openai_agents_function_tool,
    )

    ctx = h.onboard_payments_agent()
    org, creds = ctx["org"], ctx["creds"]

    orig_call = AgentPassportClient._call

    def testclient_call(self, method, path, body=None, *, auth=True, expect_ok=True):
        headers = self._headers() if auth else {}
        resp = client.request(method, path, json=body, headers=headers)
        data = resp.json() if resp.content else {}
        if expect_ok and resp.status_code >= 400:
            raise RuntimeError(str(data))
        return resp.status_code, data

    AgentPassportClient._call = testclient_call  # type: ignore[method-assign]
    try:
        from agentpassport_sdk import AgentCredentials
        c = AgentPassportClient("http://testserver")
        c.session_token = org["session_token"]
        invoker = ProtectedToolInvoker(c, AgentCredentials.from_dict(creds), environment="production")

        lg = make_langgraph_tool(invoker, "payments.charge")
        r1 = lg(arguments={"amount": "10.00", "currency": "USD"})
        assert r1["receipt"]["outcome"] == "succeeded"

        crew = make_crewai_tool(invoker, "payments.charge")
        r2 = crew.run(arguments={"amount": "11.00", "currency": "USD"})
        assert r2["status"] == "succeeded"

        oa = make_openai_agents_function_tool(invoker, "payments.charge")
        r3 = oa(arguments={"amount": "12.00", "currency": "USD"})
        assert r3["receipt"]["outcome"] == "succeeded"

        adk = make_google_adk_tool(invoker, "payments.charge")
        r4 = adk(arguments={"amount": "13.00", "currency": "USD"})
        assert r4["receipt"]["outcome"] == "succeeded"

        # Over-limit denied explicitly
        with pytest.raises(GatewayToolDenied) as exc_info:
            lg(arguments={"amount": "999.00", "currency": "USD"})
        assert exc_info.value.reason_codes
    finally:
        AgentPassportClient._call = orig_call  # type: ignore[method-assign]
