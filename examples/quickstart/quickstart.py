"""AgentPassport quickstart — the complete lifecycle against a local server.

1. Register an organisation (console session)
2. Register an agent and receive its Ed25519 identity
3. Issue a narrow capability
4. Define an allow policy
5. Execute a protected tool through the gateway (signed request)
6. Receive and verify the signed execution receipt
7. Verify the evidence ledger
8. Revoke the agent
9. Confirm subsequent access is denied

Run:  uv run python examples/quickstart/quickstart.py [base_url]
"""

from __future__ import annotations

import secrets
import sys

from agentpassport_sdk import AgentPassportClient


def run(base_url: str = "http://127.0.0.1:8000") -> dict:
    suffix = secrets.token_hex(3)
    client = AgentPassportClient.register_org(
        base_url, org_name=f"Quickstart {suffix}", email=f"owner-{suffix}@quickstart.test",
        password="correct-horse-battery", name="Quickstart Owner",
    )

    # 2) Tool + agent identity
    client.create_tool("payments.charge", description="Quickstart demo payments tool (builtin simulation)")
    reg = client.register_agent("Quickstart Procurement Agent", framework="python-sdk", model="gpt-6")
    creds = reg.credentials
    print(f"agent        {reg.agent_id}  key {creds.key_id}  status {reg.agent['status']}")

    # 3) Capability + 4) policy
    cap = client.issue_capability(
        reg.agent_id, actions=["payments.charge"], resources=["tool:payments.charge"],
        constraints={"max_amount": "500.00", "currency": "USD", "environments": ["production"]},
        expires_in_seconds=3600, max_depth=0,
    )
    print(f"capability   {cap['capability']['id']}  expires {cap['capability']['expires_at']}")
    client.create_policy(
        "allow-payments", effect="ALLOW", actions=["payments.*"], resources=["tool:payments.*"],
        conditions={"environments": ["production"], "amount_lt": "1000"}, reason_code="POLICY_ALLOW_PAYMENTS",
    )

    # 5) Protected execution
    result = client.execute(
        creds, "payments.charge", "tool:payments.charge", params={"amount": "42.00", "invoice": "INV-1001"},
        amount="42.00", currency="USD", purpose="invoice", environment="production",
    )
    assert result.allowed, f"expected ALLOW, got {result.status_code} {result.data}"
    receipt = result.receipt
    print(f"execution    ALLOW via {result.decision['policy_version']}  tool status {result.result['status']}")

    # 6) Receipt verification (stateless, public)
    public = client.verify_receipt(receipt)
    in_tenant = client.verify_receipt_in_tenant(receipt["receipt_id"])
    assert public["valid"] and in_tenant["valid"], (public, in_tenant)
    print(f"receipt      {receipt['receipt_id']}  outcome {receipt['outcome']}  verified (public + ledger)")

    # 7) Evidence ledger
    chain = client.verify_evidence()
    assert chain["valid"], chain
    print(f"evidence     chain valid, {chain['records']} records, head {chain['head'][:16]}…")

    # 8) Revoke, 9) confirm denial
    client.revoke_agent(reg.agent_id, reason="quickstart complete")
    denied = client.execute(
        creds, "payments.charge", "tool:payments.charge", params={"amount": "1.00"},
        amount="1.00", currency="USD", environment="production",
    )
    assert denied.status_code == 403, f"expected denial after revoke, got {denied.status_code}"
    print(f"revocation   agent revoked → next call {denied.status_code} {denied.decision.get('reason_codes')}")
    client.close()
    return {"agent_id": reg.agent_id, "receipt_id": receipt["receipt_id"], "chain_records": chain["records"]}


if __name__ == "__main__":
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
    out = run(url)
    print("quickstart OK:", out)
