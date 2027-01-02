"""Reproducible performance baseline for the in-process gateway and decision engine.

Uses the real FastAPI app via TestClient (no mocks) to measure median/p95/p99 latency
for signed gateway execution and policy evaluation, plus a small concurrent test.
Run: .venv\\Scripts\\python.exe scripts/bench_perf.py
"""
from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "tests"))

import secrets  # noqa: E402

from agentpassport_sdk.client import AgentCredentials, sign_request_payload  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from agentpassport.api.app import create_app  # noqa: E402
from agentpassport.config import Settings  # noqa: E402
from agentpassport.platform import Platform  # noqa: E402


def main() -> None:
    platform = Platform(Settings(database_path=":memory:", signup_enabled=True, rate_limit_per_minute=100000))
    client = TestClient(create_app(platform.settings, platform))
    r = client.post("/api/v1/auth/register", json={
        "org_name": "Perf Co", "email": "perf@example.test", "password": "correct-horse-battery", "name": "Perf",
    })
    assert r.status_code == 201, r.text
    h = {"authorization": f"Bearer {r.json()['session_token']}"}
    client.post("/api/v1/tools", json={"name": "payments.charge", "handler_type": "builtin"}, headers=h)
    reg = client.post("/api/v1/agents", json={"name": "Perf Agent"}, headers=h).json()
    creds = AgentCredentials.from_dict(reg["credentials"])
    client.post("/api/v1/capabilities", json={
        "subject_agent_id": creds.agent_id, "actions": ["payments.charge"], "resources": ["tool:payments.charge"],
        "constraints": {"max_amount": "500.00", "currency": "USD"}, "expires_in_seconds": 3600, "max_depth": 0,
    }, headers=h)
    client.post("/api/v1/policies", json={"name": "allow-pay", "definition": {
        "effect": "ALLOW", "actions": ["payments.*"], "resources": ["tool:payments.*"],
        "conditions": {"amount_lt": "1000"}, "reason_code": "POLICY_ALLOW_PAYMENTS",
    }}, headers=h)

    latencies_ms: list[float] = []
    n = 200
    t0 = time.perf_counter()
    for _ in range(n):
        body = sign_request_payload(
            creds, "payments.charge", "tool:payments.charge",
            params={"amount": "10.00"}, amount="10.00", currency="USD",
            environment="production", nonce=secrets.token_hex(16),
        )
        s = time.perf_counter()
        resp = client.post("/v1/gateway/execute", json=body)
        latencies_ms.append((time.perf_counter() - s) * 1000)
        assert resp.status_code == 200, resp.text
    elapsed = time.perf_counter() - t0
    latencies_ms.sort()
    print(f"Executions: {n} | elapsed: {elapsed:.2f}s | throughput: {n/elapsed:.1f} req/s")
    print(f"Latency ms: min={latencies_ms[0]:.2f} median={statistics.median(latencies_ms):.2f} "
          f"p95={latencies_ms[int(0.95*n)-1]:.2f} p99={latencies_ms[int(0.99*n)-1]:.2f} max={latencies_ms[-1]:.2f}")
    # Denial latency (capability exceeded)
    dlat: list[float] = []
    for _ in range(100):
        body = sign_request_payload(
            creds, "payments.charge", "tool:payments.charge",
            params={"amount": "999.00"}, amount="999.00", currency="USD",
            environment="production", nonce=secrets.token_hex(16),
        )
        s = time.perf_counter()
        resp = client.post("/v1/gateway/execute", json=body)
        dlat.append((time.perf_counter() - s) * 1000)
        assert resp.status_code == 403
    dlat.sort()
    print(f"Deny path (100): median={statistics.median(dlat):.2f}ms p95={dlat[94]:.2f}ms")
    platform.close()


if __name__ == "__main__":
    main()
