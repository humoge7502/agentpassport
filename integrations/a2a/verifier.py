"""A2A-style remote agent verification adapter.

Verifies issuer-signed capability/identity credentials from remote agents against
federated trust anchors already registered in the local organisation.

This adapter operates over standard HTTP JSON (A2A AgentCard / signed credential
verification) and does not claim full A2A protocol specification conformance
beyond the documented endpoints below. It records provenance as
``independently_verified`` evidence in the verifying organisation when accepted.
"""

from __future__ import annotations

from typing import Any

from agentpassport_sdk import AgentPassportClient


class A2AVerifier:
    """Verify remote agent credentials against local federation trust policies."""

    def __init__(self, client: AgentPassportClient) -> None:
        self.client = client

    def trust_external_issuer(
        self,
        *,
        issuer_id: str,
        name: str,
        issuer_public_key: str,
        purpose: str = "agent_identity",
        issuer_org_id: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "issuer_id": issuer_id,
            "name": name,
            "issuer_public_key": issuer_public_key,
            "purpose": purpose,
            "config": config or {},
        }
        if issuer_org_id:
            body["issuer_org_id"] = issuer_org_id
        return self.client._call("POST", "/api/v1/federation/trust", body)[1]

    def verify_remote_credential(
        self, token: str, *, purpose: str = "agent_identity"
    ) -> dict[str, Any]:
        """Verify a remote agent's issuer-signed credential.

        Unknown issuers are rejected (ISSUER_NOT_TRUSTED), never scored.
        Accepted credentials are recorded as independently_verified evidence.
        """
        return self.client._call(
            "POST",
            "/api/v1/federation/verify-credential",
            {"token": token, "purpose": purpose},
        )[1]

    def list_trust(self) -> dict[str, Any]:
        return self.client._call("GET", "/api/v1/federation")[1]

    def revoke_trust(self, trust_id: str) -> dict[str, Any]:
        return self.client._call("POST", f"/api/v1/federation/trust/{trust_id}/revoke")[1]
