# Roadmap

## Delivered in v0.1.0
- Ed25519 agent identity, lifecycle, rotation, revocation, challenge-response
- Signed attenuable capabilities + delegation chains + cascade revocation
- Versioned deny-overrides policy engine + simulator + approvals
- Fail-closed runtime gateway + replay/rate/quota/SSRF protections + signed receipts
- Hash-chained signed evidence ledger with provenance classes
- 10-dimension trust engine + epochs + calibration
- Federation trust verification + revocation
- RBAC + multi-tenant console API + audit log
- Billing plans, quotas, metering, draft invoices (payment provider disabled)
- Python SDK, TypeScript SDK, MCP stdio proxy, A2A verifier, framework adapters
- Static website (15 pages) + dependency-free console SPA
- AgentTrustBench (16 attack scenarios + positive control)
- Docker, Compose, Kubernetes manifests, CI workflow

## Planned / not yet implemented
- Postgres + Redis backend for horizontal gateway scaling
- Live OIDC/SAML SSO and SCIM provisioning
- MFA (TOTP/WebAuthn)
- Live payment provider integration (requires merchant credentials)
- Managed KMS adapter for platform keys
- Full A2A specification conformance certification
- Independent third-party penetration test and SOC 2 / ISO 27001 audit
- Organization deletion + fine-grained evidence retention worker
- Trust materialized views / async recomputation for large histories
