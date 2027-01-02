# Roadmap

## Delivered in v0.1.0
- Ed25519 agent identity, lifecycle, rotation, revocation, challenge-response
- Signed attenuable capabilities + delegation chains + cascade revocation
- Versioned deny-overrides policy engine + simulator + approvals
- Fail-closed runtime gateway + replay/rate/quota/SSRF protections + signed receipts
- Hash-chained signed evidence ledger with provenance classes
- 10-dimension trust engine + epochs + calibration (Brier, ECE, Wilson 95% CI, FAR/FRR, drift)
- Federation trust verification + revocation
- RBAC + multi-tenant console API + audit log
- Enterprise: OIDC SSO config/callback, SCIM 2.0 provisioning, TOTP MFA, org deletion, retention sweep
- KMS provider abstraction (`kms.py`; external adapter interface; local AES-256-GCM default)
- Billing plans, quotas, metering, draft invoices (payment provider disabled)
- Python SDK, TypeScript SDK, MCP stdio proxy, A2A verifier, framework adapters
- Static website (15 pages) + dependency-free console SPA
- AgentTrustBench (16 attack scenarios + positive control)
- Docker, Compose, Kubernetes manifests, 6 GitHub Actions workflows + Dependabot/templates

## Planned / not yet implemented
- Live external IdP integration test against a customer's real OIDC/SAML provider
- Production KMS adapter implementation (AWS/GCP/Azure SDK)
- Live payment provider integration (requires merchant credentials)
- Full A2A specification conformance certification
- Independent third-party penetration test and SOC 2 / ISO 27001 audit
- Trust materialized views / async recomputation for large histories
- PostgreSQL adapter (`db_postgres.py`) is implemented behind `AGENTPASSPORT_DB=postgresql://...`
  + `pip install psycopg[binary]`; requires a live PostgreSQL instance for integration tests.
