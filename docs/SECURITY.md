# Security Policy & Programme

## Reporting a vulnerability (responsible disclosure)

- Do **not** open public GitHub issues for security vulnerabilities.
- Report privately to the maintainers via the repository's security contact / private
  disclosure channel described in the repository settings.
- Include: affected component, reproduction steps, impact, and any mitigation you identified.
- We aim to acknowledge within 72 hours and provide a remediation timeline after triage.

## Vulnerability severity framework

| Severity | Definition | Target remediation |
|----------|------------|-------------------|
| Critical | Unauthenticated RCE, key extraction, cross-tenant write/leak, gateway bypass allowing arbitrary tool execution | 72 hours |
| High | Privilege escalation, capability scope expansion, signature/replay bypass, approval bypass | 7 days |
| Medium | Information disclosure within tenant, DoS of a single tenant, audit gap | 30 days |
| Low | Hardening, minor misconfig, documentation mismatch | 90 days |

## Implemented security controls (verified in tests)

- **Cryptography**: Ed25519 via `cryptography` (OpenSSL); AES-256-GCM for at-rest key
  encryption; scrypt for passwords. No custom cryptographic primitives.
- **Request authentication**: domain-separated canonical JSON signatures over 13 fields; ±300 s
  timestamp skew; single-use nonces (DB unique constraint); short-lived challenge-response tokens.
- **Authorization**: capability tokens with strict attenuation (actions/resources/constraints/
  expiry/depth), full parent-chain verification, subject-agent binding, deny-overrides policy,
  fail-closed `UNKNOWN`.
- **Gateway**: replay protection, sliding-window rate limit, quota enforcement, approval binding
  (request hash + single-use + TTL), SSRF protections on HTTP tools (HTTPS only, allowlist,
  public-IP check, no redirects, bounded response size).
- **Tenant isolation**: every console and gateway query is scoped by `org_id`; cross-tenant
  access returns 404; tested in `tests/test_rbac_tenant.py` and `benchmark/`.
- **RBAC**: roles OWNER/ADMIN/SECURITY_ENGINEER/ANALYST/AUDITOR/VIEWER enforced server-side;
  last-OWNER lockout protection.
- **Evidence**: append-only hash chain with per-record signatures; tamper detection verified.
- **Input validation**: Pydantic models on every endpoint; floats rejected in signed payloads.
- **Production config validation**: refuses to start in production with default master key or
  short master key (`config.py`).
- **Secret scanning**: `scripts/check_secrets.py` runs in CI; `.gitignore` excludes `.env`,
  databases, caches.

## Honest limitations

- **Not independently audited or penetration-tested.** No SOC 2 / ISO 27001 certification is
  claimed. This document describes first-party controls only.
- OIDC SSO (configure/callback + local mock IdP flow), SCIM 2.0 user provisioning, and TOTP MFA
  are implemented (`/api/v1/org/oidc`, `/api/v1/auth/oidc/callback`, `/api/v1/scim/v2/Users`,
  `/api/v1/auth/mfa/*`); live external IdP integration requires the customer's IdP credentials
  and metadata and is not exercised against a real third-party IdP in this repository.
- Rate limiting is per-agent in SQLite; multi-node distributed limiting requires Redis.
- Agent private keys generated server-side are returned once; transport security (TLS) is
  assumed to be provided by the deployment proxy.
- No blockchain or token is used; none is required for the documented trust model.
