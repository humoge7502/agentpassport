# Commercial & Acquisition Readiness Pack

This pack prepares the commercial foundation without fabricating customers, revenue, legal
claims, or certifications. No agreements have been signed and no external communication has
been sent.

## Ideal customer profile (ICP)
- Mid-to-large enterprises deploying autonomous AI agents that call internal/external tools
  (MCP servers, payment APIs, CRM, internal database APIs).
- Primary buyers: CISO, Head of AI Platform / Security Architecture, VP Engineering.

## Buyer personas
- **CISO / Security**: wants runtime enforcement, audit evidence, revocable authority.
- **AI Platform Lead**: wants fast developer onboarding, SDKs, framework adapters.
- **Compliance / Auditor**: wants tamper-evident evidence, retention controls, exports.

## Strongest initial use cases
1. Protecting MCP tools with capability-scoped disclosure and mediated execution.
2. Controlling agents accessing enterprise APIs via signed capabilities + deny-overrides policy.
3. Restricting agent-to-agent delegation with strict attenuation and cascade revocation.
4. Verifying agent identity across services and organizations (federation trust).
5. Producing signed, hash-chained evidence for security investigations.

## Discovery questions
- Which autonomous agents call high-risk tools today, and who can revoke them immediately?
- How do you prove what an agent was authorized to do vs what it actually did?
- What happens when an agent's model/prompt/config changes—does trust silently persist?
- Do you need cross-org delegation, and how do you decide which external issuers to trust?

## Design partner programme / pilot proposal template
- Scope: 1 use case, 5–25 agents, 30-day pilot, local/Docker deployment, weekly review.
- Success criteria: % protected executions mediated, zero unauthorized tool access,
  evidence verification pass rate, revocation time < 1 min.
- Pricing proposal template: Community (free) → Developer ($49/mo) → Startup ($199/mo) →
  Business ($999/mo) → Enterprise (custom contract). See `src/agentpassport/billing.py`.

## Demo scenarios
1. Onboard agent → cap → policy → execute signed tool → verify receipt & ledger → revoke → denied.
2. Policy simulator denying vs allowing without executing.
3. Trust epoch reopened after model change and requiring reverification.
4. MCP proxy filtering tools/list and blocking a denied tool call.

## Security questionnaire (pre-answer template, truthful)
- Encryption: Ed25519 signatures; AES-256-GCM at rest for platform-managed issuer keys.
- Tenant isolation: enforced by `org_id` on all queries; tested.
- Independent audit: **not yet performed**; architecture and threat model prepared.
- SSO/SCIM: **not implemented** in v0.1.0 (roadmap).
- Data residency: self-hosted/Docker deployment supported.

## Customer validation tracker (template, empty — no fabricated traction)
| Prospect | Segment | Discovery date | Status | Next step | Notes |
|----------|---------|----------------|--------|-----------|-------|
| (none)   | —       | —              | —      | —         | —     |

## IP & acquisition readiness checklist
- [x] SBOM/dependency inventory (`pyproject.toml`, `uv.lock`, `sdk/typescript/package.json`)
- [x] Architecture documentation (`docs/ARCHITECTURE.md`)
- [x] Threat model (`docs/THREAT_MODEL.md`)
- [x] Security controls summary (`docs/SECURITY.md`)
- [x] Release history (`docs/CHANGELOG.md`, Git log)
- [x] Versioned public API (`/api/v1`, `/v1/gateway`, OpenAPI)
- [ ] Third-party license inventory file (see `docs/LICENSE_INVENTORY.md`)
- [ ] Patent/trademark: **not filed/registered**; no claim made
- [ ] Legal review of licensing: not performed

## Enterprise deployment guide
See `docs/DEPLOYMENT.md` (Docker/Compose/K8s, env validation, backups, TLS proxy, key mgmt).
