# Threat Model

Scope: AgentPassport Python platform (`src/agentpassport`), gateway, console API, SDKs,
MCP/A2A/framework integrations. First-party threat model; see `docs/SECURITY.md` for honest
limitations.

| Threat | Actor / capability | Mitigation | Test evidence |
|--------|-------------------|------------|---------------|
| Malicious agent | Holds valid key, tries out-of-scope actions | Capability checks + policy deny + constraints | `tests/test_capabilities.py`, `test_policies.py` |
| Compromised agent | Valid key stolen, tries replay/escalation | Nonce replay protection, rate limit, anomaly evidence, revoke | `test_gateway_protections.py`, bench 3/10 |
| Malicious owner | Registers agent with wide claims | Issuer root caps, explicit deny, audit | `test_policies.py`, `test_rbac_tenant.py` |
| Compromised identity authority | External issuer key stolen | Org must explicitly trust issuer + key match; revocation | `test_billing_federation.py` |
| Key theft | Agent private key leaked | Key rotation, revocation, short-lived challenge tokens | `test_identity.py` |
| Credential replay | Re-sends captured request | Single-use nonces + timestamp skew window | bench 3, `test_gateway_protections.py` |
| Token substitution | Alters signed fields | Signature over canonical payload; any change invalidates | `test_gateway_protections.py` |
| Delegation abuse | Child scope/expiry/depth widening | Strict subset checks + parent chain + cascade revoke | `test_capabilities.py`, bench 4/5 |
| Privilege escalation | Same-org uses another agent's `capability_id` | Subject-binding check in gateway | bench 8/9 (regression fixed) |
| Prompt injection | Agent instructed to call forbidden tool | Gateway enforces capability/policy independent of prompt | `test_policies.py` |
| Tool poisoning | Malicious HTTP tool target (SSRF) | HTTPS-only, allowlist, public-IP check, no redirects, size cap | bench 16, `test_tools` |
| Evidence poisoning | Agent self-reports success | Provenance classes weight agent_reported 0.2; verify_chain catches DB tamper | bench 6/7, `test_evidence_trust.py` |
| Reputation laundering | Model/config change to reset trust | Trust epoch opens, requires reverification; deny still wins | bench 7/11/15, `test_identity.py` |
| Sybil attacks | Many agents share a capability | Capabilities bound to subject agent; per-agent rate limit | bench 8 |
| Collusion | Agents pool credentials/capabilities | No cross-agent capability use without signed delegation | bench 9 |
| Cross-tenant attacks | Tenant B reads/mutates tenant A | Every query scoped by org_id; 404 on foreign ids | `test_rbac_tenant.py`, bench 13 |
| Supply-chain compromise | Malicious dependency | Minimal deps, lockfile (`uv.lock`), secret scan in CI | CI workflow |
| Insider threat | Insider reads keys | Keys encrypted at rest, private keys not returned after creation, audit log | `keys.py`, `test_rbac_tenant.py` |
| Denial of service | Flood gateway | Per-agent sliding-window rate limit, request body/size caps, SSRF timeouts | `test_gateway_protections.py` |
| Gateway bypass | Calls tool directly | No direct execution endpoint; only gateway mediates tools | bench 12 |
| Policy misconfiguration | Conflicting rules | Deny-overrides, default fail-closed UNKNOWN, policy simulator | `test_policies.py`, bench 14 |
| Approval bypass | Reuse/alter approved request | Approval bound to request hash, single-use, TTL, agent match | `test_gateway_protections.py` |
