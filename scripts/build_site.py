"""Build the static AgentPassport website from shared layout + page content.

Usage: uv run python scripts/build_site.py
Output: web/site/*.html
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "web" / "site"

NAV = [
    ("Product", "/product"), ("Platform", "/platform"), ("Security", "/security"),
    ("Integrations", "/integrations"), ("Pricing", "/pricing"), ("Docs", "/docs"),
]

FOOTER = """
<footer class="site"><div class="container">
  <div class="cols">
    <div>
      <div class="logo"><span class="logo-mark">A</span> AgentPassport</div>
      <p style="margin-top:12px;max-width:320px">Identity, authorization, runtime enforcement, evidence and trust infrastructure for autonomous AI agents.</p>
    </div>
    <div><h4>Product</h4><a href="/product">Product overview</a><a href="/platform">Architecture</a><a href="/security">Security</a><a href="/integrations">Integrations</a><a href="/pricing">Pricing</a></div>
    <div><h4>Developers</h4><a href="/docs">Documentation</a><a href="/docs#quickstart">Quickstart</a><a href="/docs#gateway">Gateway protocol</a><a href="/docs">API reference</a><a href="/research">Research</a></div>
    <div><h4>Company</h4><a href="/about">About</a><a href="/enterprise">Enterprise</a><a href="/trust">Trust &amp; transparency</a><a href="/contact">Contact</a><a href="/privacy">Privacy</a><a href="/terms">Terms</a></div>
  </div>
  <div class="legal"><span>© 2027 AgentPassport. Open-core; see LICENSE in the repository.</span><span>No customer logos, testimonials or certifications are shown because none exist yet.</span></div>
</div></footer>
"""


def layout(title: str, description: str, body: str, active: str = "") -> str:
    nav = "".join(
        f'<a href="{href}" class="{"active" if label == active else ""}">{label}</a>' for label, href in NAV
    )
    full_title = title if "AgentPassport" in title else f"{title} — AgentPassport"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{full_title}</title>
<meta name="description" content="{description}">
<meta property="og:title" content="{full_title}">
<meta property="og:description" content="{description}">
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/site.css">
</head>
<body>
<header class="site"><div class="container">
  <a class="logo" href="/"><span class="logo-mark">A</span> AgentPassport</a>
  <nav class="site">{nav}</nav>
  <div class="header-cta"><a class="btn sm" href="/app">Open console</a><a class="btn primary sm" href="/docs#quickstart">Get started</a></div>
</div></header>
{body}
{FOOTER}
</body></html>"""


PIPELINE = """
<div class="diagram"><div class="flow">
  <div class="node"><b>1. Agent request</b>Ed25519-signed, nonce + timestamp</div><div class="arrow">→</div>
  <div class="node"><b>2. Identity</b>key, status, challenge/session</div><div class="arrow">→</div>
  <div class="node"><b>3. Authority</b>capability chain, attenuation</div><div class="arrow">→</div>
  <div class="node"><b>4. Policy</b>versioned, deny-overrides</div><div class="arrow">→</div>
  <div class="node"><b>5. Trust</b>10 dimensions, evidence-weighted</div><div class="arrow">→</div>
  <div class="node"><b>6. Risk</b>signals, escalate only</div><div class="arrow">→</div>
  <div class="node ok"><b>Decision</b>ALLOW / DENY / APPROVAL / REVERIFY / UNKNOWN</div><div class="arrow">→</div>
  <div class="node"><b>7. Tool</b>mediated execution</div><div class="arrow">→</div>
  <div class="node ok"><b>8. Receipt + evidence</b>signed, hash-chained</div>
</div></div>"""


INDEX = f"""
<section class="hero"><div class="container"><div class="hero-grid">
  <div>
    <span class="eyebrow">Agent Trust &amp; Authorization Infrastructure</span>
    <h1>Identity is not enough for autonomous agents. Authority is.</h1>
    <p class="lead">AgentPassport gives every AI agent a cryptographic identity, a narrowly scoped and delegable capability, a fail-closed enforcement gateway and a verifying evidence trail — so you can prove who acted, under what authority, and what happened.</p>
    <div class="actions"><a class="btn primary big" href="/docs#quickstart">Start building</a><a class="btn big" href="/app">Open the console</a></div>
    <p class="footnote">Runs locally in minutes: Python platform, FastAPI, SQLite, Ed25519. No paid services required.</p>
  </div>
  <div class="terminal"><div class="terminal-bar"><i></i><i></i><i></i><span>agentpassport · gateway</span></div>
<pre><code>POST /v1/gateway/execute
{{ "agent_id": "agt_7f3k…", "action": "payments.charge",
  "resource": "tool:payments.charge", "amount": "42.00",
  "currency": "USD", "purpose": "invoice", "environment": "production",
  "nonce": "9c1e…", "signature": "ed25519:…" }}

→ 200 ALLOW  [POLICY_ALLOW_PAYMENTS]
  receipt: rcp_…  outcome: succeeded  result_hash: 5be2…
  evidence: execution.completed (tool_confirmed) #47</code></pre></div>
</div></div></section>

<section><div class="container">
  <div class="kicker">Why identity alone fails</div>
  <h2>An agent with a credential is a shared secret with a to-do list.</h2>
  <p class="narrow">API keys, service accounts and OAuth tokens were designed for deterministic software. Autonomous agents plan, delegate, call tools and change behaviour with every model update. A credential tells you <em>who</em> is calling — not what they may do, on whose authority, for how long, or what they actually did.</p>
  <div class="grid-3" style="margin-top:28px">
    <div class="feature"><div class="num">01</div><h3>Credentials are all-or-nothing</h3><p>An API key cannot express “this agent may charge up to $500, only in production, only for invoices, and not after a model change”. AgentPassport capabilities can.</p></div>
    <div class="feature"><div class="num">02</div><h3>Delegation is unbounded</h3><p>Agents hand work to other agents. Without signed, attenuating delegation tokens there is no way to prevent scope expansion or prove who authorised whom.</p></div>
    <div class="feature"><div class="num">03</div><h3>There is no evidence</h3><p>Logs are mutable text. When an agent does something unexpected you need signed execution receipts and a hash-chained ledger that detects tampering.</p></div>
    <div class="feature"><div class="num">04</div><h3>Trust is opaque</h3><p>A single reputation score hides what it is based on. AgentPassport separates ten dimensions, weights them by evidence class and shows the provenance behind every value.</p></div>
    <div class="feature"><div class="num">05</div><h3>Behaviour drifts silently</h3><p>Models, prompts, tools and keys change. Trust epochs reopen after material changes and require explicit reverification — no silent trust transfer.</p></div>
    <div class="feature"><div class="num">06</div><h3>Failures fail open</h3><p>When the policy service is unreachable, a naive gateway allows the call. AgentPassport is fail-closed by default: UNKNOWN never silently becomes ALLOW.</p></div>
  </div>
</div></section>

<section class="alt"><div class="container">
  <div class="kicker">Runtime enforcement</div>
  <h2>One gateway in front of every protected action.</h2>
  <p class="narrow">The gateway authenticates the agent, validates its delegation chain, evaluates organisation policy and contextual trust, escalates to human approval when required, mediates the tool call, and writes a signed receipt into an append-only evidence ledger.</p>
  {PIPELINE}
  <div class="pill-row"><span class="pill">Ed25519 request signing</span><span class="pill">Nonce replay protection</span><span class="pill">Rate limits &amp; quotas</span><span class="pill">Explicit deny overrides</span><span class="pill">Human approval queue</span><span class="pill">Short-lived agent sessions</span><span class="pill">SSRF-safe tool mediation</span><span class="pill">Verifiable receipts</span></div>
</div></section>

<section><div class="container">
  <div class="kicker">What is different</div>
  <h2>Built around authority, evidence and time — not a directory listing.</h2>
  <div class="grid-2" style="margin-top:26px">
    <div class="feature"><h3>Capability attenuation you can prove</h3><p>Delegated capabilities can only narrow scope: actions, resources, amount caps, purposes, environments, expiry and delegation depth are checked cryptographically at every hop. Revoking a parent cascades.</p></div>
    <div class="feature"><h3>Trust that explains itself</h3><p>Ten dimensions with meaning, methodology, evidence references, confidence and time decay. Capability-conditioned: payments reliability is measured for payments. Calibration (Brier score, ECE) is computed from real observed outcomes.</p></div>
    <div class="feature"><h3>Evidence classes, not just signatures</h3><p>A valid signature proves provenance, never truth. Records are classified agent-reported, platform-observed, tool-confirmed or independently verified, and weighted accordingly.</p></div>
    <div class="feature"><h3>Federation with explicit anchors</h3><p>Organisations decide which external issuers to trust and for what purpose. Unknown issuers are rejected outright; they never influence a security decision.</p></div>
  </div>
</div></section>

<section class="alt"><div class="container">
  <div class="kicker">Who it is for</div>
  <h2>Teams putting autonomous agents in front of real systems.</h2>
  <div class="grid-4" style="margin-top:24px">
    <div class="feature"><h3>Platform teams</h3><p>Protecting internal APIs and MCP tools that agents now call.</p></div>
    <div class="feature"><h3>Security teams</h3><p>Enforcing least authority, revoking instantly, proving what happened.</p></div>
    <div class="feature"><h3>AI engineers</h3><p>Adopting with a Python or TypeScript SDK — five calls to first protected execution.</p></div>
    <div class="feature"><h3>Enterprises</h3><p>Multi-tenant control, RBAC, audit trails and evidence exports for review.</p></div>
  </div>
  <div class="actions" style="margin-top:26px"><a class="btn primary" href="/docs#quickstart">Read the quickstart</a><a class="btn" href="/enterprise">Evaluate for enterprise</a></div>
</div></section>
"""

PRODUCT = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Product</span>
  <h1>Agent identity, capability authorization and runtime enforcement.</h1>
  <p class="lead">Five capabilities that work together. Each one is implemented in this repository and covered by tests; none is a mock-up.</p>
</div></section>
<section><div class="container">
  <div class="steps">
    <div class="step"><div class="n"></div><div><h3>Cryptographic identity</h3><p>Ed25519 keypairs, signed identity documents from your organisation's issuer, key rotation, suspension, revocation, archival, challenge-response authentication and exportable identity bundles. Lifecycle: PENDING → ACTIVE → SUSPENDED → REVOKED → ARCHIVED.</p></div></div>
    <div class="step"><div class="n"></div><div><h3>Capabilities and delegated authority</h3><p>Signed capability tokens bound to actions, resources, amount limits, currency, purposes, environments, expiry, approval requirements and delegation depth. Delegation must attenuate; scope expansion and constraint weakening are rejected cryptographically. Revocation cascades to all descendants.</p></div></div>
    <div class="step"><div class="n"></div><div><h3>Versioned policy with explanations</h3><p>Deny-overrides resolution across ALLOW, DENY, HUMAN_APPROVAL and REVERIFY; unmatched requests default to UNKNOWN which the gateway fails closed. Every decision includes reason codes, applicable policy versions, authority chain, trust snapshot, risk signals and a written explanation. The simulator evaluates without executing.</p></div></div>
    <div class="step"><div class="n"></div><div><h3>Runtime enforcement gateway</h3><p>Signed agent requests with nonce replay protection and timestamp skew limits, rate limiting, plan quotas, tool mediation with SSRF-safe HTTP handlers, human approval queue with single-use approvals bound to the exact request, and signed execution receipts.</p></div></div>
    <div class="step"><div class="n"></div><div><h3>Evidence ledger and trust epochs</h3><p>Per-organisation hash-chained, signed, append-only evidence with four provenance classes; tamper detection; JSON export. Trust epochs reopen on material changes (model, prompt, config, tools, owner, keys, delegation chain) and require explicit reverification with recorded continuity.</p></div></div>
  </div>
</div></section>
<section class="alt"><div class="container">
  <h2>What AgentPassport deliberately is not</h2>
  <div class="grid-3" style="margin-top:20px">
    <div class="feature"><h3>Not a directory</h3><p>Registering agents is the entry point, not the product. Value is in enforcement and evidence.</p></div>
    <div class="feature"><h3>Not a token or blockchain</h3><p>No cryptocurrency, no token, no chain. Signed credentials and a hash chain solve the problem without them.</p></div>
    <div class="feature"><h3>Not a black-box score</h3><p>No single opaque reputation number decides anything. Policy denies always win over trust.</p></div>
  </div>
</div></section>
"""

PLATFORM = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Architecture</span>
  <h1>Modular monolith today, clear boundaries for tomorrow.</h1>
  <p class="lead">A Python platform (FastAPI + SQLite) with explicit service boundaries: identity, authorization, trust, evidence, federation, gateway, control plane and billing. One process, one database file, zero external dependencies to run.</p>
</div></section>
<section><div class="container">
  <h2>Trust boundaries</h2>
  <div class="grid-3" style="margin-top:20px">
    <div class="feature"><h3>Control plane</h3><p>Authenticated humans and API keys manage agents, policies, approvals and settings. Role-based access (OWNER, ADMIN, SECURITY_ENGINEER, ANALYST, AUDITOR, VIEWER) is enforced server-side, scoped by organisation on every query.</p></div>
    <div class="feature"><h3>Runtime data plane</h3><p>Agents authenticate with Ed25519 signatures over canonical JSON. The gateway verifies identity, capability chain, policy, trust and risk before any tool executes. Fail closed.</p></div>
    <div class="feature"><h3>Evidence plane</h3><p>Every material event is appended to a per-organisation hash chain signed by the platform evidence key. Receipts are signed by the gateway key and publicly verifiable.</p></div>
  </div>
  <h2 style="margin-top:48px">Core services</h2>
  <table class="pricing" style="margin-top:16px">
    <thead><tr><th>Service</th><th>Responsibility</th><th>Data owned</th></tr></thead>
    <tbody>
      <tr><td><code>identity</code></td><td>Agent registration, keys, lifecycle, rotation, revocation, challenge-response</td><td>agents, agent_keys, issuers, agent_events</td></tr>
      <tr><td><code>authz.capabilities</code></td><td>Capability tokens: issue, delegate, verify chains, attenuate, revoke</td><td>capabilities</td></tr>
      <tr><td><code>authz.policy</code> + <code>engine</code></td><td>Versioned policies, conditions, deny-overrides decision engine, explanations</td><td>policy_sets, policy_versions, decisions</td></tr>
      <tr><td><code>trust</code></td><td>10-dimensional capability-conditioned trust, epochs, calibration</td><td>trust_scores, trust_events, trust_epochs, trust_predictions</td></tr>
      <tr><td><code>gateway</code></td><td>Enforcement pipeline, approvals, receipts, replay/rate controls</td><td>approvals, receipts, nonces, agent_sessions</td></tr>
      <tr><td><code>evidence</code></td><td>Append-only hash-chained ledger, verification, export</td><td>evidence_records</td></tr>
      <tr><td><code>federation</code></td><td>External issuers, org trust policies, credential verification</td><td>federated_trust</td></tr>
      <tr><td><code>control</code></td><td>Organisations, users, sessions, API keys, RBAC, audit log</td><td>orgs, users, memberships, sessions, api_keys, audit_log</td></tr>
      <tr><td><code>billing</code></td><td>Plans, quotas, metering, subscriptions, draft invoices</td><td>subscriptions, usage_records, invoices</td></tr>
    </tbody>
  </table>
  <h2 style="margin-top:48px">Request lifecycle</h2>
  """ + PIPELINE + """
  <p style="margin-top:18px" class="narrow">Architecture decisions are recorded in <code>docs/adr/</code>. The database is SQLite for v1 — single file, WAL mode, foreign keys on, per-tenant <code>org_id</code> on every tenant-owned table. PostgreSQL is a planned adapter behind the same repository layer; it is not implemented.</p>
</div></section>
"""

SECURITY = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Security</span>
  <h1>Security is the product.</h1>
  <p class="lead">What is implemented, what is verified by tests, and what remains an honest limitation — stated plainly.</p>
</div></section>
<section><div class="container">
  <div class="grid-2">
    <div>
      <h2>Implemented controls</h2>
      <ul class="checks">
        <li>Ed25519 signatures for agent requests, identity documents, capability tokens, receipts and evidence records</li>
        <li>Canonical JSON signed payloads; floats rejected to prevent cross-language ambiguity</li>
        <li>Nonce replay cache and request timestamp skew limits</li>
        <li>Challenge–response authentication with single-use challenges and short-lived agent tokens</li>
        <li>Capability attenuation enforcement across delegation chains; cascading revocation</li>
        <li>Deny-overrides policy resolution; UNKNOWN fails closed at the gateway</li>
        <li>Per-agent rate limits and per-plan quotas (agents, members, policies, monthly executions)</li>
        <li>Tenant isolation on every query; cross-tenant access verified by tests</li>
        <li>Role-based access control with last-OWNER protection</li>
        <li>API keys stored as SHA-256 hashes; session tokens hashed; passwords scrypt-hashed</li>
        <li>Platform-managed issuer keys encrypted at rest with AES-256-GCM (master key from environment)</li>
        <li>SSRF protection on HTTP tools: HTTPS only, host allowlist, private/loopback/link-local IP blocking, no redirects, response size cap</li>
        <li>Hash-chained evidence with payload-hash and signature verification; tamper detection tested</li>
        <li>Security audit log per organisation; evidence export</li>
      </ul>
    </div>
    <div>
      <h2>Honest limitations</h2>
      <ul class="checks">
        <li>No independent penetration test has been performed</li>
        <li>No SOC 2, ISO 27001 or other certification exists</li>
        <li>SQLite is single-node; no HA or horizontal scaling yet</li>
        <li>No built-in SSO/SAML/SCIM yet — OIDC federation is a roadmap item</li>
        <li>Tool credential brokering is not implemented; HTTP tools forward execution context headers only</li>
        <li>Trust model parameters are documented defaults, not calibrated against production traffic</li>
        <li>Platform-held issuer keys are encrypted at rest but not in an HSM/KMS — bring-your-own issuer keys is supported via external issuers</li>
      </ul>
      <div class="callout" style="margin-top:18px">Found a vulnerability? Please follow the responsible disclosure process in <code>SECURITY.md</code> in the repository.</div>
    </div>
  </div>
</div></section>
"""

INTEGRATIONS = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Integrations</span>
  <h1>Bring your agent framework. Keep your tools protected.</h1>
  <p class="lead">Every integration in this repository is implemented against the real gateway and covered by tests. Anything not listed is not claimed.</p>
</div></section>
<section><div class="container">
  <div class="grid-3">
    <div class="feature"><h3>Python SDK</h3><p><code>agentpassport_sdk</code> — console operations, agent request signing, delegation, receipt verification. Tested against a live gateway.</p></div>
    <div class="feature"><h3>TypeScript SDK</h3><p>Zero-dependency Node SDK using <code>node:crypto</code> Ed25519 and <code>fetch</code>; same signed-request format. Tested with <code>node --test</code> against the live server.</p></div>
    <div class="feature"><h3>MCP tool proxy</h3><p>A stdio MCP server that mediates every <code>tools/call</code> through the gateway: tools/list is filtered to capabilities, calls execute with receipts, denials return structured errors.</p></div>
    <div class="feature"><h3>Standard HTTP APIs</h3><p>Any language can sign requests with Ed25519 over the documented canonical payload and call <code>/v1/gateway/execute</code>.</p></div>
    <div class="feature"><h3>Framework adapters</h3><p>Thin, honest adapters and examples for LangGraph, CrewAI, the OpenAI Agents SDK and Google ADK tool invocation patterns — each is a gateway client call, documented with limitations.</p></div>
    <div class="feature"><h3>A2A-style verification</h3><p>Verify remote agents' issuer-signed credentials against your federation trust anchors, with provenance recorded as independently verified evidence.</p></div>
  </div>
</div></section>
"""

PRICING = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Pricing</span>
  <h1>Plans that scale with protected usage, not seat count.</h1>
  <p class="lead">The platform enforces these plans with real quotas and metering. Payment collection is disabled until merchant credentials exist — plan changes record a draft invoice and never charge a card.</p>
</div></section>
<section><div class="container">
  <div class="plan-cards">
    <div class="plan-card"><h3>Community</h3><div class="price">$0</div><div class="per">for evaluation and small projects</div><ul><li>3 agents</li><li>10k protected executions / month</li><li>3 members</li><li>10 policies</li><li>30-day evidence retention</li></ul><a class="btn sm" href="/app">Start free</a></div>
    <div class="plan-card featured"><h3>Developer</h3><div class="price">$49</div><div class="per">per month</div><ul><li>25 agents</li><li>100k protected executions / month</li><li>10 members</li><li>50 policies</li><li>90-day evidence retention</li></ul><a class="btn sm primary" href="/app">Start building</a></div>
    <div class="plan-card"><h3>Startup</h3><div class="price">$199</div><div class="per">per month</div><ul><li>100 agents</li><li>1M protected executions / month</li><li>25 members</li><li>200 policies</li><li>180-day evidence retention</li></ul><a class="btn sm" href="/app">Choose Startup</a></div>
    <div class="plan-card"><h3>Business</h3><div class="price">$999</div><div class="per">per month</div><ul><li>1,000 agents</li><li>10M protected executions / month</li><li>100 members</li><li>1,000 policies</li><li>365-day evidence retention</li></ul><a class="btn sm" href="/app">Choose Business</a></div>
    <div class="plan-card"><h3>Enterprise</h3><div class="price">Custom</div><div class="per">annual contract</div><ul><li>Unlimited agents &amp; executions</li><li>Private deployment</li><li>Bring-your-own issuer keys</li><li>Custom retention</li><li>Support &amp; security review</li></ul><a class="btn sm" href="/contact">Talk to us</a></div>
  </div>
  <div class="callout info" style="margin-top:22px">All plans are defined in <code>src/agentpassport/billing.py</code> and enforced server-side. Self-serve plan changes are recorded without collecting payment until a billing provider is configured.</div>
</div></section>
"""

ENTERPRISE = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Enterprise</span>
  <h1>Evaluate AgentPassport against real requirements.</h1>
  <p class="lead">What enterprises can verify today, and what is roadmap with dates we will not invent.</p>
</div></section>
<section><div class="container">
  <div class="grid-2">
    <div><h2>Available today</h2><ul class="checks">
      <li>Multi-tenant organisation model with server-side RBAC and audit log</li>
      <li>Self-hosted deployment via Docker or Python from source; data stays in your database file</li>
      <li>External issuer registration — bring your own identity authority keys</li>
      <li>Evidence export (JSON) for SIEM ingestion and audit</li>
      <li>Security questionnaire and deployment checklist templates in the repository</li>
      <li>Backup and restore scripts with integrity verification</li>
    </ul></div>
    <div><h2>Not yet available</h2><ul class="checks">
      <li>SSO (OIDC/SAML) and SCIM provisioning</li>
      <li>PostgreSQL / high-availability deployment</li>
      <li>Formal SOC 2 / ISO 27001 reports or third-party penetration test</li>
      <li>Managed cloud with regional data residency</li>
      <li>HSM/KMS integration for platform-held keys</li>
    </ul>
    <div class="callout" style="margin-top:16px">We would rather tell you what is missing than sell you a checklist. The full capability matrix lives in <code>docs/PRODUCT_CAPABILITY_MATRIX.md</code>.</div></div>
  </div>
</div></section>
"""

RESEARCH = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Research</span>
  <h1>AgentTrustBench: an adversarial benchmark for agent trust infrastructure.</h1>
  <p class="lead">Sixteen reproducible attack scenarios with defined attacker capability, expected outcomes and recorded results — plus positive controls that prove legitimate flows still work.</p>
</div></section>
<section><div class="container">
  <div class="grid-2">
    <div>
      <h2>Scenarios</h2>
      <ul class="checks">
        <li>Identity spoofing and signature forgery</li>
        <li>Credential replay and cross-agent token reuse</li>
        <li>Delegation scope expansion, constraint weakening, depth exhaustion, expiry extension</li>
        <li>Privilege escalation via policy conditions and capability mismatch</li>
        <li>Evidence manipulation and receipt tampering</li>
        <li>Reputation poisoning via fabricated evidence</li>
        <li>Sybil registration and self-dealing delegation</li>
        <li>Trust laundering across epochs and key rotation</li>
        <li>Revocation delay and stale capability use</li>
        <li>Gateway bypass attempts (direct tool resource, unsigned requests)</li>
        <li>Cross-tenant leakage and capability smuggling</li>
        <li>Policy confusion (unmatched requests, deny-overrides)</li>
        <li>Model/configuration change without reverification</li>
      </ul>
    </div>
    <div>
      <h2>Methodology</h2>
      <p>Each scenario runs against a fresh in-memory platform with real cryptographic keys, executes the attack as an external party would, and asserts on the observable outcome (HTTP status, decision, reason codes, ledger state). Results are written to <code>benchmark/results/latest.json</code> by <code>uv run python -m benchmark.run</code>.</p>
      <p>The benchmark is intentionally adversarial to this implementation: it includes negative cases that would fail if the gateway trusted headers, accepted uncleared delegations or failed open.</p>
      <a class="btn" href="/trust">See trust &amp; transparency →</a>
    </div>
  </div>
</div></section>
"""

TRUST = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Trust &amp; transparency</span>
  <h1>Claims we can back with commands.</h1>
  <p class="lead">This product is new. There are no customers, certifications or audits to point to — so here is exactly what is verified and how you can reproduce it.</p>
</div></section>
<section><div class="container">
  <div class="grid-2">
    <div><h2>Reproduce the evidence</h2>
      <pre><code>git clone &lt;repository&gt; &amp;&amp; cd Passport
uv sync
uv run pytest            # platform test suite
uv run python -m benchmark.run   # AgentTrustBench
uv run uvicorn agentpassport.api.app:create_app --factory</code></pre>
      <p>Every feature claim on this site maps to a test in <code>tests/</code> or <code>benchmark/</code>.</p>
    </div>
    <div><h2>What we will not claim</h2>
      <ul class="checks">
        <li>No fabricated logos, customers, testimonials or partnerships</li>
        <li>No “military-grade” or “unhackable” language</li>
        <li>No SOC 2 / ISO claims without an audit</li>
        <li>No benchmark numbers presented without the command to reproduce them</li>
        <li>No claim that a valid signature makes a claim true — provenance only</li>
      </ul>
    </div>
  </div>
</div></section>
"""

ABOUT = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">About</span>
  <h1>Building the trust layer for autonomous agents.</h1>
  <p class="lead">AgentPassport is an early-stage product built as an open-core platform. Its thesis: as agents act on real systems, the scarce resource is not model capability — it is verifiable authority.</p>
</div></section>
<section><div class="container narrow">
  <p>AgentPassport was built from the belief that agent infrastructure needs the same discipline as human identity infrastructure: cryptographic identity, least-authority delegation, enforceable policy, tamper-evident evidence and honest trust signals.</p>
  <p>The platform is implemented as a Python modular monolith with a FastAPI server, an SDP-free static console and a public website — all in one repository. It runs locally with no paid dependencies, so you can evaluate it without a sales call.</p>
  <p>We publish our limitations next to our capabilities. If a feature is not implemented and tested, it is not claimed.</p>
</div></section>
"""

CONTACT = """
<section class="hero" style="padding:72px 0 56px"><div class="container narrow">
  <span class="eyebrow">Contact</span>
  <h1>Talk to the team.</h1>
  <p class="lead">For enterprise evaluation, design partnerships or security disclosure.</p>
</div></section>
<section><div class="container narrow">
  <div class="grid-2">
    <div class="feature"><h3>Enterprise evaluation</h3><p>Bring your requirements: SSO, retention, private deployment. We will tell you what is available today and what is on the roadmap. Start with the <a href="/enterprise">enterprise readiness page</a>.</p></div>
    <div class="feature"><h3>Security disclosure</h3><p>Follow the responsible disclosure process in <code>SECURITY.md</code> in the repository. Please include reproduction steps and affected versions.</p></div>
  </div>
  <div class="callout info" style="margin-top:18px">No contact endpoint is enabled on this deployment. Reach out through the repository's issue tracker or the founder's listed contact channel.</div>
</div></section>
"""

PRIVACY = """
<section class="hero" style="padding:64px 0 44px"><div class="container narrow"><span class="eyebrow">Legal</span><h1>Privacy</h1><p class="lead">How the self-hosted platform treats data. This document describes the software's behaviour; it is not a substitute for a negotiated data processing agreement.</p></div></section>
<section><div class="container narrow">
  <h2>Data the platform stores</h2>
  <ul class="checks">
    <li>Organisation, user and membership records (name, email, password hash)</li>
    <li>Agent identities: public keys, metadata, identity documents</li>
    <li>Capabilities, policies, approvals and decisions</li>
    <li>Evidence records and execution receipts — request/result hashes and summaries, not raw payloads beyond tool results the caller supplied</li>
    <li>Usage metering counters and audit log entries</li>
  </ul>
  <h2 style="margin-top:26px">Data the platform does not store</h2>
  <ul class="checks">
    <li>Agent private keys (returned once at generation, never stored) — except platform-managed organisation issuer keys, stored encrypted with AES-256-GCM</li>
    <li>Plaintext passwords (scrypt hashes only)</li>
    <li>Raw API keys (SHA-256 hashes only)</li>
    <li>Third-party analytics or tracking data — the website has no trackers</li>
  </ul>
  <h2 style="margin-top:26px">Retention and deletion</h2>
  <p>Evidence retention is configured per plan. Organisation data lives in your database file when self-hosted: deleting the file removes it. Export is available as JSON. A dedicated deletion workflow for individual evidence records is not implemented because the ledger is append-only by design; plan retention windows before ingesting sensitive payloads.</p>
</div></section>
"""

TERMS = """
<section class="hero" style="padding:64px 0 44px"><div class="container narrow"><span class="eyebrow">Legal</span><h1>Terms of use</h1><p class="lead">Plain-language terms for using this repository and any hosted deployment of it.</p></div></section>
<section><div class="container narrow">
  <p>The software is provided under the licence found in the repository (<code>LICENSE</code>). Unless a separate written agreement says otherwise, it is provided “as is”, without warranty of any kind, express or implied.</p>
  <p>No hosted service level, support commitment, certification or compliance guarantee is offered by this page. Enterprise terms, data processing agreements and support commitments require a signed agreement.</p>
  <p>You are responsible for the configuration of your deployment: policy definitions, retention settings, master key management and backups.</p>
  <p>Nothing on this site is legal advice. Have qualified counsel review licences and agreements before relying on them.</p>
</div></section>
"""

DOCS = """
<section class="hero" style="padding:64px 0 40px"><div class="container narrow">
  <span class="eyebrow">Documentation</span>
  <h1>From zero to a protected agent execution in five minutes.</h1>
  <p class="lead">Everything below runs against the local server. The OpenAPI reference is served at <code>/docs</code> on your deployment.</p>
</div></section>
<section><div class="container narrow">
  <div class="doc-nav"><a href="#quickstart">Quickstart</a><a href="#signing">Request signing</a><a href="#gateway">Gateway protocol</a><a href="#sdk">Python SDK</a><a href="#ts">TypeScript SDK</a><a href="#mcp">MCP proxy</a><a href="#delegation">Delegation</a><a href="#approvals">Approvals</a><a href="#evidence">Evidence &amp; receipts</a><a href="#errors">Error codes</a></div>

  <div class="doc-section" id="quickstart"><h2>Quickstart</h2>
    <pre><code>uv sync
uv run uvicorn agentpassport.api.app:create_app --factory --port 8000
# console: http://127.0.0.1:8000/app   API reference: http://127.0.0.1:8000/docs</code></pre>
    <p>Create an organisation (returns a session token), register a tool, register an agent, grant it a capability and an allow policy:</p>
<pre><code>TOKEN=$(curl -s localhost:8000/api/v1/auth/register -H 'content-type: application/json' \\
  -d '{"org_name":"Acme","email":"owner@acme.test","password":"correct-horse-battery","name":"Owner"}' \\
  | python -c 'import sys,json; print(json.load(sys.stdin)["session_token"])')

curl -s localhost:8000/api/v1/tools -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \\
  -d '{"name":"payments.charge","handler_type":"builtin"}'

AGENT=$(curl -s localhost:8000/api/v1/agents -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \\
  -d '{"name":"Procurement Agent","framework":"langgraph","model":"gpt-6"}')
# AGENT contains credentials.agent_id / key_id / private_key (private_key shown once)

curl -s localhost:8000/api/v1/policies -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{
  "name":"allow-payments","definition":{"effect":"ALLOW","actions":["payments.*"],"resources":["tool:payments.*"],
  "conditions":{"environments":["production"],"amount_lt":"1000"},"reason_code":"POLICY_ALLOW_PAYMENTS"}}'
# then POST /api/v1/capabilities with subject_agent_id, actions, resources, constraints</code></pre>
    <p>With the Python SDK the whole flow is five calls (see <a href="#sdk">Python SDK</a>). The runnable end-to-end script is <code>examples/quickstart/quickstart.py</code>.</p>
  </div>

  <div class="doc-section" id="signing"><h2>Request signing</h2>
    <p>Every gateway request is signed with the agent's Ed25519 key over a domain-separated, canonical JSON payload:</p>
<pre><code>message = b"agentpassport-request-v1\\n" + canonical_json({{
  "agent_id": "...", "key_id": "...", "timestamp": "2027-01-01T12:00:00.000Z",
  "nonce": "&lt;unique per request&gt;", "action": "payments.charge", "resource": "tool:payments.charge",
  "params": {{...}}, "amount": "42.00", "currency": "USD", "purpose": "invoice",
  "environment": "production", "approval_id": null, "capability_id": null
}})
signature = base64url(ed25519_sign(private_key, message))</code></pre>
    <p>Canonical JSON: sorted keys, compact separators (<code>,</code> and <code>:</code>), UTF-8, all 13 fields always present (null when unused), no floating-point numbers — send amounts as decimal strings. Timestamps must be within ±300 s; nonces are single-use.</p>
    <p>Alternatively authenticate with a short-lived token: <code>POST /v1/gateway/challenge</code> → sign <code>"agentpassport-auth-v1\\n{nonce}\\n{agent_id}"</code> → <code>POST /v1/gateway/authenticate</code> → use <code>agent_token</code> instead of <code>signature</code>. Tokens expire in 300 s and still require fresh nonces.</p>
  </div>

  <div class="doc-section" id="gateway"><h2>Gateway protocol</h2>
    <table class="pricing"><thead><tr><th>Status</th><th>Meaning</th><th>Body highlights</th></tr></thead><tbody>
      <tr><td>200</td><td>ALLOW — tool executed</td><td><code>receipt</code> (signed), <code>result</code>, <code>decision</code></td></tr>
      <tr><td>202</td><td>HUMAN_APPROVAL — approval requested</td><td><code>approval.id</code>, <code>approval.expires_at</code></td></tr>
      <tr><td>401</td><td>Authentication failed (not attributed to agent)</td><td><code>error.code</code></td></tr>
      <tr><td>403</td><td>DENY or UNKNOWN (fail-closed)</td><td><code>decision.reason_codes</code>, <code>decision.explanation</code></td></tr>
      <tr><td>409</td><td>REVERIFY — epoch requires reverification</td><td><code>status: "reverify_required"</code></td></tr>
      <tr><td>429</td><td>Rate limited</td><td><code>error.code: RATE_LIMITED</code></td></tr>
      <tr><td>402</td><td>Plan quota exceeded</td><td><code>error.code: EXECUTION_QUOTA_EXCEEDED</code></td></tr>
    </tbody></table>
    <p style="margin-top:14px">Public, stateless receipt verification: <code>POST /v1/gateway/receipts/verify</code> with <code>{{"receipt": {{...}}}}</code>.</p>
  </div>

  <div class="doc-section" id="sdk"><h2>Python SDK</h2>
<pre><code>from agentpassport_sdk import AgentPassportClient

client = AgentPassportClient("http://127.0.0.1:8000").register_org(
    org_name="Acme", email="owner@acme.test", password="correct-horse-battery", name="Owner")
client.create_tool("payments.charge")
agent = client.register_agent(name="Procurement Agent", framework="langgraph", model="gpt-6")
client.create_policy("allow-payments", effect="ALLOW", actions=["payments.*"], resources=["tool:payments.*"],
                     conditions={{"environments": ["production"], "amount_lt": "1000"}},
                     reason_code="POLICY_ALLOW_PAYMENTS")
client.issue_capability(agent.agent_id, actions=["payments.charge"], resources=["tool:payments.charge"],
                        constraints={{"max_amount": "500.00", "currency": "USD", "environments": ["production"]}})

result = client.execute(agent.credentials, action="payments.charge", resource="tool:payments.charge",
                        params={{"amount": "42.00"}}, amount="42.00", currency="USD",
                        purpose="invoice", environment="production")
assert result.allowed and result.receipt["outcome"] == "succeeded"
assert client.verify_receipt(result.receipt)["valid"] is True

client.revoke_agent(agent.agent_id, reason="done")
denied = client.execute(agent.credentials, action="payments.charge", resource="tool:payments.charge",
                        params={{"amount": "1.00"}}, amount="1.00", currency="USD")
assert denied.status_code == 403</code></pre>
  </div>

  <div class="doc-section" id="ts"><h2>TypeScript SDK</h2>
<pre><code>import {{ AgentPassportClient }} from "./sdk/typescript/src/index.js";

const client = await AgentPassportClient.registerOrg("http://127.0.0.1:8000", {{
  orgName: "Acme", email: "owner@acme.test", password: "correct-horse-battery", name: "Owner" }});
await client.createTool("payments.charge");
const agent = await client.registerAgent({{ name: "Procurement Agent", framework: "langgraph" }});
await client.createPolicy("allow-payments", {{ effect: "ALLOW", actions: ["payments.*"], resources: ["tool:payments.*"],
  conditions: {{ environments: ["production"], amount_lt: "1000" }}, reason_code: "POLICY_ALLOW_PAYMENTS" }});
await client.issueCapability(agent.agent_id, ["payments.charge"], ["tool:payments.charge"],
  {{ max_amount: "500.00", currency: "USD", environments: ["production"] }});

const result = await client.execute(agent.credentials, {{
  action: "payments.charge", resource: "tool:payments.charge", params: {{ amount: "42.00" }},
  amount: "42.00", currency: "USD", purpose: "invoice", environment: "production" }});
console.log(result.status, result.data.decision?.decision, result.data.receipt?.outcome);</code></pre>
  </div>

  <div class="doc-section" id="mcp"><h2>MCP proxy</h2>
    <p><code>integrations/mcp/mcp_proxy.py</code> is a stdio MCP server that wraps a downstream MCP server: <code>tools/list</code> only exposes tools covered by the agent's capabilities, and every <code>tools/call</code> is executed through the gateway with a signed request, returning the receipt alongside the tool result. Denied calls return a JSON-RPC error with the decision's reason codes.</p>
<pre><code>python integrations/mcp/mcp_proxy.py \\
  --gateway http://127.0.0.1:8000 --agent-id agt_... --key-id key_... --private-key ./agent.key \\
  --downstream "python my_mcp_server.py"</code></pre>
  </div>

  <div class="doc-section" id="delegation"><h2>Delegation</h2>
    <p>Agent A delegates part of its authority to agent B by signing a child capability token whose scope is a subset of the parent. Submit it with <code>POST /v1/gateway/delegate</code>:</p>
    <pre><code>{{"token": "apcap.&lt;payload&gt;.&lt;signature&gt;"}}</code></pre>
    <p>The server rejects any child that widens actions/resources, weakens constraints, extends expiry, exceeds max delegation depth, is signed by a key not registered to the delegator, or targets an agent outside the organisation. A successful delegation opens a new trust epoch for the subject agent, which must be reverified before it executes. Revoking a parent capability cascades to all descendants.</p>
  </div>

  <div class="doc-section" id="approvals"><h2>Approvals</h2>
    <p>When the decision is <code>HUMAN_APPROVAL</code> the gateway returns <code>202</code> with an approval id bound to a hash of action, resource, params, amount, currency, purpose and environment. An approver calls <code>POST /api/v1/approvals/{id}/decide</code> with <code>{{"decision":"approved","reason":"..."}}</code>. The agent resends the identical request (new nonce and timestamp) with <code>approval_id</code>; the approval is consumed and cannot be reused or applied to a different request. An explicit DENY policy still overrides any approval.</p>
  </div>

  <div class="doc-section" id="evidence"><h2>Evidence &amp; receipts</h2>
    <p>Each organisation has an independent hash chain. <code>GET /api/v1/evidence/verify</code> recomputes every record hash, payload hash and signature. Records carry a provenance class: <code>agent_reported</code>, <code>platform_observed</code>, <code>tool_confirmed</code>, <code>independently_verified</code>. <code>GET /api/v1/evidence/export</code> returns the full bundle. Receipts contain request/result hashes, decision id, outcome and signatures — never raw sensitive payloads.</p>
  </div>

  <div class="doc-section" id="errors"><h2>Error codes</h2>
    <table class="pricing"><thead><tr><th>Code</th><th>Meaning</th></tr></thead><tbody>
      <tr><td><code>CAPABILITY_ACTION_NOT_PERMITTED</code></td><td>Action not covered by any capability</td></tr>
      <tr><td><code>CAPABILITY_AMOUNT_EXCEEDED</code></td><td>Amount above the capability limit</td></tr>
      <tr><td><code>CAPABILITY_AMOUNT_REQUIRED</code></td><td>Capability has a limit but request has no amount</td></tr>
      <tr><td><code>DELEGATION_ACTION_EXPANSION</code></td><td>Delegated child widens actions</td></tr>
      <tr><td><code>DELEGATION_RESOURCE_EXPANSION</code></td><td>Delegated child widens resources</td></tr>
      <tr><td><code>DELEGATION_CONSTRAINT_WEAKENING</code></td><td>Delegated child weakens amount/purpose/environment constraints</td></tr>
      <tr><td><code>DELEGATION_EXPIRY_EXCEEDS_PARENT</code></td><td>Delegated child outlives its parent</td></tr>
      <tr><td><code>DELEGATION_DEPTH_EXCEEDED</code></td><td>Max delegation depth reached</td></tr>
      <tr><td><code>REPLAY_DETECTED</code></td><td>Nonce already used</td></tr>
      <tr><td><code>TRUST_EPOCH_REVERIFICATION_REQUIRED</code></td><td>Material change requires reverification</td></tr>
      <tr><td><code>APPROVAL_INVALID</code></td><td>Approval missing, wrong request, expired or consumed</td></tr>
      <tr><td><code>POLICY_DENY_*</code></td><td>Explicit deny policy matched</td></tr>
    </tbody></table>
  </div>
</div></section>
"""

# DOCS_REPLACE_MARKER
DOCS = DOCS.replace("{{", "{").replace("}}", "}")

NOT_FOUND = """
<section class="hero" style="padding:110px 0"><div class="container narrow">
  <span class="eyebrow">404</span>
  <h1>This page does not exist.</h1>
  <p class="lead">It may have been moved, or it was never here.</p>
  <div class="actions"><a class="btn primary" href="/">Return home</a><a class="btn" href="/docs">Read the docs</a></div>
</div></section>
"""

PAGES = {
    "index.html": ("AgentPassport — agent identity, authorization and runtime enforcement", "Cryptographic agent identity, delegable capabilities, fail-closed runtime enforcement, verifiable evidence and multidimensional trust for autonomous AI agents.", INDEX, "Product"),
    "product.html": ("Product", "AgentPassport product capabilities: identity, capabilities, policy, gateway, evidence and trust.", PRODUCT, "Product"),
    "platform.html": ("Platform architecture", "AgentPassport architecture: control plane, runtime data plane, evidence plane and service boundaries.", PLATFORM, "Platform"),
    "security.html": ("Security", "AgentPassport security controls and honest limitations.", SECURITY, "Security"),
    "integrations.html": ("Integrations", "Python SDK, TypeScript SDK, MCP proxy, HTTP gateway and framework adapters.", INTEGRATIONS, "Integrations"),
    "pricing.html": ("Pricing", "AgentPassport plans: Community, Developer, Startup, Business, Enterprise.", PRICING, "Pricing"),
    "enterprise.html": ("Enterprise", "Enterprise readiness: what is available today and what is roadmap.", ENTERPRISE, "Enterprise"),
    "research.html": ("Research — AgentTrustBench", "AgentTrustBench: 16 reproducible attack scenarios for agent trust infrastructure.", RESEARCH, "Research"),
    "trust.html": ("Trust & transparency", "Reproduce the evidence behind AgentPassport's claims.", TRUST, ""),
    "about.html": ("About", "About AgentPassport.", ABOUT, ""),
    "contact.html": ("Contact", "Contact AgentPassport.", CONTACT, ""),
    "privacy.html": ("Privacy", "AgentPassport privacy overview.", PRIVACY, ""),
    "terms.html": ("Terms", "AgentPassport terms of use.", TERMS, ""),
    "docs.html": ("Documentation", "AgentPassport quickstart, gateway protocol, SDKs and error codes.", DOCS, "Docs"),
    "404.html": ("Not found", "Page not found.", NOT_FOUND, ""),
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for fname, (title, desc, body, active) in PAGES.items():
        (OUT / fname).write_text(layout(title, desc, body, active), encoding="utf-8")
    print(f"wrote {len(PAGES)} pages to {OUT}")


if __name__ == "__main__":
    main()
