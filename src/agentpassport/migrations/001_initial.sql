-- AgentPassport initial schema (v1)
-- All tenant-owned tables carry org_id and every query is scoped by it.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE platform_keys (
    id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL UNIQUE,        -- 'evidence' | 'gateway'
    public_key TEXT NOT NULL,
    private_key_enc TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE orgs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',   -- active | suspended
    settings TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE memberships (
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL,        -- OWNER | ADMIN | SECURITY_ENGINEER | ANALYST | AUDITOR | VIEWER
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'VIEWER',
    created_by TEXT,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX idx_api_keys_org ON api_keys(org_id);

-- Organisation identity authorities (issuers). Platform-managed issuers store an
-- encrypted Ed25519 private key; externally managed issuers only register a public key.
CREATE TABLE issuers (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    private_key_enc TEXT,
    key_fingerprint TEXT NOT NULL,
    managed_by TEXT NOT NULL DEFAULT 'platform',   -- 'platform' | 'external'
    status TEXT NOT NULL DEFAULT 'active',          -- active | revoked
    metadata TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE (org_id, key_fingerprint)
);

CREATE TABLE agents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'PENDING',   -- PENDING | ACTIVE | SUSPENDED | REVOKED | ARCHIVED
    owner_user_id TEXT REFERENCES users(id),
    issuer_id TEXT NOT NULL REFERENCES issuers(id),
    model TEXT NOT NULL DEFAULT '',
    model_version TEXT NOT NULL DEFAULT '',
    framework TEXT NOT NULL DEFAULT '',
    system_prompt_hash TEXT NOT NULL DEFAULT '',
    config_hash TEXT NOT NULL DEFAULT '',
    runtime_env TEXT NOT NULL DEFAULT '',
    tool_permissions_hash TEXT NOT NULL DEFAULT '',
    labels TEXT NOT NULL DEFAULT '[]',
    metadata TEXT NOT NULL DEFAULT '{}',
    identity_doc TEXT NOT NULL DEFAULT '{}',
    current_epoch INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    activated_at TEXT,
    revoked_at TEXT,
    revoked_reason TEXT,
    archived_at TEXT
);
CREATE INDEX idx_agents_org_status ON agents(org_id, status);

CREATE TABLE agent_keys (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    key_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    algorithm TEXT NOT NULL DEFAULT 'ed25519',
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',   -- active | rotated | revoked
    created_at TEXT NOT NULL,
    rotated_at TEXT,
    revoked_at TEXT,
    revoked_reason TEXT,
    PRIMARY KEY (agent_id, key_id)
);

CREATE TABLE agent_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent_id TEXT,
    type TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_agent_events_agent ON agent_events(org_id, agent_id, created_at);

-- Signed delegation credentials (capability tokens).
CREATE TABLE capabilities (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    issuer_agent_id TEXT,
    issuer_issuer_id TEXT,
    subject_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    parent_id TEXT,
    delegation_depth INTEGER NOT NULL DEFAULT 0,
    max_depth INTEGER NOT NULL DEFAULT 3,
    actions TEXT NOT NULL,             -- JSON list of action patterns
    resources TEXT NOT NULL,           -- JSON list of resource patterns
    constraints TEXT NOT NULL DEFAULT '{}',
    token_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',  -- active | revoked | expired (derived)
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_reason TEXT
);
CREATE INDEX idx_capabilities_subject ON capabilities(org_id, subject_agent_id, status);

CREATE TABLE policy_sets (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    active_version INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

CREATE TABLE policy_versions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    policy_id TEXT NOT NULL REFERENCES policy_sets(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    effect TEXT NOT NULL,               -- ALLOW | DENY | HUMAN_APPROVAL | REVERIFY
    definition TEXT NOT NULL,           -- JSON: actions, resources, agents, conditions, reason_code
    created_by TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (policy_id, version)
);

CREATE TABLE decisions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent_id TEXT,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    decision TEXT NOT NULL,             -- ALLOW | DENY | HUMAN_APPROVAL | REVERIFY | UNKNOWN
    reason_codes TEXT NOT NULL DEFAULT '[]',
    policy_version TEXT,
    applicable_policies TEXT NOT NULL DEFAULT '[]',
    authority_chain TEXT NOT NULL DEFAULT '[]',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    trust_snapshot TEXT NOT NULL DEFAULT '{}',
    risk TEXT NOT NULL DEFAULT '{}',
    explanation TEXT NOT NULL DEFAULT '',
    enforcement_status TEXT NOT NULL DEFAULT 'pending',
    simulated INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    latency_ms REAL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_decisions_org_time ON decisions(org_id, created_at);

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    request_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | denied | expired | consumed
    reason TEXT NOT NULL DEFAULT '',
    requested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT
);
CREATE INDEX idx_approvals_org_status ON approvals(org_id, status);

-- Append-only hash-chained evidence ledger, one chain per organisation.
CREATE TABLE evidence_records (
    record_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    type TEXT NOT NULL,
    evidence_class TEXT NOT NULL,      -- agent_reported | platform_observed | tool_confirmed | independently_verified
    actor TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    signer_key_id TEXT NOT NULL,
    UNIQUE (org_id, seq)
);
CREATE INDEX idx_evidence_org_type ON evidence_records(org_id, type, seq);
CREATE INDEX idx_evidence_subject ON evidence_records(org_id, subject, seq);

CREATE TABLE receipts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL,             -- succeeded | failed
    request_hash TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    result_summary TEXT NOT NULL DEFAULT '{}',
    evidence_id TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT,
    signature TEXT NOT NULL,
    signer_key_id TEXT NOT NULL
);
CREATE INDEX idx_receipts_org ON receipts(org_id, issued_at);

CREATE TABLE trust_scores (
    org_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    capability_scope TEXT NOT NULL DEFAULT '*',
    dimension TEXT NOT NULL,
    value REAL NOT NULL,
    confidence REAL NOT NULL,
    evidence_count INTEGER NOT NULL DEFAULT 0,
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    methodology TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, agent_id, capability_scope, dimension)
);

CREATE TABLE trust_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    dimension TEXT NOT NULL,
    old_value REAL,
    new_value REAL,
    reason TEXT NOT NULL,
    evidence_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_trust_events_agent ON trust_events(org_id, agent_id, created_at);

CREATE TABLE trust_epochs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    trigger_type TEXT NOT NULL,
    trigger_detail TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'reverification_required',  -- active | reverification_required | superseded
    continuity TEXT NOT NULL DEFAULT 'none',                 -- none | partial | full
    created_at TEXT NOT NULL,
    closed_at TEXT,
    UNIQUE (agent_id, epoch)
);
CREATE INDEX idx_trust_epochs_agent ON trust_epochs(org_id, agent_id, epoch);

-- Calibration observations: a predicted confidence and an observed binary outcome.
CREATE TABLE trust_predictions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    capability TEXT NOT NULL,
    predicted REAL NOT NULL,
    confidence REAL NOT NULL,
    outcome INTEGER,               -- NULL until observed, 0 or 1
    decision_id TEXT,
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE tools (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    handler_type TEXT NOT NULL DEFAULT 'builtin',   -- builtin | http
    config TEXT NOT NULL DEFAULT '{}',
    risk_level TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    UNIQUE (org_id, name)
);

-- Federation: which issuers an organisation trusts, and for what.
CREATE TABLE federated_trust (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    issuer_id TEXT NOT NULL,
    issuer_org_id TEXT,
    issuer_public_key TEXT NOT NULL,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT 'agent_identity',   -- agent_identity | evidence | delegation
    status TEXT NOT NULL DEFAULT 'trusted',           -- trusted | revoked
    config TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE (org_id, issuer_id, purpose)
);

-- Replay protection and server-issued challenges.
CREATE TABLE nonces (
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, nonce)
);

CREATE TABLE challenges (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE agent_sessions (
    token_hash TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE rate_counters (
    bucket_key TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL
);

CREATE TABLE usage_records (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    metric TEXT NOT NULL,          -- protected_executions | agents_registered | evidence_records | ...
    quantity INTEGER NOT NULL DEFAULT 1,
    ref TEXT,
    occurred_at TEXT NOT NULL
);
CREATE INDEX idx_usage_org_metric ON usage_records(org_id, metric, occurred_at);

CREATE TABLE subscriptions (
    org_id TEXT PRIMARY KEY REFERENCES orgs(id) ON DELETE CASCADE,
    plan_id TEXT NOT NULL DEFAULT 'community',
    status TEXT NOT NULL DEFAULT 'active',   -- active | trialing | past_due | canceled
    started_at TEXT NOT NULL,
    trial_ends_at TEXT,
    current_period_end TEXT,
    provider TEXT NOT NULL DEFAULT 'none',
    provider_ref TEXT
);

CREATE TABLE invoices (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    number TEXT NOT NULL UNIQUE,
    amount_cents INTEGER NOT NULL DEFAULT 0,
    currency TEXT NOT NULL DEFAULT 'USD',
    status TEXT NOT NULL DEFAULT 'draft',     -- draft | open | paid | void
    lines TEXT NOT NULL DEFAULT '[]',
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE incidents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',   -- low | medium | high | critical
    status TEXT NOT NULL DEFAULT 'open',       -- open | investigating | contained | resolved
    agent_id TEXT,
    summary TEXT NOT NULL DEFAULT '',
    timeline TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE audit_log (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    actor_type TEXT NOT NULL,      -- user | api_key | agent | system
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_audit_org_time ON audit_log(org_id, created_at);
