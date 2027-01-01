export const SCHEMA_SQL = `
-- AgentPassport SQL schema (SQLite dialect; PostgreSQL-compatible types with dialect notes)
-- All tenant-scoped tables include org_id and composite indexes.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  plan TEXT NOT NULL DEFAULT 'free',
  domain TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  password_hash TEXT,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  external_id TEXT,
  idp_provider TEXT NOT NULL DEFAULT 'local',
  created_at TEXT NOT NULL,
  last_login_at TEXT,
  UNIQUE(org_id, email)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  ip TEXT,
  user_agent TEXT
);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  scopes_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS issuers (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  key_id TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  private_key_pem TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  reliability_score REAL NOT NULL DEFAULT 0.9,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS org_trusted_issuers (
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  issuer_id TEXT NOT NULL REFERENCES issuers(id) ON DELETE CASCADE,
  trust_level TEXT NOT NULL DEFAULT 'STANDARD',
  added_at TEXT NOT NULL,
  PRIMARY KEY (org_id, issuer_id)
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  issuer_id TEXT NOT NULL REFERENCES issuers(id),
  name TEXT NOT NULL,
  description TEXT,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'PENDING',
  framework TEXT,
  model TEXT,
  model_version TEXT,
  system_prompt_hash TEXT,
  config_hash TEXT,
  runtime_env TEXT,
  public_key_pem TEXT NOT NULL,
  key_id TEXT NOT NULL,
  previous_key_id TEXT,
  key_rotated_at TEXT,
  epoch_number INTEGER NOT NULL DEFAULT 1,
  trust_score REAL NOT NULL DEFAULT 0.5,
  trust_confidence REAL NOT NULL DEFAULT 0.2,
  metadata_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked_at TEXT,
  revocation_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_agents_org ON agents(org_id, status);

CREATE TABLE IF NOT EXISTS agent_identities_history (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL,
  event TEXT NOT NULL,
  key_id TEXT,
  detail_json TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS capabilities (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  tool TEXT,
  api TEXT,
  resource TEXT NOT NULL,
  actions_json TEXT NOT NULL,
  time_window_json TEXT,
  monetary_limit_json TEXT,
  geo_restrictions_json TEXT,
  env_restrictions_json TEXT,
  purpose TEXT,
  requires_human_approval INTEGER NOT NULL DEFAULT 0,
  max_delegation_depth INTEGER NOT NULL DEFAULT 2,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  policy_version TEXT NOT NULL DEFAULT '1.0.0',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_caps_org_agent ON capabilities(org_id, agent_id);

CREATE TABLE IF NOT EXISTS delegations (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  delegator_agent_id TEXT NOT NULL REFERENCES agents(id),
  delegatee_agent_id TEXT NOT NULL REFERENCES agents(id),
  capability_names_json TEXT NOT NULL,
  depth INTEGER NOT NULL DEFAULT 1,
  max_depth INTEGER NOT NULL DEFAULT 2,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  signature TEXT NOT NULL,
  parent_delegation_id TEXT,
  purpose TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_delegations_org ON delegations(org_id, delegatee_agent_id);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  rules_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  fail_closed INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_policies_org_active ON policies(org_id, status);

CREATE TABLE IF NOT EXISTS decisions (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  requested_capability TEXT NOT NULL,
  requested_resource TEXT NOT NULL,
  requested_action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  policy_id TEXT,
  policy_version TEXT,
  reason_codes_json TEXT NOT NULL,
  explanation TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL,
  trust_snapshot_json TEXT NOT NULL,
  matched_rules_json TEXT NOT NULL,
  enforcement_status TEXT NOT NULL,
  approval_id TEXT,
  decided_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_org_agent ON decisions(org_id, agent_id, decided_at);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  decision_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  requested_capability TEXT NOT NULL,
  requested_resource TEXT NOT NULL,
  requested_action TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  reviewed_by TEXT,
  reviewed_at TEXT,
  reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_org_status ON approvals(org_id, status);

CREATE TABLE IF NOT EXISTS evidence_records (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  agent_id TEXT,
  actor_id TEXT,
  provenance_level INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  payload_hash TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  record_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  signer_key_id TEXT NOT NULL,
  issuer_id TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  retention_until TEXT,
  UNIQUE(org_id, sequence)
);
CREATE INDEX IF NOT EXISTS idx_evidence_org_agent ON evidence_records(org_id, agent_id, timestamp);

CREATE TABLE IF NOT EXISTS execution_receipts (
  id TEXT PRIMARY KEY,
  decision_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  resource TEXT NOT NULL,
  action TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  output_hash TEXT NOT NULL,
  status TEXT NOT NULL,
  latency_ms INTEGER NOT NULL,
  policy_version TEXT,
  delegation_chain_json TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  signature TEXT,
  signer_key_id TEXT,
  evidence_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_receipts_org_agent ON execution_receipts(org_id, agent_id, timestamp);

CREATE TABLE IF NOT EXISTS trust_dimensions (
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL,
  dimension TEXT NOT NULL,
  score REAL NOT NULL,
  confidence REAL NOT NULL,
  weight REAL NOT NULL,
  sample_count INTEGER NOT NULL DEFAULT 0,
  evidence_ids_json TEXT NOT NULL,
  methodology TEXT NOT NULL,
  limitations TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (agent_id, dimension)
);

CREATE TABLE IF NOT EXISTS trust_epochs (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  org_id TEXT NOT NULL,
  epoch_number INTEGER NOT NULL,
  trigger TEXT NOT NULL,
  continuity_status TEXT NOT NULL,
  fingerprint_before TEXT NOT NULL,
  fingerprint_after TEXT NOT NULL,
  continuity_score REAL NOT NULL,
  requires_human_approval INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_epochs_agent ON trust_epochs(agent_id, epoch_number);

CREATE TABLE IF NOT EXISTS security_incidents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  agent_id TEXT,
  status TEXT NOT NULL DEFAULT 'OPEN',
  signals_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  metadata_json TEXT,
  ip TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_logs(org_id, created_at);

CREATE TABLE IF NOT EXISTS replay_nonces (
  nonce TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_usage (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  agent_id TEXT,
  route TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gw_usage_org ON gateway_usage(org_id, timestamp);

CREATE TABLE IF NOT EXISTS usage_meters (
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  month TEXT NOT NULL,
  protected_executions INTEGER NOT NULL DEFAULT 0,
  gateway_requests INTEGER NOT NULL DEFAULT 0,
  evidence_records INTEGER NOT NULL DEFAULT 0,
  agents_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (org_id, month)
);

CREATE TABLE IF NOT EXISTS billing_records (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  plan TEXT NOT NULL,
  period TEXT NOT NULL,
  amount_usd REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'DRAFT',
  provider TEXT NOT NULL DEFAULT 'disabled',
  external_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS federation_peers (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  peer_org_name TEXT NOT NULL,
  peer_issuer_url TEXT NOT NULL,
  peer_public_key_pem TEXT NOT NULL,
  trust_policy_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS disputes (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  dimension TEXT NOT NULL,
  claim TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN',
  resolution TEXT,
  created_at TEXT NOT NULL,
  resolved_at TEXT
);

`;
