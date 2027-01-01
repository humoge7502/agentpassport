import {
  Database, EvidenceLedger, ReplayProtector, SlidingWindowRateLimiter, CircuitBreaker,
  ProtectedToolRegistry, generateKeyPair, randomId, signBytes, sha256Hex,
  PLAN_LIMITS, DisabledBillingProvider, MockBillingProvider, type BillingProviderAdapter,
} from '@agentpassport/core';

export interface RuntimeState {
  db: Database;
  ledger: EvidenceLedger;
  replay: ReplayProtector;
  rateLimiter: SlidingWindowRateLimiter;
  circuitBreaker: CircuitBreaker;
  tools: ProtectedToolRegistry;
  billing: BillingProviderAdapter;
  platformIssuerId: string;
  platformKeyId: string;
  platformPrivateKeyPem: string;
  platformPublicKeyPem: string;
  metrics: {
    requests: number;
    decisions: Record<string, number>;
    latencySamplesMs: number[];
    gatewayFailures: number;
    startTime: number;
  };
}

function readFilePaths(): string {
  return ':memory:';
}

export function createRuntime(dbPath = process.env.AGENTPASSPORT_DB_PATH || ':memory:'): RuntimeState {
  const db = new Database(dbPath === ':memory:' ? ':memory:' : dbPath);
  const kp = generateKeyPair('platform_ledger_key');
  let platformIssuerId = 'iss_platform';
  let existing = db.get<{ id: string; key_id: string; private_key_pem: string; public_key_pem: string }>(
    "SELECT id, key_id, private_key_pem, public_key_pem FROM issuers WHERE kind = 'platform' LIMIT 1"
  );
  if (!existing) {
    existing = {
      id: platformIssuerId,
      key_id: kp.keyId,
      private_key_pem: kp.privateKeyPem,
      public_key_pem: kp.publicKeyPem,
    };
    // platform issuer is seeded once an org exists via ensureOrg; keep in-memory for now
  } else {
    platformIssuerId = existing.id;
  }

  const ledger = new EvidenceLedger({
    signer: {
      issuerId: platformIssuerId,
      keyId: existing.key_id,
      privateKeyPem: existing.private_key_pem,
      publicKeyPem: existing.public_key_pem,
    },
  });

  const tools = new ProtectedToolRegistry();
  tools.register({
    name: 'crm.lookup_customer',
    async execute({ args }) {
      return { output: { customerId: args.customerId ?? 'cust_demo_1', status: 'active', tier: 'enterprise' }, confirmed: true };
    },
  });
  tools.register({
    name: 'payments.transfer',
    async execute({ args }) {
      const amount = Number(args.amount ?? 0);
      if (amount > 100000) throw new Error('transfer_limit_exceeded_by_tool');
      return { output: { transferId: randomId('trf'), amount, status: 'settled' }, confirmed: true };
    },
  });
  tools.register({
    name: 'db.query',
    async execute({ args }) {
      return { output: { rows: [], query: String(args.query ?? 'SELECT 1') }, confirmed: true };
    },
  });
  tools.register({
    name: 'email.send',
    async execute({ args }) {
      return { output: { messageId: randomId('msg'), to: args.to ?? 'recipient@example.com' }, confirmed: true };
    },
  });
  tools.register({
    name: 'mcp.echo',
    async execute({ args }) {
      return { output: { echo: args, mcpProtected: true }, confirmed: true };
    },
  });

  const billing =
    process.env.AGENTPASSPORT_BILLING_PROVIDER === 'mock'
      ? new MockBillingProvider()
      : new DisabledBillingProvider();

  return {
    db,
    ledger,
    replay: new ReplayProtector(),
    rateLimiter: new SlidingWindowRateLimiter(600),
    circuitBreaker: new CircuitBreaker(5, 30000),
    tools,
    billing,
    platformIssuerId,
    platformKeyId: existing.key_id,
    platformPrivateKeyPem: existing.private_key_pem,
    platformPublicKeyPem: existing.public_key_pem,
    metrics: {
      requests: 0,
      decisions: {},
      latencySamplesMs: [],
      gatewayFailures: 0,
      startTime: Date.now(),
    },
  };
}

export function ensurePlatformIssuer(state: RuntimeState, orgId: string): string {
  const existing = state.db.get<{ id: string }>(
    "SELECT id FROM issuers WHERE org_id = ? AND kind = 'platform' LIMIT 1",
    orgId
  );
  if (existing) return existing.id;
  const now = new Date().toISOString();
  state.db.run(
    `INSERT INTO issuers (id, org_id, name, kind, key_id, public_key_pem, private_key_pem, status, reliability_score, created_at)
     VALUES (?, ?, ?, 'platform', ?, ?, ?, 'ACTIVE', 1.0, ?)`,
    state.platformIssuerId,
    orgId,
    'AgentPassport Platform Authority',
    state.platformKeyId,
    state.platformPublicKeyPem,
    state.platformPrivateKeyPem,
    now
  );
  return state.platformIssuerId;
}

export function recordAudit(
  state: RuntimeState,
  entry: { orgId: string; actorId: string; action: string; resourceType: string; resourceId: string; metadata?: Record<string, unknown>; ip?: string }
): void {
  state.db.run(
    `INSERT INTO audit_logs (id, org_id, actor_id, action, resource_type, resource_id, metadata_json, ip, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    randomId('aud'),
    entry.orgId,
    entry.actorId,
    entry.action,
    entry.resourceType,
    entry.resourceId,
    JSON.stringify(entry.metadata ?? {}),
    entry.ip ?? null,
    new Date().toISOString()
  );
}

export function bumpUsage(state: RuntimeState, orgId: string, field: 'protected_executions' | 'gateway_requests' | 'evidence_records', delta = 1): void {
  const month = new Date().toISOString().slice(0, 7);
  state.db.run(
    `INSERT INTO usage_meters (org_id, month, protected_executions, gateway_requests, evidence_records, agents_count)
     VALUES (?, ?, 0, 0, 0, 0)
     ON CONFLICT(org_id, month) DO NOTHING`,
    orgId,
    month
  );
  state.db.run(
    `UPDATE usage_meters SET ${field} = ${field} + ? WHERE org_id = ? AND month = ?`,
    delta,
    orgId,
    month
  );
}

export function signReceiptRaw(payload: string, privateKeyPem: string): string {
  return signBytes(payload, privateKeyPem);
}

export function planLimitsFor(state: RuntimeState, orgId: string) {
  const org = state.db.get<{ plan: keyof typeof PLAN_LIMITS }>('SELECT plan FROM orgs WHERE id = ?', orgId);
  return PLAN_LIMITS[org?.plan ?? 'free'];
}

export function unreadPaths(): string {
  return readFilePaths();
}

export function hashToken(token: string): string {
  return sha256Hex(token);
}
