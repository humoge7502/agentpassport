/**
 * AgentPassport TypeScript SDK — zero external dependencies.
 * Uses Node's built-in crypto (Ed25519) and global fetch.
 * Signing protocol matches src/agentpassport exactly:
 *   message = "agentpassport-request-v1\n" + canonical_json(13 fields)
 *   signature = base64url(Ed25519(priv, message))
 *   capability token = apcap.<b64url(payload)>.<b64url(sig)>
 */
import crypto from 'node:crypto';

export const REQUEST_DOMAIN = 'agentpassport-request-v1\n';
export const CAPABILITY_DOMAIN = 'agentpassport-capability-v1\n';
export const AUTH_DOMAIN = 'agentpassport-auth-v1\n';

export const SIGNED_FIELDS = [
  'agent_id', 'key_id', 'timestamp', 'nonce', 'action', 'resource', 'params',
  'amount', 'currency', 'purpose', 'environment', 'approval_id', 'capability_id',
] as const;

export interface AgentCredentials {
  agent_id: string;
  key_id: string;
  public_key: string;
  private_key: string;
}

export interface AgentRegistration {
  agent: Record<string, any>;
  credentials: AgentCredentials;
  identity_document: Record<string, unknown>;
  agent_id: string;
}

export interface ExecutionResult {
  status_code: number;
  data: Record<string, any>;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public detail?: unknown) {
    super(`${code}: ${message} (HTTP ${status})`);
  }
}

export function b64e(data: Buffer): string {
  return data.toString('base64url');
}

export function b64d(text: string): Buffer {
  return Buffer.from(text, 'base64url');
}

export function canonicalJson(obj: unknown): string {
  const check = (v: unknown): void => {
    if (typeof v === 'number' && !Number.isInteger(v)) {
      throw new TypeError('canonical_json rejects floats; use decimal strings or integers');
    }
    if (v && typeof v === 'object') {
      if (Array.isArray(v)) {
        for (const item of v) check(item);
      } else {
        for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
          if (!k) throw new TypeError('keys must be strings');
          check(val);
        }
      }
    }
  };
  check(obj);
  return JSON.stringify(sortDeep(obj));
}

function sortDeep(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortDeep);
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v as Record<string, unknown>).sort()) {
      out[k] = sortDeep((v as Record<string, unknown>)[k]);
    }
    return out;
  }
  return v;
}

/** Build a Node KeyObject from raw base64url Ed25519 key material. */
export function privateKeyObject(privateKeyB64: string): crypto.KeyObject {
  const raw = b64d(privateKeyB64);
  if (raw.length !== 32) throw new Error('invalid Ed25519 private key length');
  // Wrap raw 32-byte seed in PKCS#8 prefix for Ed25519 (RFC 8410)
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  return crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, raw]), format: 'der', type: 'pkcs8' });
}

export function signBytes(privObj: crypto.KeyObject, message: string | Buffer): string {
  const buf = typeof message === 'string' ? Buffer.from(message, 'utf8') : message;
  return crypto.sign(null, buf, privObj).toString('base64url');
}

export function verifyBytes(publicKeyB64: string, message: string | Buffer, signatureB64: string): boolean {
  try {
    const raw = b64d(publicKeyB64);
    const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
    const pub = crypto.createPublicKey({ key: Buffer.concat([spkiPrefix, raw]), format: 'der', type: 'spki' });
    const buf = typeof message === 'string' ? Buffer.from(message, 'utf8') : message;
    return crypto.verify(null, buf, pub, b64d(signatureB64));
  } catch {
    return false;
  }
}

export function generateLocalKeypair(): { public_key: string; private_key: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  const privRaw = privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32);
  return { public_key: b64e(pubRaw), private_key: b64e(privRaw) };
}

export function nowIso(): string {
  return new Date().toISOString().replace(/Z$/, 'Z');
}

export function signRequestPayload(
  creds: AgentCredentials,
  action: string,
  resource: string,
  opts: {
    params?: Record<string, unknown>;
    amount?: string | null;
    currency?: string | null;
    purpose?: string | null;
    environment?: string | null;
    approval_id?: string | null;
    capability_id?: string | null;
    nonce?: string;
    timestamp?: string;
  } = {}
): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    agent_id: creds.agent_id,
    key_id: creds.key_id,
    timestamp: opts.timestamp ?? nowIso(),
    nonce: opts.nonce ?? crypto.randomBytes(16).toString('hex'),
    action,
    resource,
    params: opts.params ?? {},
    amount: opts.amount ?? null,
    currency: opts.currency ?? null,
    purpose: opts.purpose ?? null,
    environment: opts.environment ?? null,
    approval_id: opts.approval_id ?? null,
    capability_id: opts.capability_id ?? null,
  };
  const message = REQUEST_DOMAIN + canonicalJson(payload);
  payload.signature = signBytes(privateKeyObject(creds.private_key), message);
  return payload;
}

export function decodeCapabilityToken(token: string): Record<string, any> {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'apcap') throw new Error('malformed capability token');
  return JSON.parse(b64d(parts[1]).toString('utf8'));
}

export function encodeCapabilityToken(payload: Record<string, unknown>, privateKeyB64: string): string {
  const body = b64e(Buffer.from(canonicalJson(payload), 'utf8'));
  const sig = signBytes(privateKeyObject(privateKeyB64), CAPABILITY_DOMAIN + canonicalJson(payload));
  return `apcap.${body}.${sig}`;
}

export class AgentPassportClient {
  public baseUrl: string;
  public sessionToken: string | null;
  public apiKey: string | null;

  constructor(opts: { baseUrl?: string; sessionToken?: string | null; apiKey?: string | null } = {}) {
    this.baseUrl = (opts.baseUrl ?? 'http://127.0.0.1:8000').replace(/\/+$/, '');
    this.sessionToken = opts.sessionToken ?? null;
    this.apiKey = opts.apiKey ?? null;
  }

  private headers(auth: boolean): Record<string, string> {
    const out: Record<string, string> = { 'content-type': 'application/json' };
    if (auth) {
      const token = this.sessionToken ?? this.apiKey;
      if (token) out['authorization'] = `Bearer ${token}`;
    }
    return out;
  }

  private async call(
    method: string,
    path: string,
    body?: unknown,
    auth = true,
    expectOk = true
  ): Promise<{ status: number; data: Record<string, any> }> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: this.headers(auth),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let data: Record<string, any> = {};
    try {
      data = (await res.json()) as Record<string, any>;
    } catch {
      data = { raw: '' };
    }
    if (expectOk && res.status >= 400) {
      const err = data.error ?? {};
      throw new ApiError(res.status, err.code ?? 'error', err.message ?? `HTTP ${res.status}`, err.detail);
    }
    return { status: res.status, data };
  }

  static async registerOrg(
    baseUrl: string,
    opts: { orgName: string; email: string; password: string; name: string }
  ): Promise<AgentPassportClient> {
    const client = new AgentPassportClient({ baseUrl });
    const { data } = await client.call(
      'POST',
      '/api/v1/auth/register',
      { org_name: opts.orgName, email: opts.email, password: opts.password, name: opts.name },
      false
    );
    client.sessionToken = data.session_token;
    return client;
  }

  async login(email: string, password: string): Promise<this> {
    const { data } = await this.call('POST', '/api/v1/auth/login', { email, password }, false);
    this.sessionToken = data.session_token;
    return this;
  }

  async me(): Promise<Record<string, any>> {
    return (await this.call('GET', '/api/v1/auth/me')).data;
  }

  async createTool(
    name: string,
    opts: { handler_type?: 'builtin' | 'http'; description?: string; config?: Record<string, unknown>; risk_level?: string } = {}
  ): Promise<Record<string, any>> {
    return (
      await this.call('POST', '/api/v1/tools', {
        name,
        handler_type: opts.handler_type ?? 'builtin',
        description: opts.description ?? '',
        config: opts.config ?? {},
        risk_level: opts.risk_level ?? 'medium',
      })
    ).data;
  }

  async registerAgent(opts: {
    name: string;
    description?: string;
    framework?: string;
    model?: string;
    model_version?: string;
    runtime_env?: string;
    labels?: string[];
    metadata?: Record<string, unknown>;
    public_key?: string;
    activate?: boolean;
  }): Promise<AgentRegistration> {
    const { data } = await this.call('POST', '/api/v1/agents', opts);
    const agentId = String((data.agent as Record<string, any>)?.id ?? data.agent_id ?? '');
    return { ...(data as AgentRegistration), agent_id: agentId };
  }

  async getAgent(agentId: string): Promise<Record<string, any>> {
    return (await this.call('GET', `/api/v1/agents/${agentId}`)).data;
  }

  async listAgents(): Promise<Record<string, any>[]> {
    return (await this.call('GET', '/api/v1/agents')).data.agents;
  }

  async revokeAgent(agentId: string, reason = ''): Promise<Record<string, any>> {
    return (await this.call('POST', `/api/v1/agents/${agentId}/revoke`, { reason })).data;
  }

  async suspendAgent(agentId: string, reason = ''): Promise<Record<string, any>> {
    return (await this.call('POST', `/api/v1/agents/${agentId}/suspend`, { reason })).data;
  }

  async activateAgent(agentId: string): Promise<Record<string, any>> {
    return (await this.call('POST', `/api/v1/agents/${agentId}/activate`)).data;
  }

  async issueCapability(
    subjectAgentId: string,
    actions: string[],
    resources: string[],
    constraints: Record<string, unknown> = {},
    expiresInSeconds = 3600,
    maxDepth = 0
  ): Promise<Record<string, any>> {
    return (
      await this.call('POST', '/api/v1/capabilities', {
        subject_agent_id: subjectAgentId,
        actions,
        resources,
        constraints,
        expires_in_seconds: expiresInSeconds,
        max_depth: maxDepth,
      })
    ).data;
  }

  async createPolicy(name: string, definition: Record<string, unknown>): Promise<Record<string, any>> {
    return (await this.call('POST', '/api/v1/policies', { name, definition })).data;
  }

  async simulate(payload: Record<string, unknown>): Promise<Record<string, any>> {
    return (await this.call('POST', '/api/v1/policies/simulate', payload)).data;
  }

  async execute(
    creds: AgentCredentials,
    req: {
      action: string;
      resource: string;
      params?: Record<string, unknown>;
      amount?: string | null;
      currency?: string | null;
      purpose?: string | null;
      environment?: string | null;
      approval_id?: string | null;
      capability_id?: string | null;
      nonce?: string;
      timestamp?: string;
    }
  ): Promise<ExecutionResult> {
    const body = signRequestPayload(creds, req.action, req.resource, req);
    const { status, data } = await this.call('POST', '/v1/gateway/execute', body, false, false);
    return { status_code: status, data };
  }

  async verifyReceipt(receipt: Record<string, unknown>): Promise<Record<string, any>> {
    return (await this.call('POST', '/v1/gateway/receipts/verify', { receipt }, false)).data;
  }

  async verifyEvidence(): Promise<Record<string, any>> {
    return (await this.call('GET', '/api/v1/evidence/verify')).data;
  }

  async listDecisions(): Promise<Record<string, any>[]> {
    return (await this.call('GET', '/api/v1/decisions')).data.decisions;
  }

  async getTrust(agentId: string): Promise<Record<string, any>> {
    return (await this.call('GET', `/api/v1/agents/${agentId}/trust`)).data;
  }
}

export default AgentPassportClient;
