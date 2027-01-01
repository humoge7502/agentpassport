import crypto from 'node:crypto';
import { randomId } from './crypto.js';
import type { DecisionOutcome, ExecutionReceipt } from './types.js';

export interface GatewayConfig {
  failClosed: boolean;
  maxBodyBytes: number;
  requestTimeoutMs: number;
  rateLimitPerMinute: number;
  circuitBreakerFailureThreshold: number;
  circuitBreakerResetMs: number;
}

export const DEFAULT_GATEWAY_CONFIG: GatewayConfig = {
  failClosed: true,
  maxBodyBytes: 1024 * 1024, // 1MB
  requestTimeoutMs: 5000,
  rateLimitPerMinute: 600,
  circuitBreakerFailureThreshold: 5,
  circuitBreakerResetMs: 30000,
};

export class CircuitBreaker {
  private failures = 0;
  private openedAt = 0;
  private readonly threshold: number;
  private readonly resetMs: number;

  constructor(threshold = 5, resetMs = 30000) {
    this.threshold = threshold;
    this.resetMs = resetMs;
  }

  isOpen(now = Date.now()): boolean {
    if (this.openedAt === 0) return false;
    if (now - this.openedAt >= this.resetMs) {
      this.openedAt = 0;
      this.failures = 0;
      return false;
    }
    return true;
  }

  recordSuccess(): void {
    this.failures = 0;
    this.openedAt = 0;
  }

  recordFailure(now = Date.now()): void {
    this.failures += 1;
    if (this.failures >= this.threshold) {
      this.openedAt = now;
    }
  }

  getState(): { open: boolean; failures: number; openedAt: number } {
    return { open: this.isOpen(), failures: this.failures, openedAt: this.openedAt };
  }
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(private readonly defaultLimitPerMinute = 600) {}

  allow(key: string, limitPerMinute?: number, now = Date.now()): { allowed: boolean; remaining: number; retryAfterMs: number } {
    const limit = limitPerMinute ?? this.defaultLimitPerMinute;
    const windowStart = now - 60_000;
    const list = (this.buckets.get(key) ?? []).filter((t) => t > windowStart);
    if (list.length >= limit) {
      const oldest = list[0];
      this.buckets.set(key, list);
      return { allowed: false, remaining: 0, retryAfterMs: Math.max(1000, oldest + 60_000 - now) };
    }
    list.push(now);
    this.buckets.set(key, list);
    return { allowed: true, remaining: Math.max(0, limit - list.length), retryAfterMs: 0 };
  }

  reset(key?: string): void {
    if (key) this.buckets.delete(key);
    else this.buckets.clear();
  }
}

export interface SignedRequestEnvelope {
  agentId: string;
  orgId: string;
  method: string;
  path: string;
  bodyHash: string;
  timestamp: string;
  nonce: string;
  signature: string;
}

export function createRequestSigningPayload(env: Omit<SignedRequestEnvelope, 'signature'>): string {
  return `${env.orgId}:${env.agentId}:${env.method.toUpperCase()}:${env.path}:${env.bodyHash}:${env.timestamp}:${env.nonce}`;
}

export function bodyDigest(body: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(body ?? {})).digest('hex');
}

/**
 * Replay-protection tracker with bounded window.
 */
export class ReplayProtector {
  private readonly seen = new Map<string, number>();
  private readonly windowMs: number;

  constructor(windowMs = 5 * 60 * 1000) {
    this.windowMs = windowMs;
  }

  checkAndRecord(nonce: string, timestampIso: string, now = Date.now()): { ok: boolean; reason?: string } {
    this.prune(now);
    const ts = Date.parse(timestampIso);
    if (Number.isNaN(ts)) return { ok: false, reason: 'invalid_timestamp' };
    if (Math.abs(now - ts) > this.windowMs) return { ok: false, reason: 'timestamp_outside_window' };
    if (this.seen.has(nonce)) return { ok: false, reason: 'replay_nonce_reused' };
    this.seen.set(nonce, now + this.windowMs);
    return { ok: true };
  }

  private prune(now: number): void {
    for (const [nonce, exp] of this.seen.entries()) {
      if (exp <= now) this.seen.delete(nonce);
    }
  }

  clear(): void {
    this.seen.clear();
  }
}

export interface ToolAdapter {
  name: string;
  execute(input: {
    capability: string;
    resource: string;
    action: string;
    args: Record<string, unknown>;
    agentId: string;
    orgId: string;
    decisionId: string;
  }): Promise<{ output: Record<string, unknown>; confirmed?: boolean; latencyMs?: number }>;
}

export class ProtectedToolRegistry {
  private readonly tools = new Map<string, ToolAdapter>();

  register(tool: ToolAdapter): void {
    this.tools.set(tool.name, tool);
  }

  get(name: string): ToolAdapter | undefined {
    return this.tools.get(name);
  }

  list(): string[] {
    return [...this.tools.keys()];
  }
}

export function buildReceipt(params: {
  decisionId: string;
  orgId: string;
  agentId: string;
  tool: string;
  resource: string;
  action: string;
  input: unknown;
  output: unknown;
  status: ExecutionReceipt['status'];
  latencyMs: number;
  policyVersion?: string;
  delegationChain?: string[];
}): ExecutionReceipt {
  return {
    id: randomId('rcp'),
    decisionId: params.decisionId,
    orgId: params.orgId,
    agentId: params.agentId,
    tool: params.tool,
    resource: params.resource,
    action: params.action,
    inputHash: bodyDigest(params.input),
    outputHash: bodyDigest(params.output),
    status: params.status,
    latencyMs: params.latencyMs,
    policyVersion: params.policyVersion,
    delegationChain: params.delegationChain ?? [],
    timestamp: new Date().toISOString(),
  };
}

export type { DecisionOutcome };
