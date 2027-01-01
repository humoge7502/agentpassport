import { randomId, signBytes, verifyBytes } from './crypto.js';
import { PLAN_LIMITS, currentMonthKey } from './billing.js';
import type { ApprovalRecord, EvidenceRecord, ExecutionReceipt, Org, PlanLimits, TrustSnapshot } from './types.js';

export interface ScimUserPayload {
  externalId: string;
  userName: string;
  displayName: string;
  active: boolean;
  role: string;
}

export interface SsoConfig {
  provider: 'oidc' | 'saml';
  issuerUrl?: string;
  entityId?: string;
  clientId?: string;
  metadataUrl?: string;
  mode: 'mock' | 'production';
}

export function validateSsoConfig(cfg: SsoConfig): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (cfg.mode === 'production') {
    if (cfg.provider === 'oidc') {
      if (!cfg.issuerUrl) errors.push('oidc_missing_issuerUrl');
      if (!cfg.clientId) errors.push('oidc_missing_clientId');
    } else {
      if (!cfg.entityId) errors.push('saml_missing_entityId');
      if (!cfg.metadataUrl) errors.push('saml_missing_metadataUrl');
    }
  }
  return { valid: errors.length === 0, errors };
}

export function parseScimPatchOps(ops: Array<{ op: string; path?: string; value?: unknown }>): {
  valid: boolean;
  changes: Array<{ path: string; value: unknown }>;
} {
  const changes: Array<{ path: string; value: unknown }> = [];
  for (const op of ops) {
    const normalized = op.op.toLowerCase();
    if (normalized !== 'add' && normalized !== 'replace' && normalized !== 'remove') {
      return { valid: false, changes: [] };
    }
    if (op.path) changes.push({ path: op.path, value: op.value });
  }
  return { valid: true, changes };
}

export interface SignedWebhook {
  id: string;
  orgId: string;
  event: string;
  payload: Record<string, unknown>;
  signature: string;
  timestamp: string;
}

export function signWebhookPayload(payload: Record<string, unknown>, secret: string): string {
  return signBytes(JSON.stringify(payload), secret);
}

export function verifyWebhookSignature(payload: Record<string, unknown>, signature: string, publicKeyPem: string): boolean {
  return verifyBytes(JSON.stringify(payload), signature, publicKeyPem);
}

export interface QuotaCheckResult {
  allowed: boolean;
  reasonCodes: string[];
  limits: PlanLimits;
}

export function checkPlanQuota(input: {
  plan: Org['plan'];
  agentCount: number;
  monthlyExecutions: number;
}): QuotaCheckResult {
  const limits = PLAN_LIMITS[input.plan];
  const reasons: string[] = [];
  if (input.agentCount > limits.maxAgents) reasons.push('PLAN_AGENT_LIMIT_EXCEEDED');
  if (input.monthlyExecutions > limits.maxExecutionsPerMonth) reasons.push('PLAN_EXECUTION_LIMIT_EXCEEDED');
  return { allowed: reasons.length === 0, reasonCodes: reasons, limits };
}

export interface RetentionPolicyResult {
  retentionDays: number;
  expiresAt: string;
  canExport: boolean;
}

export function computeRetentionPolicy(plan: Org['plan'], createdAt: Date, now = new Date()): RetentionPolicyResult {
  const days = PLAN_LIMITS[plan].maxEvidenceRetentionDays;
  const expiresAt = new Date(createdAt.getTime() + days * 86400 * 1000).toISOString();
  return {
    retentionDays: days,
    expiresAt,
    canExport: true,
  };
}

export function enforceDeletionWorkflow(records: EvidenceRecord[], now = new Date()): EvidenceRecord[] {
  return records.filter((r) => !r.retentionUntil || new Date(r.retentionUntil) > now);
}

export function summarizeUsage(input: {
  orgId: string;
  month?: string;
  protectedExecutions: number;
  gatewayRequests: number;
  evidenceRecords: number;
  agents: number;
}): { orgId: string; month: string; protectedExecutions: number; gatewayRequests: number; evidenceRecords: number; agents: number } {
  return {
    orgId: input.orgId,
    month: input.month ?? currentMonthKey(),
    protectedExecutions: input.protectedExecutions,
    gatewayRequests: input.gatewayRequests,
    evidenceRecords: input.evidenceRecords,
    agents: input.agents,
  };
}

export function createInvoiceRecord(orgId: string, plan: Org['plan'], period: string) {
  const limits = PLAN_LIMITS[plan];
  return {
    id: randomId('inv'),
    orgId,
    plan,
    period,
    amountUsd: limits.monthlyPriceUsd,
    status: plan === 'enterprise' ? 'CUSTOM_CONTRACT' : 'DRAFT',
    provider: 'disabled',
    createdAt: new Date().toISOString(),
  };
}

export type { ApprovalRecord, ExecutionReceipt, TrustSnapshot };
