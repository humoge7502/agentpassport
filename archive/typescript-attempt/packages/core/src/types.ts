// Canonical domain types for AgentPassport

export type AgentStatus = 'PENDING' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED' | 'ARCHIVED';
export type OrgRole = 'OWNER' | 'ADMIN' | 'SECURITY_ENGINEER' | 'ANALYST' | 'AUDITOR' | 'VIEWER';
export type DecisionOutcome = 'ALLOW' | 'DENY' | 'HUMAN_APPROVAL' | 'REVERIFY' | 'UNKNOWN';
export type PermissionAction = 'read' | 'write' | 'execute' | 'admin' | '*';

export interface Principal {
  userId: string;
  orgId: string;
  email: string;
  role: OrgRole;
  sessionId?: string;
  authMethod: 'password' | 'oidc' | 'saml' | 'scim' | 'api_key' | 'system';
  mfaVerified?: boolean;
}

export interface Org {
  id: string;
  name: string;
  slug: string;
  plan: 'free' | 'developer' | 'startup' | 'business' | 'enterprise';
  domain?: string;
  createdAt: string;
  updatedAt: string;
  metadata?: Record<string, unknown>;
}

export interface User {
  id: string;
  orgId: string;
  email: string;
  name: string;
  role: OrgRole;
  status: 'ACTIVE' | 'SUSPENDED' | 'INVITED';
  mfaEnabled: boolean;
  externalId?: string;
  idpProvider?: 'local' | 'oidc' | 'saml' | 'scim';
  createdAt: string;
  lastLoginAt?: string;
}

export interface Issuer {
  id: string;
  orgId: string;
  name: string;
  kind: 'org_authority' | 'external' | 'platform';
  publicKeyPem: string;
  keyId: string;
  trustedByOrgs?: string[];
  status: 'ACTIVE' | 'DEPRECATED' | 'REVOKED';
  reliabilityScore: number;
  createdAt: string;
}

export interface Agent {
  id: string;
  orgId: string;
  issuerId: string;
  name: string;
  description?: string;
  ownerUserId: string;
  status: AgentStatus;
  framework?: string;
  model?: string;
  modelVersion?: string;
  systemPromptHash?: string;
  configHash?: string;
  runtimeEnv?: string;
  publicKeyPem: string;
  keyId: string;
  previousKeyId?: string;
  keyRotatedAt?: string;
  epochNumber: number;
  trustScore: number;
  trustConfidence: number;
  metadata?: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  revokedAt?: string;
  revocationReason?: string;
}

export interface Capability {
  id: string;
  orgId: string;
  agentId: string;
  name: string;
  tool?: string;
  api?: string;
  resource: string;
  actions: PermissionAction[];
  timeWindow?: { notBefore?: string; notAfter?: string };
  monetaryLimit?: { amount: number; currency: string; period?: string };
  geoRestrictions?: string[];
  envRestrictions?: string[];
  purpose?: string;
  requiresHumanApproval?: boolean;
  maxDelegationDepth?: number;
  status: 'ACTIVE' | 'REVOKED' | 'EXPIRED';
  policyVersion: string;
  createdAt: string;
}

export interface Delegation {
  id: string;
  orgId: string;
  delegatorAgentId: string;
  delegateeAgentId: string;
  capabilityNames: string[];
  depth: number;
  maxDepth: number;
  expiresAt: string;
  status: 'ACTIVE' | 'REVOKED' | 'EXPIRED';
  signature: string;
  parentDelegationId?: string;
  purpose: string;
  createdAt: string;
  revokedAt?: string;
}

export interface PolicyRule {
  id: string;
  effect: 'ALLOW' | 'DENY';
  capability: string; // glob/exact
  resource?: string; // glob/exact
  actions?: PermissionAction[];
  conditions?: {
    minTrustScore?: number;
    maxDelegationDepth?: number;
    requireHumanApproval?: boolean;
    requireReverify?: boolean;
    allowedEnv?: string[];
    allowedCountries?: string[];
    purpose?: string;
    [key: string]: unknown;
  };
  reasonCode: string;
  description: string;
}

export interface Policy {
  id: string;
  orgId: string;
  name: string;
  version: string;
  rules: PolicyRule[];
  status: 'ACTIVE' | 'DRAFT' | 'ARCHIVED';
  failClosed: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AuthorizationRequest {
  orgId: string;
  agentId: string;
  capability: string;
  resource: string;
  action: PermissionAction;
  purpose?: string;
  environment?: string;
  country?: string;
  amount?: { amount: number; currency: string };
  delegationChain?: string[];
  promptHash?: string;
  context?: Record<string, unknown>;
}

export interface AuthorizationDecision {
  decisionId: string;
  agentId: string;
  orgId: string;
  requestedCapability: string;
  requestedResource: string;
  requestedAction: PermissionAction;
  decision: DecisionOutcome;
  policyId?: string;
  policyVersion?: string;
  reasonCodes: string[];
  explanation: string;
  evidenceIds: string[];
  trustSnapshot: TrustSnapshot;
  decidedAt: string;
  expiresAt: string;
  enforcementStatus: 'ENFORCED' | 'SIMULATED' | 'PENDING_APPROVAL';
  approvalId?: string;
  matchedRules: string[];
}

export interface ExecutionReceipt {
  id: string;
  decisionId: string;
  orgId: string;
  agentId: string;
  tool: string;
  resource: string;
  action: string;
  inputHash: string;
  outputHash: string;
  status: 'SUCCEEDED' | 'FAILED' | 'DENIED';
  latencyMs: number;
  policyVersion?: string;
  delegationChain: string[];
  timestamp: string;
  signature?: string;
  signerKeyId?: string;
  evidenceId?: string;
}

export interface EvidenceRecord {
  id: string;
  orgId: string;
  sequence: number;
  eventType: string;
  agentId?: string;
  actorId?: string;
  provenanceLevel: 1 | 2 | 3 | 4; // 1=agent-reported, 2=platform-observed, 3=tool-confirmed, 4=independently-verified
  payload: Record<string, unknown>;
  payloadHash: string;
  prevHash: string;
  recordHash: string;
  signature: string;
  signerKeyId: string;
  issuerId: string;
  timestamp: string;
  retentionUntil?: string;
}

export interface TrustDimensionScore {
  dimension: string;
  score: number; // 0..1
  confidence: number; // 0..1
  weight: number;
  sampleCount: number;
  evidenceIds: string[];
  updatedAt: string;
  methodology: string;
  limitations: string;
}

export interface TrustSnapshot {
  agentId: string;
  compositeScore: number; // 0..1
  confidence: number; // 0..1
  uncertainty: number; // standard error
  epoch: number;
  dimensions: Record<string, TrustDimensionScore>;
  recencyFactor: number;
  capabilityConditioned?: Record<string, number>;
  evaluatedAt: string;
  explanation: string[];
}

export interface TrustEpoch {
  id: string;
  agentId: string;
  orgId: string;
  epochNumber: number;
  trigger: string;
  continuityStatus: 'FULL_CONTINUITY' | 'PARTIAL_CONTINUITY' | 'REVERIFY_REQUIRED' | 'FULL_REASSESSMENT';
  fingerprintBefore: string;
  fingerprintAfter: string;
  continuityScore: number;
  requiresHumanApproval: boolean;
  notes: string;
  createdAt: string;
}

export interface ApprovalRecord {
  id: string;
  orgId: string;
  decisionId: string;
  agentId: string;
  requestedCapability: string;
  requestedResource: string;
  requestedAction: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED';
  requestedAt: string;
  expiresAt: string;
  reviewedBy?: string;
  reviewedAt?: string;
  reason?: string;
}

export interface UsageMeter {
  orgId: string;
  month: string; // YYYY-MM
  protectedExecutions: number;
  agents: number;
  gatewayRequests: number;
  evidenceRecords: number;
}

export interface PlanLimits {
  plan: Org['plan'];
  monthlyPriceUsd: number;
  maxAgents: number;
  maxExecutionsPerMonth: number;
  maxEvidenceRetentionDays: number;
  gatewayRequestsPerMinute: number;
  ssoEnabled: boolean;
  scimEnabled: boolean;
  federationEnabled: boolean;
  advancedEvidenceRetention: boolean;
}
