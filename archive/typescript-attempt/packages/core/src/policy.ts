import { randomId } from './crypto.js';
import type { AuthorizationDecision, AuthorizationRequest, Capability, Policy, PolicyRule, TrustSnapshot } from './types.js';

function matchGlob(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

export interface PolicyEngineInput {
  orgId: string;
  policy: Policy | null;
  agentStatus: string;
  agentId: string;
  capabilities: Capability[];
  delegationDepth: number;
  delegationValid: boolean;
  delegationChain: string[];
  request: AuthorizationRequest;
  trust: TrustSnapshot;
  now?: Date;
  simulated?: boolean;
}

export function evaluatePolicy(input: PolicyEngineInput): AuthorizationDecision {
  const now = input.now ?? new Date();
  const decidedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + 5 * 60 * 1000).toISOString();
  const reasonCodes: string[] = [];
  const matchedRules: string[] = [];
  const evidenceIds: string[] = [];

  const base = {
    decisionId: randomId('dec'),
    agentId: input.agentId,
    orgId: input.orgId,
    requestedCapability: input.request.capability,
    requestedResource: input.request.resource,
    requestedAction: input.request.action,
    policyId: input.policy?.id,
    policyVersion: input.policy?.version,
    evidenceIds,
    trustSnapshot: input.trust,
    decidedAt,
    expiresAt,
    enforcementStatus: (input.simulated ? 'SIMULATED' : 'ENFORCED') as 'ENFORCED' | 'SIMULATED',
  };

  const decide = (
    decision: AuthorizationDecision['decision'],
    explanation: string,
    extra?: Partial<AuthorizationDecision>
  ): AuthorizationDecision => ({
    ...base,
    decision,
    reasonCodes: [...new Set(reasonCodes)],
    explanation,
    matchedRules: [...new Set(matchedRules)],
    ...extra,
  });

  // 1. Hard identity lifecycle gates (cannot be overridden by trust)
  if (input.agentStatus === 'REVOKED') {
    reasonCodes.push('AGENT_REVOKED');
    return decide('DENY', 'Agent identity is REVOKED; all actions are unconditionally denied.');
  }
  if (input.agentStatus === 'SUSPENDED') {
    reasonCodes.push('AGENT_SUSPENDED');
    return decide('DENY', 'Agent identity is SUSPENDED; actions require administrative reinstatement.');
  }
  if (input.agentStatus === 'ARCHIVED') {
    reasonCodes.push('AGENT_ARCHIVED');
    return decide('DENY', 'Agent identity is ARCHIVED.');
  }
  if (input.agentStatus !== 'ACTIVE') {
    reasonCodes.push('AGENT_NOT_ACTIVE');
    return decide('DENY', `Agent status ${input.agentStatus} is not eligible for execution.`);
  }

  // 2. Delegation validity
  if (!input.delegationValid) {
    reasonCodes.push('DELEGATION_INVALID');
    return decide('DENY', 'Delegation chain invalid, expired, revoked, or exceeds max depth.');
  }

  // 3. Policy must exist (fail-closed default)
  if (!input.policy) {
    reasonCodes.push('NO_ACTIVE_POLICY');
    return decide('UNKNOWN', 'No active policy configured; failing closed (UNKNOWN never becomes ALLOW).');
  }

  const matchingRules = input.policy.rules.filter((r) => {
    if (!matchGlob(r.capability, input.request.capability)) return false;
    if (r.resource && !matchGlob(r.resource, input.request.resource)) return false;
    if (r.actions && !r.actions.includes('*') && !r.actions.includes(input.request.action)) return false;
    return true;
  });

  // 4. Explicit DENY always wins over TRUST and ALLOW
  const denyRule = matchingRules.find((r) => r.effect === 'DENY');
  if (denyRule) {
    matchedRules.push(denyRule.id);
    reasonCodes.push(denyRule.reasonCode || 'EXPLICIT_DENY');
    // Check conditional deny
    if (denyRule.conditions?.allowedEnv && input.request.environment && !denyRule.conditions.allowedEnv.includes(input.request.environment)) {
      reasonCodes.push('ENV_RESTRICTION_MATCHED');
    }
    return decide(
      'DENY',
      `Explicit deny rule "${denyRule.description || denyRule.reasonCode}" matched. Security prohibition overrides trust/reputation.`
    );
  }

  // 5. Capability grant check
  const matchingCap = input.capabilities.find((c) => {
    if (c.status !== 'ACTIVE') return false;
    if (!matchGlob(c.name, input.request.capability)) return false;
    if (!matchGlob(c.resource, input.request.resource)) return false;
    if (!c.actions.includes('*') && !c.actions.includes(input.request.action)) return false;
    if (c.timeWindow?.notAfter && new Date(c.timeWindow.notAfter) < now) return false;
    if (c.timeWindow?.notBefore && new Date(c.timeWindow.notBefore) > now) return false;
    if (c.envRestrictions?.length && input.request.environment && !c.envRestrictions.includes(input.request.environment)) {
      return false;
    }
    if (c.geoRestrictions?.length && input.request.country && !c.geoRestrictions.includes(input.request.country)) {
      return false;
    }
    if (c.monetaryLimit && input.request.amount) {
      if (input.request.amount.amount > c.monetaryLimit.amount) return false;
      if (input.request.amount.currency !== c.monetaryLimit.currency) return false;
    }
    if (c.maxDelegationDepth !== undefined && input.delegationDepth > c.maxDelegationDepth) return false;
    return true;
  });

  if (!matchingCap) {
    reasonCodes.push('CAPABILITY_NOT_GRANTED');
    return decide('DENY', 'No active capability grant satisfies capability, resource, action, and constraint bounds.');
  }
  evidenceIds.push(`cap:${matchingCap.id}`);

  // 6. Allow rule condition checks
  const allowRule = matchingRules.find((r) => r.effect === 'ALLOW' && (!r.conditions?.minTrustScore || input.trust.compositeScore >= r.conditions.minTrustScore));
  if (!allowRule && matchingRules.every((r) => r.effect !== 'ALLOW')) {
    reasonCodes.push('NO_ALLOW_RULE');
    return decide('DENY', 'No explicit ALLOW rule matched in active policy (default deny).');
  }

  const effectiveRule: PolicyRule | undefined = allowRule ?? matchingRules.find((r) => r.effect === 'ALLOW');
  if (effectiveRule) {
    matchedRules.push(effectiveRule.id);
    const cond = effectiveRule.conditions;
    if (cond?.requireReverify) {
      reasonCodes.push('REVERIFY_REQUIRED');
      return decide('REVERIFY', 'Policy requires credential re-verification before execution.');
    }
    if (cond?.minTrustScore !== undefined && input.trust.compositeScore < cond.minTrustScore) {
      reasonCodes.push('TRUST_BELOW_THRESHOLD');
      return decide('DENY', `Trust score ${input.trust.compositeScore.toFixed(3)} below policy threshold ${cond.minTrustScore}.`);
    }
    if (cond?.allowedEnv && input.request.environment && !cond.allowedEnv.includes(input.request.environment)) {
      reasonCodes.push('ENV_NO_CONSTRAINT');
      return decide('DENY', `Environment "${input.request.environment}" not allowed by policy.`);
    }
    if (cond?.allowedCountries && input.request.country && !cond.allowedCountries.includes(input.request.country)) {
      reasonCodes.push('GEO_RESTRICTED');
      return decide('DENY', `Country "${input.request.country}" not permitted.`);
    }
  }

  if (matchingCap.requiresHumanApproval || effectiveRule?.conditions?.requireHumanApproval) {
    reasonCodes.push('HUMAN_APPROVAL_REQUIRED');
    const approvalId = randomId('apr');
    return decide('HUMAN_APPROVAL', 'Capability or policy requires explicit human approval before execution.', {
      approvalId,
      enforcementStatus: 'PENDING_APPROVAL',
    });
  }

  reasonCodes.push('POLICY_ALLOW', 'CAPABILITY_GRANTED');
  return decide('ALLOW', `Capability "${matchingCap.name}" granted and policy rule "${effectiveRule?.id ?? 'default'}" allowed action.`);
}
