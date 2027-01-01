import type { Capability, Delegation } from './types.js';

export interface DelegationValidationInput {
  delegatorCapabilities: Capability[];
  delegation: Omit<Delegation, 'id' | 'signature'>;
  chain: Array<{ id: string; delegatorAgentId: string; delegateeAgentId: string }>;
  requestedCapability?: string;
  now?: Date;
}

export interface DelegationValidationResult {
  valid: boolean;
  effectiveDepth: number;
  reasonCodes: string[];
  explanation: string;
}

/**
 * Validates delegation constraints:
 * - Active and not expired
 * - No cycles (delegation loops)
 * - Depth within maxDepth
 * - Cannot escalate privileges beyond delegator's capability grant
 * - Requested capability must be in delegated subset
 */
export function validateDelegation(input: DelegationValidationInput): DelegationValidationResult {
  const now = input.now ?? new Date();
  const reasons: string[] = [];

  if (input.delegation.status !== 'ACTIVE') {
    reasons.push('DELEGATION_NOT_ACTIVE');
  }
  if (new Date(input.delegation.expiresAt) <= now) {
    reasons.push('DELEGATION_EXPIRED');
  }
  if (input.delegation.depth > input.delegation.maxDepth) {
    reasons.push('DELEGATION_DEPTH_EXCEEDED');
  }
  if (input.delegation.depth > 5) {
    reasons.push('DELEGATION_EXCESSIVE_DEPTH');
  }

  // Loop detection
  const seenAgents = new Set<string>();
  for (const link of input.chain) {
    if (link.delegatorAgentId === link.delegateeAgentId) {
      reasons.push('DELEGATION_SELF_LOOP');
    }
    if (seenAgents.has(link.delegateeAgentId)) {
      reasons.push('DELEGATION_LOOP_DETECTED');
    }
    seenAgents.add(link.delegatorAgentId);
    if (link.delegateeAgentId === input.chain[0]?.delegatorAgentId) {
      reasons.push('DELEGATION_CYCLE_DETECTED');
    }
  }

  // Privilege escalation guard: delegated capabilities must be subset of delegator's active capabilities
  const delegatorCapNames = new Set(
    input.delegatorCapabilities.filter((c) => c.status === 'ACTIVE').map((c) => c.name)
  );
  for (const capName of input.delegation.capabilityNames) {
    if (!delegatorCapNames.has(capName) && !delegatorCapNames.has('*')) {
      reasons.push('PRIVILEGE_ESCALATION_ATTEMPT');
    }
  }

  if (input.requestedCapability && !input.delegation.capabilityNames.includes(input.requestedCapability)) {
    reasons.push('REQUESTED_CAPABILITY_NOT_DELEGATED');
  }

  const valid = reasons.length === 0;
  return {
    valid,
    effectiveDepth: input.delegation.depth,
    reasonCodes: reasons,
    explanation: valid
      ? `Delegation valid at depth ${input.delegation.depth}/${input.delegation.maxDepth}`
      : `Delegation rejected: ${reasons.join(', ')}`,
  };
}

export interface AuthorityChainEntry {
  agentId: string;
  delegationId?: string;
  capability: string;
  depth: number;
  expiresAt?: string;
}

export function resolveAuthorityChain(
  delegations: Delegation[],
  delegatorCapsByAgent: Map<string, Capability[]>,
  targetAgentId: string,
  requestedCapability: string,
  now = new Date(),
  maxDepth = 4
): { valid: boolean; chain: AuthorityChainEntry[]; reasons: string[] } {
  const reasons: string[] = [];
  const chain: AuthorityChainEntry[] = [];
  const visited = new Set<string>([targetAgentId]);
  let current = targetAgentId;

  for (let depth = 1; depth <= maxDepth; depth++) {
    const d = delegations.find(
      (x) =>
        x.delegateeAgentId === current &&
        x.status === 'ACTIVE' &&
        new Date(x.expiresAt) > now &&
        x.capabilityNames.includes(requestedCapability)
    );
    if (!d) break;
    if (visited.has(d.delegatorAgentId)) {
      reasons.push('DELEGATION_LOOP_DETECTED');
      return { valid: false, chain, reasons };
    }
    visited.add(d.delegatorAgentId);
    const delegatorCaps = delegatorCapsByAgent.get(d.delegatorAgentId) ?? [];
    const check = validateDelegation({
      delegatorCapabilities: delegatorCaps,
      delegation: d,
      chain: [{ id: d.id, delegatorAgentId: d.delegatorAgentId, delegateeAgentId: d.delegateeAgentId }],
      requestedCapability,
      now,
    });
    if (!check.valid) {
      reasons.push(...check.reasonCodes);
      return { valid: false, chain, reasons };
    }
    chain.push({
      agentId: d.delegatorAgentId,
      delegationId: d.id,
      capability: requestedCapability,
      depth,
      expiresAt: d.expiresAt,
    });
    current = d.delegatorAgentId;
  }

  if (chain.length === 0) {
    return { valid: true, chain: [], reasons: [] };
  }
  return { valid: reasons.length === 0, chain, reasons };
}
