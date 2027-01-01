import { signBytes, verifyBytes, sha256Hex, canonicalize } from './crypto.js';

export interface A2AAgentCard {
  protocolVersion: '0.3';
  name: string;
  description: string;
  url: string;
  agentId: string;
  orgId: string;
  issuerId: string;
  publicKeyPem: string;
  keyId: string;
  capabilities: string[];
  trustScore: number;
  epoch: number;
  signature: string;
}

export interface FederationPeer {
  id: string;
  orgId: string;
  peerOrgName: string;
  peerIssuerUrl: string;
  peerPublicKeyPem: string;
  trustPolicy: FederationTrustPolicy;
  status: 'ACTIVE' | 'REVOKED';
  createdAt: string;
}

export interface FederationTrustPolicy {
  allowedCapabilities: string[];
  maxDelegationDepth: number;
  minIssuerReliability: number;
  requireEvidenceSignature: boolean;
  requireHumanApprovalForWrite: boolean;
}

export interface CrossOrgDelegationVerification {
  valid: boolean;
  peerTrusted: boolean;
  reasonCodes: string[];
  provenance: Array<{ issuerId: string; signatureValid: boolean; originOrg?: string }>;
}

export function signAgentCard(card: Omit<A2AAgentCard, 'signature'>, privateKeyPem: string): A2AAgentCard {
  const unsigned = { ...card };
  const payload = canonicalize({
    protocolVersion: unsigned.protocolVersion,
    name: unsigned.name,
    url: unsigned.url,
    agentId: unsigned.agentId,
    orgId: unsigned.orgId,
    issuerId: unsigned.issuerId,
    keyId: unsigned.keyId,
    capabilities: unsigned.capabilities,
  });
  const signature = signBytes(payload, privateKeyPem);
  return { ...unsigned, signature };
}

export function verifyAgentCard(card: A2AAgentCard): { valid: boolean; reason?: string } {
  const payload = canonicalize({
    protocolVersion: card.protocolVersion,
    name: card.name,
    url: card.url,
    agentId: card.agentId,
    orgId: card.orgId,
    issuerId: card.issuerId,
    keyId: card.keyId,
    capabilities: card.capabilities,
  });
  const ok = verifyBytes(payload, card.signature, card.publicKeyPem);
  return ok ? { valid: true } : { valid: false, reason: 'agent_card_signature_invalid' };
}

/**
 * Verifies a cross-organisation delegation envelope against local org trust policy.
 * Unknown issuers are NEVER auto-trusted.
 */
export function verifyCrossOrgDelegation(input: {
  localOrgId: string;
  peer: FederationPeer | undefined;
  issuerId: string;
  issuerReliability: number;
  requestedCapability: string;
  delegationDepth: number;
  action: 'read' | 'write' | 'execute' | 'admin' | '*';
  evidenceSignature: string;
  evidencePayload: string;
  evidencePublicKeyPem: string;
}): CrossOrgDelegationVerification {
  const reasons: string[] = [];
  const provenance: CrossOrgDelegationVerification['provenance'] = [];

  if (!input.peer || input.peer.status !== 'ACTIVE') {
    reasons.push('UNKNOWN_OR_REVOKED_FEDERATION_PEER');
    return { valid: false, peerTrusted: false, reasonCodes: reasons, provenance };
  }
  if (input.peer.orgId !== input.localOrgId) {
    reasons.push('CROSS_ORG_POLICY_SCOPE_MISMATCH');
  }

  const sigOk = verifyBytes(input.evidencePayload, input.evidenceSignature, input.evidencePublicKeyPem);
  provenance.push({ issuerId: input.issuerId, signatureValid: sigOk, originOrg: input.peer.peerOrgName });
  if (input.peer.trustPolicy.requireEvidenceSignature && !sigOk) {
    reasons.push('EVIDENCE_SIGNATURE_INVALID');
  }

  if (input.issuerReliability < input.peer.trustPolicy.minIssuerReliability) {
    reasons.push('ISSUER_RELIABILITY_BELOW_THRESHOLD');
  }
  if (
    input.peer.trustPolicy.allowedCapabilities.length > 0 &&
    !input.peer.trustPolicy.allowedCapabilities.includes('*') &&
    !input.peer.trustPolicy.allowedCapabilities.includes(input.requestedCapability)
  ) {
    reasons.push('CAPABILITY_NOT_PERMITTED_BY_FEDERATION_POLICY');
  }
  if (input.delegationDepth > input.peer.trustPolicy.maxDelegationDepth) {
    reasons.push('DELEGATION_DEPTH_EXCEEDS_FEDERATION_POLICY');
  }
  if (input.action === 'write' && input.peer.trustPolicy.requireHumanApprovalForWrite) {
    reasons.push('FEDERATION_WRITE_REQUIRES_HUMAN_APPROVAL');
  }

  return {
    valid: reasons.length === 0,
    peerTrusted: true,
    reasonCodes: reasons,
    provenance,
  };
}

export function signFederationExchange(payload: unknown, privateKeyPem: string): { digest: string; signature: string } {
  const canonical = canonicalize(payload);
  return {
    digest: sha256Hex(canonical),
    signature: signBytes(canonical, privateKeyPem),
  };
}
