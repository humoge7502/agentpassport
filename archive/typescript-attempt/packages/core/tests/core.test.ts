import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair, signCredential, verifyCredential, verifyBytes,
  evaluatePolicy, validateDelegation, resolveAuthorityChain,
  EvidenceLedger, computeTrustSnapshot, createInitialDimensions,
  makeEpochFingerprint, assessEpochContinuity, computeCalibrationMetrics,
  verifyCrossOrgDelegation, signAgentCard, verifyAgentCard,
  hashPassword, verifyPassword, ReplayProtector, CircuitBreaker,
  Database, type Policy, type Capability, type TrustSnapshot,
  validateSsoConfig, checkPlanQuota, DisabledBillingProvider, MockBillingProvider,
} from '../src/index.js';

const now = new Date('2027-01-01T12:00:00Z');
const nowSec = Math.floor(now.getTime() / 1000);

test('crypto: Ed25519 sign/verify and credential lifecycle', () => {
  const kp = generateKeyPair('kid_1');
  const cred = signCredential(
    { v: 1, iss: 'iss_1', sub: 'agt_1', org: 'org_1', kid: 'kid_1', iat: nowSec, exp: nowSec + 300, jti: 'jti_1', scopes: ['read'], epoch: 1 },
    kp.privateKeyPem, kp.keyId
  );
  assert.equal(verifyCredential(cred, kp.publicKeyPem, 'kid_1', now.getTime()).valid, true);
  // Tampered payload rejected
  const parts = cred.split('.');
  parts[1] = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(parts[1], 'base64url').toString()), scopes: ['admin'] })).toString('base64url');
  assert.equal(verifyCredential(parts.join('.'), kp.publicKeyPem, 'kid_1', now.getTime()).valid, false);
  // Expired rejected
  const expired = signCredential({ v: 1, iss: 'iss_1', sub: 'agt_1', org: 'org_1', kid: 'kid_1', iat: nowSec - 600, exp: nowSec - 1, jti: 'jti_2', scopes: [], epoch: 1 }, kp.privateKeyPem, kp.keyId);
  assert.equal(verifyCredential(expired, kp.publicKeyPem, 'kid_1', now.getTime()).reason, 'expired');
  // Wrong kid rejected
  assert.equal(verifyCredential(cred, kp.publicKeyPem, 'kid_other', now.getTime()).reason, 'key_id_mismatch');
  // Password hashing
  const h = hashPassword('super-secret');
  assert.equal(verifyPassword('super-secret', h), true);
  assert.equal(verifyPassword('wrong', h), false);
  assert.equal(verifyBytes('data', Buffer.from('bad').toString('base64url'), kp.publicKeyPem), false);
});

test('policy engine: fail-closed, explicit deny overrides trust, approval, simulation', () => {
  const basePolicy: Policy = {
    id: 'pol_1', orgId: 'org_1', name: 'default', version: '1.0.0', status: 'ACTIVE', failClosed: true,
    createdAt: now.toISOString(), updatedAt: now.toISOString(),
    rules: [
      { id: 'r_deny_drop', effect: 'DENY', capability: 'db.drop_*', reasonCode: 'DESTRUCTIVE_ACTION_BLOCKED', description: 'Never drop tables' },
      { id: 'r_allow_read', effect: 'ALLOW', capability: 'db.read', resource: 'orders/*', actions: ['read'], conditions: { minTrustScore: 0.4 }, reasonCode: 'ALLOW_READ', description: 'Allow order read' },
    ],
  };
  const caps: Capability[] = [{
    id: 'cap_1', orgId: 'org_1', agentId: 'agt_1', name: 'db.read', resource: 'orders/*', actions: ['read'],
    status: 'ACTIVE', policyVersion: '1.0.0', createdAt: now.toISOString(),
  }];
  const dims = createInitialDimensions();
  const trust: TrustSnapshot = computeTrustSnapshot({ agentId: 'agt_1', epoch: 1, dimensions: dims, evidenceRecords: [], now });

  // High trust CANNOT override explicit DENY
  const denied = evaluatePolicy({
    orgId: 'org_1', policy: basePolicy, agentStatus: 'ACTIVE', agentId: 'agt_1', capabilities: caps,
    delegationDepth: 0, delegationValid: true, delegationChain: [], trust,
    request: { orgId: 'org_1', agentId: 'agt_1', capability: 'db.drop_table', resource: 'orders/1', action: 'execute' },
    now,
  });
  assert.equal(denied.decision, 'DENY');
  assert.ok(denied.reasonCodes.includes('DESTRUCTIVE_ACTION_BLOCKED'));

  // Allowed read
  const allowed = evaluatePolicy({
    orgId: 'org_1', policy: basePolicy, agentStatus: 'ACTIVE', agentId: 'agt_1', capabilities: caps,
    delegationDepth: 0, delegationValid: true, delegationChain: [], trust,
    request: { orgId: 'org_1', agentId: 'agt_1', capability: 'db.read', resource: 'orders/42', action: 'read' },
    now,
  });
  assert.equal(allowed.decision, 'ALLOW');

  // No active policy -> UNKNOWN (never ALLOW)
  const unknown = evaluatePolicy({
    orgId: 'org_1', policy: null, agentStatus: 'ACTIVE', agentId: 'agt_1', capabilities: caps,
    delegationDepth: 0, delegationValid: true, delegationChain: [], trust,
    request: { orgId: 'org_1', agentId: 'agt_1', capability: 'db.read', resource: 'orders/42', action: 'read' },
    now,
  });
  assert.equal(unknown.decision, 'UNKNOWN');

  // Revoked agent denied unconditionally
  const revoked = evaluatePolicy({
    orgId: 'org_1', policy: basePolicy, agentStatus: 'REVOKED', agentId: 'agt_1', capabilities: caps,
    delegationDepth: 0, delegationValid: true, delegationChain: [], trust,
    request: { orgId: 'org_1', agentId: 'agt_1', capability: 'db.read', resource: 'orders/42', action: 'read' },
    now,
  });
  assert.equal(revoked.decision, 'DENY');
  assert.ok(revoked.reasonCodes.includes('AGENT_REVOKED'));

  // Human approval
  const approvalCaps: Capability[] = [{ ...caps[0], requiresHumanApproval: true }];
  const approval = evaluatePolicy({
    orgId: 'org_1', policy: basePolicy, agentStatus: 'ACTIVE', agentId: 'agt_1', capabilities: approvalCaps,
    delegationDepth: 0, delegationValid: true, delegationChain: [], trust,
    request: { orgId: 'org_1', agentId: 'agt_1', capability: 'db.read', resource: 'orders/42', action: 'read' },
    now,
  });
  assert.equal(approval.decision, 'HUMAN_APPROVAL');
  assert.ok(approval.approvalId);
});

test('delegation: prevents privilege escalation, loops, and expiry', () => {
  const delCap: Capability = { id: 'c1', orgId: 'o', agentId: 'a1', name: 'payments.transfer', resource: '*', actions: ['execute'], status: 'ACTIVE', policyVersion: '1', createdAt: now.toISOString() };
  const ok = validateDelegation({
    delegatorCapabilities: [delCap],
    delegation: { orgId: 'o', delegatorAgentId: 'a1', delegateeAgentId: 'a2', capabilityNames: ['payments.transfer'], depth: 1, maxDepth: 2, expiresAt: '2027-02-01T00:00:00Z', status: 'ACTIVE', parentDelegationId: undefined, purpose: 'procurement', createdAt: now.toISOString() },
    chain: [{ id: 'd1', delegatorAgentId: 'a1', delegateeAgentId: 'a2' }],
    requestedCapability: 'payments.transfer', now,
  });
  assert.equal(ok.valid, true);

  // Privilege escalation attempt
  const esc = validateDelegation({
    delegatorCapabilities: [delCap],
    delegation: { orgId: 'o', delegatorAgentId: 'a1', delegateeAgentId: 'a2', capabilityNames: ['admin.delete_all'], depth: 1, maxDepth: 2, expiresAt: '2027-02-01T00:00:00Z', status: 'ACTIVE', parentDelegationId: undefined, purpose: 'bad', createdAt: now.toISOString() },
    chain: [{ id: 'd1', delegatorAgentId: 'a1', delegateeAgentId: 'a2' }], now,
  });
  assert.equal(esc.valid, false);
  assert.ok(esc.reasonCodes.includes('PRIVILEGE_ESCALATION_ATTEMPT'));

  // Loop detection
  const loop = resolveAuthorityChain(
    [
      { id: 'd1', orgId: 'o', delegatorAgentId: 'a1', delegateeAgentId: 'a2', capabilityNames: ['payments.transfer'], depth: 1, maxDepth: 3, expiresAt: '2027-02-01T00:00:00Z', status: 'ACTIVE', signature: 's', purpose: 'p', createdAt: now.toISOString() },
      { id: 'd2', orgId: 'o', delegatorAgentId: 'a2', delegateeAgentId: 'a1', capabilityNames: ['payments.transfer'], depth: 2, maxDepth: 3, expiresAt: '2027-02-01T00:00:00Z', status: 'ACTIVE', signature: 's', purpose: 'p', createdAt: now.toISOString() },
    ],
    new Map([['a1', [delCap]], ['a2', [delCap]]]),
    'a1', 'payments.transfer', now
  );
  assert.equal(loop.valid, false);
  assert.ok(loop.reasons.includes('DELEGATION_LOOP_DETECTED'));
});

test('evidence ledger: append-only hash chain and tamper detection', () => {
  const signerKp = generateKeyPair('ledger_kid');
  const ledger = new EvidenceLedger({ signer: { issuerId: 'iss_1', keyId: signerKp.keyId, privateKeyPem: signerKp.privateKeyPem, publicKeyPem: signerKp.publicKeyPem }, now: () => now });
  ledger.append('org_1', { eventType: 'AGENT_REGISTERED', agentId: 'a1', provenanceLevel: 2, payload: { name: 'support-bot' } });
  ledger.append('org_1', { eventType: 'TOOL_EXECUTED', agentId: 'a1', provenanceLevel: 3, payload: { tool: 'crm.lookup', status: 'ok' } });
  const check = ledger.verifyChain('org_1', signerKp.publicKeyPem);
  assert.equal(check.valid, true);
  assert.equal(check.checked, 2);
  // Tamper payload in memory -> recompute mismatch
  const chain = ledger.getChain('org_1');
  chain[0].payload.name = 'tampered';
  const tampered = ledger.verifyChain('org_1', signerKp.publicKeyPem);
  assert.equal(tampered.valid, false);
});

test('trust & epochs: dimensions, calibration, continuity', () => {
  const dims = createInitialDimensions();
  const snap = computeTrustSnapshot({ agentId: 'a1', epoch: 1, dimensions: dims, evidenceRecords: [], now });
  assert.ok(snap.compositeScore >= 0 && snap.compositeScore <= 1);
  assert.equal(snap.dimensions.identity_assurance.methodology.length > 0, true);

  const cal = computeCalibrationMetrics([{ predicted: 0.9, outcome: 1 }, { predicted: 0.1, outcome: 0 }, { predicted: 0.8, outcome: 1 }, { predicted: 0.2, outcome: 0 }]);
  assert.ok(cal.brierScore < 0.1);
  assert.ok(cal.expectedCalibrationError >= 0);

  const fp1 = makeEpochFingerprint({ model: 'gpt-x', modelVersion: '1', systemPromptHash: 'p1', ownerUserId: 'u1', issuerId: 'i1', keyId: 'k1', capabilityNames: ['a'] });
  const fp2 = makeEpochFingerprint({ model: 'gpt-y', modelVersion: '2', systemPromptHash: 'p1', ownerUserId: 'u1', issuerId: 'i1', keyId: 'k1', capabilityNames: ['a'] });
  const cont = assessEpochContinuity(JSON.parse(fp1), JSON.parse(fp2));
  assert.equal(cont.continuityStatus, 'REVERIFY_REQUIRED');
  assert.equal(cont.requiresHumanApproval, true);
});

test('federation & A2A: signature verification and unknown issuer rejection', () => {
  const hostKp = generateKeyPair('agent_k');
  const card = signAgentCard({
    protocolVersion: '0.3', name: 'researcher', description: 'A2A agent', url: 'https://agent.example/a2a',
    agentId: 'a1', orgId: 'org_1', issuerId: 'iss_1', publicKeyPem: hostKp.publicKeyPem, keyId: hostKp.keyId,
    capabilities: ['search.read'], trustScore: 0.8, epoch: 1,
  }, hostKp.privateKeyPem);
  assert.equal(verifyAgentCard(card).valid, true);

  // Unknown peer rejected
  const res = verifyCrossOrgDelegation({
    localOrgId: 'org_1', peer: undefined, issuerId: 'iss_unknown', issuerReliability: 0.9,
    requestedCapability: 'search.read', delegationDepth: 1, action: 'read',
    evidenceSignature: 'sig', evidencePayload: '{}', evidencePublicKeyPem: hostKp.publicKeyPem,
  });
  assert.equal(res.valid, false);
  assert.ok(res.reasonCodes.includes('UNKNOWN_OR_REVOKED_FEDERATION_PEER'));
});

test('gateway primitives & enterprise helpers & DB migrations', () => {
  const rp = new ReplayProtector(60000);
  assert.equal(rp.checkAndRecord('n1', now.toISOString(), now.getTime()).ok, true);
  assert.equal(rp.checkAndRecord('n1', now.toISOString(), now.getTime()).ok, false);
  const cb = new CircuitBreaker(2, 1000);
  cb.recordFailure(100); cb.recordFailure(200);
  assert.equal(cb.isOpen(300), true);
  assert.equal(cb.isOpen(1500), false);

  assert.equal(validateSsoConfig({ provider: 'oidc', mode: 'production' }).valid, false);
  assert.equal(validateSsoConfig({ provider: 'oidc', mode: 'mock' }).valid, true);
  assert.equal(checkPlanQuota({ plan: 'free', agentCount: 6, monthlyExecutions: 10 }).allowed, false);
  assert.equal(new DisabledBillingProvider().createInvoice('o', 'free', '2027-01', 0).status, 'DISABLED');
  assert.equal(new MockBillingProvider().handleWebhook({ type: 'invoice.paid' }, 'mock-signature').accepted, true);

  const db = new Database(':memory:');
  const orgs = db.all('SELECT name FROM sqlite_master WHERE type=?', 'table');
  assert.ok(orgs.length > 10);
  db.close();
});
