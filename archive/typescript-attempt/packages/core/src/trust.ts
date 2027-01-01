import type { EvidenceRecord, TrustDimensionScore, TrustSnapshot } from './types.js';
import { randomId } from './crypto.js';

export const TRUST_DIMENSIONS = [
  'identity_assurance',
  'execution_reliability',
  'security_behaviour',
  'policy_compliance',
  'task_outcome_quality',
  'evidence_quality',
  'counterparty_verification',
  'behavioural_stability',
] as const;

export type TrustDimension = (typeof TRUST_DIMENSIONS)[number];

export const DIMENSION_META: Record<
  TrustDimension,
  { weight: number; methodology: string; limitations: string }
> = {
  identity_assurance: {
    weight: 0.2,
    methodology: 'Ed25519 key strength, issuer trust, ownership attestation, key rotation recency',
    limitations: 'Does not prove runtime host integrity if host is compromised after issuance',
  },
  execution_reliability: {
    weight: 0.15,
    methodology: 'Ratio of successful to failed protected executions over rolling window',
    limitations: 'Biased by task difficulty; synthetic success does not prove production reliability',
  },
  security_behaviour: {
    weight: 0.2,
    methodology: 'Absence of replay attempts, policy violations, anomalies, and revocation events',
    limitations: 'Novel attack patterns may evade historical signal',
  },
  policy_compliance: {
    weight: 0.15,
    methodology: 'Allowed vs denied authorization decisions and approval adherence',
    limitations: 'Reflects configured policy, not real-world ethics',
  },
  task_outcome_quality: {
    weight: 0.1,
    methodology: 'Tool-confirmed and independently verified outcome ratios',
    limitations: 'Agent-reported outcomes are level-1 provenance and lower weighted',
  },
  evidence_quality: {
    weight: 0.1,
    methodology: 'Share of platform-observed (L2), tool-confirmed (L3), independently verified (L4) records',
    limitations: 'A valid signature confirms auth/integrity, not truth of underlying claim',
  },
  counterparty_verification: {
    weight: 0.05,
    methodology: 'Count and trust of verified federation counterparties',
    limitations: 'Unknown issuers cannot influence trust without explicit org policy',
  },
  behavioural_stability: {
    weight: 0.05,
    methodology: 'Inverse of anomaly count and behavioural drift within trust epoch',
    limitations: 'May under-detect gradual low-and-slow adversarial drift',
  },
};

export interface CalibrationMetrics {
  sampleSize: number;
  brierScore: number;
  expectedCalibrationError: number;
  confidenceInterval95: [number, number];
  bins: Array<{ predicted: number; observed: number; count: number }>;
}

export function computeCalibrationMetrics(
  samples: Array<{ predicted: number; outcome: 0 | 1 }>
): CalibrationMetrics {
  const n = samples.length;
  if (n === 0) {
    return {
      sampleSize: 0,
      brierScore: 1,
      expectedCalibrationError: 1,
      confidenceInterval95: [0, 0],
      bins: [],
    };
  }
  let brierSum = 0;
  for (const s of samples) {
    brierSum += Math.pow(s.predicted - s.outcome, 2);
  }
  const brierScore = brierSum / n;
  const binCount = 5;
  const bins: Array<{ predicted: number; observed: number; count: number }> = [];
  for (let i = 0; i < binCount; i++) {
    const lo = i / binCount;
    const hi = (i + 1) / binCount;
    const bucket = samples.filter((s) =>
      i === binCount - 1 ? s.predicted >= lo && s.predicted <= hi : s.predicted >= lo && s.predicted < hi
    );
    if (bucket.length > 0) {
      bins.push({
        predicted: bucket.reduce((a, b) => a + b.predicted, 0) / bucket.length,
        observed: bucket.reduce((a, b) => a + b.outcome, 0) / bucket.length,
        count: bucket.length,
      });
    }
  }
  const ece = bins.reduce((acc, b) => acc + (b.count / n) * Math.abs(b.observed - b.predicted), 0);
  const mean = samples.reduce((a, b) => a + b.outcome, 0) / n;
  const se = Math.sqrt((mean * (1 - mean)) / n);
  const margin = 1.96 * se;
  return {
    sampleSize: n,
    brierScore: Number(brierScore.toFixed(4)),
    expectedCalibrationError: Number(ece.toFixed(4)),
    confidenceInterval95: [Number(Math.max(0, mean - margin).toFixed(4)), Number(Math.min(1, mean + margin).toFixed(4))],
    bins,
  };
}

export function computeTrustSnapshot(input: {
  agentId: string;
  epoch: number;
  dimensions: Record<string, TrustDimensionScore>;
  evidenceRecords: EvidenceRecord[];
  anomalyCount?: number;
  issuerTrust?: number;
  now?: Date;
}): TrustSnapshot {
  const now = input.now ?? new Date();
  const explanation: string[] = [];
  let weightedSum = 0;
  let totalWeight = 0;
  let confidenceSum = 0;
  let sampleSum = 0;

  for (const dim of TRUST_DIMENSIONS) {
    const meta = DIMENSION_META[dim];
    const existing = input.dimensions[dim];
    const score = existing ? clamp01(existing.score) : dim === 'identity_assurance' ? 0.85 : 0.5;
    const confidence = existing ? clamp01(existing.confidence) : 0.25;
    const weight = meta.weight;
    weightedSum += score * weight;
    totalWeight += weight;
    confidenceSum += confidence * weight;
    sampleSum += existing?.sampleCount ?? 0;
    explanation.push(
      `${dim}: score=${score.toFixed(2)} confidence=${confidence.toFixed(2)} samples=${existing?.sampleCount ?? 0}`
    );
  }

  const rawComposite = totalWeight > 0 ? weightedSum / totalWeight : 0.5;
  const confidence = totalWeight > 0 ? confidenceSum / totalWeight : 0.2;
  const uncertainty = Number((Math.sqrt((0.25 * (1 - confidence)) / Math.max(1, sampleSum + 5))).toFixed(4));

  // Time decay for recent evidence recency factor
  const recentCount = input.evidenceRecords.filter((e) => {
    const ageMs = now.getTime() - new Date(e.timestamp).getTime();
    return ageMs <= 7 * 24 * 3600 * 1000;
  }).length;
  const recencyFactor = Number(Math.min(1, 0.7 + 0.05 * recentCount).toFixed(3));

  if (input.anomalyCount && input.anomalyCount > 0) {
    explanation.push(`Anomaly penalty applied for ${input.anomalyCount} detected behavioral anomaly event(s).`);
  }

  const compositeScore = Number(clamp01(rawComposite * (0.85 + 0.15 * recencyFactor)).toFixed(4));
  return {
    agentId: input.agentId,
    compositeScore,
    confidence: Number(confidence.toFixed(4)),
    uncertainty,
    epoch: input.epoch,
    dimensions: input.dimensions,
    recencyFactor,
    evaluatedAt: now.toISOString(),
    explanation,
  };
}

export function detectAnomalies(input: {
  recentDecisions: Array<{ outcome: string; requestedCapability: string; decidedAt: string }>;
  agentEpoch: number;
  currentTrust: number;
}): Array<{ type: string; severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'; detail: string }> {
  const anomalies: Array<{ type: string; severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'; detail: string }> = [];
  const deniedCount = input.recentDecisions.filter((d) => d.outcome === 'DENY').length;
  if (deniedCount >= 5) {
    anomalies.push({
      type: 'EXCESSIVE_DENIED_ATTEMPTS',
      severity: deniedCount >= 15 ? 'CRITICAL' : 'HIGH',
      detail: `${deniedCount} denied authorization attempts observed recently`,
    });
  }
  const uniqueCaps = new Set(input.recentDecisions.map((d) => d.requestedCapability));
  if (uniqueCaps.size > 10) {
    anomalies.push({
      type: 'CAPABILITY_PROBING',
      severity: 'MEDIUM',
      detail: `Agent probed ${uniqueCaps.size} distinct capabilities`,
    });
  }
  if (input.currentTrust < 0.35) {
    anomalies.push({
      type: 'LOW_TRUST_DRIFT',
      severity: 'MEDIUM',
      detail: `Composite trust score dropped to ${input.currentTrust.toFixed(2)}`,
    });
  }
  return anomalies;
}

export interface EpochFingerprintInput {
  model?: string;
  modelVersion?: string;
  systemPromptHash?: string;
  configHash?: string;
  runtimeEnv?: string;
  ownerUserId: string;
  issuerId: string;
  keyId: string;
  capabilityNames: string[];
  delegationParent?: string;
}

export function makeEpochFingerprint(input: EpochFingerprintInput): string {
  return JSON.stringify({
    model: input.model ?? '',
    modelVersion: input.modelVersion ?? '',
    systemPromptHash: input.systemPromptHash ?? '',
    configHash: input.configHash ?? '',
    runtimeEnv: input.runtimeEnv ?? '',
    ownerUserId: input.ownerUserId,
    issuerId: input.issuerId,
    keyId: input.keyId,
    capabilityNames: [...input.capabilityNames].sort(),
    delegationParent: input.delegationParent ?? '',
  });
}

export function assessEpochContinuity(
  before: EpochFingerprintInput,
  after: EpochFingerprintInput
): {
  trigger: string;
  continuityStatus: 'FULL_CONTINUITY' | 'PARTIAL_CONTINUITY' | 'REVERIFY_REQUIRED' | 'FULL_REASSESSMENT';
  continuityScore: number;
  requiresHumanApproval: boolean;
  notes: string;
} {
  let changes = 0;
  const triggers: string[] = [];
  if (before.model !== after.model || before.modelVersion !== after.modelVersion) {
    changes += 2;
    triggers.push('MODEL_CHANGED');
  }
  if (before.systemPromptHash !== after.systemPromptHash) {
    changes += 1;
    triggers.push('SYSTEM_PROMPT_CHANGED');
  }
  if (before.configHash !== after.configHash) {
    changes += 1;
    triggers.push('CONFIG_CHANGED');
  }
  if (before.ownerUserId !== after.ownerUserId) {
    changes += 3;
    triggers.push('OWNER_CHANGED');
  }
  if (before.issuerId !== after.issuerId) {
    changes += 2;
    triggers.push('ISSUER_CHANGED');
  }
  if (before.keyId !== after.keyId) {
    changes += 1;
    triggers.push('KEY_ROTATED');
  }
  if (before.runtimeEnv !== after.runtimeEnv) {
    changes += 1;
    triggers.push('RUNTIME_ENV_CHANGED');
  }
  if (JSON.stringify([...before.capabilityNames].sort()) !== JSON.stringify([...after.capabilityNames].sort())) {
    changes += 2;
    triggers.push('TOOL_PERMISSIONS_CHANGED');
  }
  if (before.delegationParent !== after.delegationParent) {
    changes += 2;
    triggers.push('DELEGATION_CHAIN_CHANGED');
  }

  if (changes === 0) {
    return {
      trigger: 'NO_MATERIAL_CHANGE',
      continuityStatus: 'FULL_CONTINUITY',
      continuityScore: 1,
      requiresHumanApproval: false,
      notes: 'No material change detected; full trust continuity preserved.',
    };
  }
  const score = Math.max(0, 1 - changes * 0.2);
  if (changes >= 4 || triggers.includes('OWNER_CHANGED')) {
    return {
      trigger: triggers.join(','),
      continuityStatus: 'FULL_REASSESSMENT',
      continuityScore: Number(score.toFixed(2)),
      requiresHumanApproval: true,
      notes: `Material change (${triggers.join(', ')}) requires full reassessment and human approval. Trust is never silently transferred.`,
    };
  }
  if (changes >= 2) {
    return {
      trigger: triggers.join(','),
      continuityStatus: 'REVERIFY_REQUIRED',
      continuityScore: Number(score.toFixed(2)),
      requiresHumanApproval: true,
      notes: `Significant change (${triggers.join(', ')}) requires re-verification before trust continuation.`,
    };
  }
  return {
    trigger: triggers.join(','),
    continuityStatus: 'PARTIAL_CONTINUITY',
    continuityScore: Number(score.toFixed(2)),
    requiresHumanApproval: false,
    notes: `Minor change (${triggers.join(', ')}) allows partial continuity with updated evidence.`,
  };
}

function clamp01(n: number): number {
  return Math.max(0, Math.min(1, n));
}

export function createInitialDimensions(): Record<string, TrustDimensionScore> {
  const now = new Date().toISOString();
  const dims: Record<string, TrustDimensionScore> = {};
  for (const dim of TRUST_DIMENSIONS) {
    dims[dim] = {
      dimension: dim,
      score: dim === 'identity_assurance' ? 0.85 : 0.5,
      confidence: dim === 'identity_assurance' ? 0.6 : 0.2,
      weight: DIMENSION_META[dim].weight,
      sampleCount: 0,
      evidenceIds: [],
      updatedAt: now,
      methodology: DIMENSION_META[dim].methodology,
      limitations: DIMENSION_META[dim].limitations,
    };
  }
  return dims;
}

export function newId(prefix: string): string {
  return randomId(prefix);
}
