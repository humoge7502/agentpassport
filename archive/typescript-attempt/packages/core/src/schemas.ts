import { z } from 'zod';
import crypto from 'node:crypto';

export const EvidencePayloadSchema = z.object({
  orgId: z.string(),
  eventType: z.string(),
  agentId: z.string().optional(),
  actorId: z.string().optional(),
  provenanceLevel: z.union([z.literal(1), z.literal(2), z.literal(3), z.literal(4)]),
  payload: z.record(z.string(), z.unknown()),
  issuerId: z.string(),
  retentionDays: z.number().int().min(1).max(3650).optional(),
});

export type EvidenceInput = z.infer<typeof EvidencePayloadSchema>;

export interface EvidenceVerificationResult {
  valid: boolean;
  checkedRecords: number;
  firstInvalidSequence?: number;
  reason?: string;
}

export interface EvidenceExport {
  orgId: string;
  exportedAt: string;
  recordCount: number;
  genesisHash: string;
  terminalHash: string;
  records: Array<{
    id: string;
    sequence: number;
    eventType: string;
    agentId?: string;
    provenanceLevel: number;
    payload: Record<string, unknown>;
    payloadHash: string;
    prevHash: string;
    recordHash: string;
    signature: string;
    signerKeyId: string;
    issuerId: string;
    timestamp: string;
  }>;
}

export const PROVENANCE_LABELS: Record<number, string> = {
  1: 'AGENT_REPORTED_CLAIM',
  2: 'PLATFORM_OBSERVED_EVENT',
  3: 'TOOL_CONFIRMED_OUTCOME',
  4: 'INDEPENDENTLY_VERIFIED_OUTCOME',
};

export function computeEvidenceRecordHash(fields: {
  orgId: string;
  sequence: number;
  eventType: string;
  agentId?: string;
  provenanceLevel: number;
  payloadHash: string;
  prevHash: string;
  timestamp: string;
  issuerId: string;
}): string {
  const canonical = JSON.stringify([
    fields.orgId,
    fields.sequence,
    fields.eventType,
    fields.agentId ?? '',
    fields.provenanceLevel,
    fields.payloadHash,
    fields.prevHash,
    fields.timestamp,
    fields.issuerId,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function computePayloadHash(payload: Record<string, unknown>): string {
  const canonical = JSON.stringify(payload, Object.keys(payload).sort());
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export const GENESIS_HASH = '0'.repeat(64);
