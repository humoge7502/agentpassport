import { signBytes, verifyBytes, sha256Hex } from './crypto.js';
import { computeEvidenceRecordHash, computePayloadHash, GENESIS_HASH, PROVENANCE_LABELS, EvidenceExport } from './schemas.js';
import { randomId } from './crypto.js';
import type { EvidenceRecord } from './types.js';

export interface LedgerSigner {
  issuerId: string;
  keyId: string;
  privateKeyPem: string;
  publicKeyPem?: string;
}

export interface CreateEvidenceInput {
  orgId: string;
  eventType: string;
  agentId?: string;
  actorId?: string;
  provenanceLevel: 1 | 2 | 3 | 4;
  payload: Record<string, unknown>;
  retentionDays?: number;
}

export interface InMemoryEvidenceLedgerOptions {
  signer: LedgerSigner;
  defaultRetentionDays?: number;
  now?: () => Date;
}

/**
 * Append-only hash-chained evidence ledger with Ed25519 record signatures.
 * Records are chained per organisation (sequence + prevHash).
 */
export class EvidenceLedger {
  private readonly signer: LedgerSigner;
  private readonly chains = new Map<string, EvidenceRecord[]>();
  private readonly defaultRetentionDays: number;
  private readonly now: () => Date;

  constructor(opts: InMemoryEvidenceLedgerOptions) {
    this.signer = opts.signer;
    this.defaultRetentionDays = opts.defaultRetentionDays ?? 365;
    this.now = opts.now ?? (() => new Date());
  }

  append(orgId: string, input: Omit<CreateEvidenceInput, 'orgId'>): EvidenceRecord {
    const chain = this.chains.get(orgId) ?? [];
    const sequence = chain.length + 1;
    const prevHash = chain.length > 0 ? chain[chain.length - 1].recordHash : GENESIS_HASH;
    const timestamp = this.now().toISOString();
    const payloadHash = computePayloadHash(input.payload);
    const recordHash = computeEvidenceRecordHash({
      orgId,
      sequence,
      eventType: input.eventType,
      agentId: input.agentId,
      provenanceLevel: input.provenanceLevel,
      payloadHash,
      prevHash,
      timestamp,
      issuerId: this.signer.issuerId,
    });
    const sigInput = `${orgId}:${sequence}:${recordHash}`;
    const signature = signBytes(sigInput, this.signer.privateKeyPem);
    const retentionDays = input.retentionDays ?? this.defaultRetentionDays;
    const retentionUntil = new Date(this.now().getTime() + retentionDays * 86400 * 1000).toISOString();

    const record: EvidenceRecord = {
      id: randomId('evd'),
      orgId,
      sequence,
      eventType: input.eventType,
      agentId: input.agentId,
      actorId: input.actorId,
      provenanceLevel: input.provenanceLevel,
      payload: input.payload,
      payloadHash,
      prevHash,
      recordHash,
      signature,
      signerKeyId: this.signer.keyId,
      issuerId: this.signer.issuerId,
      timestamp,
      retentionUntil,
    };
    chain.push(record);
    this.chains.set(orgId, chain);
    return record;
  }

  getChain(orgId: string): EvidenceRecord[] {
    return [...(this.chains.get(orgId) ?? [])];
  }

  getById(orgId: string, id: string): EvidenceRecord | undefined {
    return (this.chains.get(orgId) ?? []).find((r) => r.id === id);
  }

  verifyChain(orgId: string, publicKeyPem?: string): {
    valid: boolean;
    checked: number;
    firstInvalidSequence?: number;
    reason?: string;
  } {
    const chain = this.chains.get(orgId) ?? [];
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < chain.length; i++) {
      const rec = chain[i];
      if (rec.sequence !== i + 1) return { valid: false, checked: i, firstInvalidSequence: rec.sequence, reason: 'sequence_gap' };
      if (rec.prevHash !== expectedPrev) return { valid: false, checked: i, firstInvalidSequence: rec.sequence, reason: 'prev_hash_mismatch' };
      const recomputedPayload = computePayloadHash(rec.payload);
      if (recomputedPayload !== rec.payloadHash) return { valid: false, checked: i, firstInvalidSequence: rec.sequence, reason: 'payload_hash_mismatch' };
      const recomputed = computeEvidenceRecordHash({
        orgId: rec.orgId,
        sequence: rec.sequence,
        eventType: rec.eventType,
        agentId: rec.agentId,
        provenanceLevel: rec.provenanceLevel,
        payloadHash: rec.payloadHash,
        prevHash: rec.prevHash,
        timestamp: rec.timestamp,
        issuerId: rec.issuerId,
      });
      if (recomputed !== rec.recordHash) return { valid: false, checked: i, firstInvalidSequence: rec.sequence, reason: 'record_hash_mismatch' };
      if (publicKeyPem) {
        const ok = verifyBytes(`${rec.orgId}:${rec.sequence}:${rec.recordHash}`, rec.signature, publicKeyPem);
        if (!ok) return { valid: false, checked: i, firstInvalidSequence: rec.sequence, reason: 'signature_invalid' };
      }
      expectedPrev = rec.recordHash;
    }
    return { valid: true, checked: chain.length };
  }

  exportChain(orgId: string, redactKeys: string[] = []): EvidenceExport {
    const chain = this.chains.get(orgId) ?? [];
    const redactedRecords = chain.map((r) => {
      const payloadCopy: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(r.payload)) {
        payloadCopy[k] = redactKeys.includes(k) ? '[REDACTED]' : v;
      }
      return {
        id: r.id,
        sequence: r.sequence,
        eventType: r.eventType,
        agentId: r.agentId,
        provenanceLevel: r.provenanceLevel,
        payload: payloadCopy,
        payloadHash: r.payloadHash,
        prevHash: r.prevHash,
        recordHash: r.recordHash,
        signature: r.signature,
        signerKeyId: r.signerKeyId,
        issuerId: r.issuerId,
        timestamp: r.timestamp,
      };
    });
    const exportPayload: EvidenceExport = {
      orgId,
      exportedAt: this.now().toISOString(),
      recordCount: redactedRecords.length,
      genesisHash: redactedRecords[0]?.prevHash ?? GENESIS_HASH,
      terminalHash: redactedRecords[redactedRecords.length - 1]?.recordHash ?? GENESIS_HASH,
      records: redactedRecords,
    };
    return exportPayload;
  }

  search(orgId: string, filter: { agentId?: string; eventType?: string; provenanceLevel?: number }): EvidenceRecord[] {
    return this.getChain(orgId).filter((r) => {
      if (filter.agentId && r.agentId !== filter.agentId) return false;
      if (filter.eventType && r.eventType !== filter.eventType) return false;
      if (filter.provenanceLevel && r.provenanceLevel !== filter.provenanceLevel) return false;
      return true;
    });
  }

  provenanceDescription(level: 1 | 2 | 3 | 4): string {
    return PROVENANCE_LABELS[level];
  }

  payloadDigest(payload: Record<string, unknown>): string {
    return sha256Hex(JSON.stringify(payload));
  }
}

export type { EvidenceExport };
