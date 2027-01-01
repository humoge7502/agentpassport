import crypto from 'node:crypto';
import { z } from 'zod';

export const Ed25519KeyPairSchema = z.object({
  publicKeyPem: z.string(),
  privateKeyPem: z.string(),
  keyId: z.string(),
});

export type Ed25519KeyPair = z.infer<typeof Ed25519KeyPairSchema>;

/**
 * Generate an Ed25519 key pair using Node's OpenSSL-backed crypto implementation.
 * Never implement custom curve arithmetic.
 */
export function generateKeyPair(keyId = `key_${crypto.randomBytes(6).toString('hex')}`): Ed25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey, keyId };
}

export function signBytes(data: string | Buffer, privateKeyPem: string): string {
  const key = crypto.createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('Only Ed25519 private keys are supported');
  }
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return crypto.sign(null, buf, key).toString('base64url');
}

export function verifyBytes(data: string | Buffer, signatureB64Url: string, publicKeyPem: string): boolean {
  try {
    const key = crypto.createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== 'ed25519') return false;
    const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
    const sig = Buffer.from(signatureB64Url, 'base64url');
    return crypto.verify(null, buf, key, sig);
  } catch {
    return false;
  }
}

export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalize).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(obj[k])).join(',') + '}';
}

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function shortHash(data: string | Buffer, len = 12): string {
  return sha256Hex(data).slice(0, len);
}

export function randomId(prefix: string, bytes = 12): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString('hex')}`;
}

export function timingSafeEqualB64(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export interface SignedCredentialPayload {
  v: 1;
  iss: string; // issuer id
  sub: string; // agent id
  org: string;
  kid: string;
  iat: number;
  exp: number;
  jti: string;
  scopes: string[];
  epoch: number;
  purpose?: string;
  delegationChain?: string[];
}

/**
 * Compact JWS-like signed credential using EdDSA (Ed25519).
 * Header.Payload.Signature base64url encoded; canonical JSON payload.
 */
export function signCredential(payload: SignedCredentialPayload, privateKeyPem: string, kid: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'ap+jwt', kid })).toString('base64url');
  const body = Buffer.from(canonicalize(payload)).toString('base64url');
  const signingInput = `${header}.${body}`;
  const sig = signBytes(signingInput, privateKeyPem);
  return `${signingInput}.${sig}`;
}

export interface VerifiedCredential {
  valid: boolean;
  payload?: SignedCredentialPayload;
  reason?: string;
}

export function verifyCredential(
  token: string,
  publicKeyPem: string,
  expectedKid?: string,
  nowMs = Date.now()
): VerifiedCredential {
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'malformed_token' };
  const [headerB64, bodyB64, sig] = parts;
  let header: { alg?: string; typ?: string; kid?: string };
  let payload: SignedCredentialPayload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(bodyB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'invalid_encoding' };
  }
  if (header.alg !== 'EdDSA') return { valid: false, reason: 'unsupported_alg' };
  if (expectedKid && header.kid !== expectedKid) {
    return { valid: false, reason: 'key_id_mismatch' };
  }
  if (payload.kid !== header.kid) return { valid: false, reason: 'kid_payload_mismatch' };
  const ok = verifyBytes(`${headerB64}.${bodyB64}`, sig, publicKeyPem);
  if (!ok) return { valid: false, reason: 'signature_invalid' };
  const nowSec = Math.floor(nowMs / 1000);
  if (payload.exp <= nowSec) return { valid: false, payload, reason: 'expired' };
  if (payload.iat > nowSec + 60) return { valid: false, payload, reason: 'iat_in_future' };
  if (payload.exp - payload.iat > 3600) return { valid: false, payload, reason: 'ttl_exceeds_max_short_lived' };
  return { valid: true, payload };
}

/**
 * Scrypt password hashing (built-in, no external native deps).
 */
export function hashPassword(password: string, saltHex?: string): string {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const candidate = hashPassword(password, parts[1]);
  return timingSafeEqualB64(candidate, stored);
}
