import crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Database, Principal, OrgRole } from '@agentpassport/core';

export const ROLE_RANK: Record<OrgRole, number> = {
  VIEWER: 1,
  AUDITOR: 2,
  ANALYST: 3,
  SECURITY_ENGINEER: 4,
  ADMIN: 5,
  OWNER: 6,
};

export function hasRole(principal: Principal, minRole: OrgRole): boolean {
  return ROLE_RANK[principal.role] >= ROLE_RANK[minRole];
}

export function sha256(s: string): string {
  return crypto.createHash('sha256').update(s).digest('hex');
}

export interface AuthContext {
  db: Database;
}

export function resolvePrincipal(req: FastifyRequest, db: Database): Principal | null {
  const auth = req.headers.authorization;
  const apiKeyHeader = req.headers['x-api-key'];
  const token =
    typeof auth === 'string' && auth.startsWith('Bearer ')
      ? auth.slice(7).trim()
      : typeof apiKeyHeader === 'string'
        ? apiKeyHeader.trim()
        : null;
  if (!token) return null;

  // API key path (ap_live_...)
  const keyHash = sha256(token);
  const apiKey = db.get<{ id: string; org_id: string; user_id: string; scopes_json: string; revoked_at: string | null }>(
    'SELECT id, org_id, user_id, scopes_json, revoked_at FROM api_keys WHERE key_hash = ?',
    keyHash
  );
  if (apiKey && !apiKey.revoked_at) {
    const user = db.get<{ id: string; org_id: string; email: string; role: OrgRole }>(
      'SELECT id, org_id, email, role FROM users WHERE id = ? AND org_id = ?',
      apiKey.user_id,
      apiKey.org_id
    );
    if (user) {
      db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', new Date().toISOString(), apiKey.id);
      return { userId: user.id, orgId: user.org_id, email: user.email, role: user.role, authMethod: 'api_key' };
    }
  }

  // Session path
  const sess = db.get<{ id: string; user_id: string; org_id: string; expires_at: string; revoked_at: string | null }>(
    'SELECT id, user_id, org_id, expires_at, revoked_at FROM sessions WHERE token_hash = ?',
    keyHash
  );
  if (!sess || sess.revoked_at || new Date(sess.expires_at) <= new Date()) return null;
  const user = db.get<{ id: string; org_id: string; email: string; role: OrgRole; mfa_enabled: number; idp_provider: string }>(
    'SELECT id, org_id, email, role, mfa_enabled, idp_provider FROM users WHERE id = ? AND org_id = ?',
    sess.user_id,
    sess.org_id
  );
  if (!user) return null;
  return {
    userId: user.id,
    orgId: user.org_id,
    email: user.email,
    role: user.role,
    sessionId: sess.id,
    authMethod: (user.idp_provider === 'oidc' || user.idp_provider === 'saml' ? user.idp_provider : 'password') as Principal['authMethod'],
    mfaVerified: user.mfa_enabled === 1,
  };
}

export function requireAuth(
  req: FastifyRequest,
  reply: FastifyReply,
  db: Database,
  minRole: OrgRole = 'VIEWER'
): Principal | null {
  const p = resolvePrincipal(req, db);
  if (!p) {
    reply.code(401).send({ error: 'unauthenticated', message: 'Valid Bearer session token or X-API-Key required' });
    return null;
  }
  if (!hasRole(p, minRole)) {
    reply.code(403).send({ error: 'forbidden', message: `Requires role ${minRole} or higher` });
    return null;
  }
  return p;
}
