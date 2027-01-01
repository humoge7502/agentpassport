import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { randomId, hashPassword, verifyPassword, signCredential, generateKeyPair, type OrgRole, type Principal } from '@agentpassport/core';
import { requireAuth, resolvePrincipal, sha256 } from '../auth.js';
import { ensurePlatformIssuer, recordAudit, type RuntimeState } from '../store.js';

export function registerAuthRoutes(app: FastifyInstance, state: RuntimeState): void {
  // Register organisation + initial OWNER
  app.post('/auth/register', async (req, reply) => {
    const body = req.body as { orgName?: string; email?: string; password?: string; name?: string };
    if (!body?.orgName || !body?.email || !body?.password || body.password.length < 8) {
      return reply.code(400).send({ error: 'invalid_input', message: 'orgName, email, and password (min 8 chars) required' });
    }
    const existing = state.db.get('SELECT id FROM users WHERE email = ? AND idp_provider = ?', body.email, 'local');
    if (existing) {
      // Allowed only as new org if slug differs; differentiate by email+org
    }
    const orgId = randomId('org');
    const slug = body.orgName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 48) || orgId.slice(-8);
    const userId = randomId('usr');
    const now = new Date().toISOString();
    try {
      state.db.transaction(() => {
        state.db.run(
          'INSERT INTO orgs (id, name, slug, plan, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
          orgId, body.orgName, `${slug}-${crypto.randomBytes(3).toString('hex')}`, 'free', now, now
        );
        state.db.run(
          `INSERT INTO users (id, org_id, email, name, role, status, password_hash, mfa_enabled, idp_provider, created_at)
           VALUES (?, ?, ?, ?, 'OWNER', 'ACTIVE', ?, 1, 'local', ?)`,
          userId, orgId, body.email!, body.name || body.email!.split('@')[0], hashPassword(body.password!), now
        );
        ensurePlatformIssuer(state, orgId);
        // Seed default policy + demo tool capability policy
        state.db.run(
          `INSERT INTO policies (id, org_id, name, version, rules_json, status, fail_closed, created_at, updated_at)
           VALUES (?, ?, ?, '1.0.0', ?, 'ACTIVE', 1, ?, ?)`,
          randomId('pol'), orgId, 'Default Zero-Trust Policy',
          JSON.stringify([
            { id: 'r_allow_read', effect: 'ALLOW', capability: '*', resource: '*', actions: ['read'], conditions: { minTrustScore: 0.4 }, reasonCode: 'POLICY_READ_ALLOW', description: 'Allow read operations for active agents above minimum trust' },
            { id: 'r_deny_admin', effect: 'DENY', capability: '*', resource: '*', actions: ['admin'], reasonCode: 'ADMIN_ACTION_DENIED', description: 'Explicit deny for administrative actions' },
          ]),
          now, now
        );
      });
    } catch (err) {
      return reply.code(409).send({ error: 'registration_conflict', message: String((err as Error).message) });
    }

    const token = crypto.randomBytes(32).toString('hex');
    const sessionId = randomId('ses');
    state.db.run(
      'INSERT INTO sessions (id, user_id, org_id, token_hash, expires_at, created_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      sessionId, userId, orgId, sha256(token), new Date(Date.now() + 24 * 3600 * 1000).toISOString(), now, req.ip, String(req.headers['user-agent'] ?? '')
    );
    recordAudit(state, { orgId, actorId: userId, action: 'ORG_REGISTERED', resourceType: 'org', resourceId: orgId, ip: req.ip });
    return reply.code(201).send({ orgId, userId, token, role: 'OWNER' });
  });

  // Login
  app.post('/auth/login', async (req, reply) => {
    const body = req.body as { email?: string; password?: string; orgId?: string };
    if (!body?.email || !body?.password) return reply.code(400).send({ error: 'invalid_input' });
    const users = state.db.all<{ id: string; org_id: string; password_hash: string; role: OrgRole; status: string }>(
      'SELECT id, org_id, password_hash, role, status FROM users WHERE email = ? AND (? IS NULL OR org_id = ?)',
      body.email, body.orgId ?? null, body.orgId ?? null
    );
    const match = users.find((u) => u.status === 'ACTIVE' && u.password_hash && verifyPassword(body.password!, u.password_hash));
    if (!match) return reply.code(401).send({ error: 'invalid_credentials' });
    const token = crypto.randomBytes(32).toString('hex');
    const now = new Date().toISOString();
    state.db.run(
      'INSERT INTO sessions (id, user_id, org_id, token_hash, expires_at, created_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      randomId('ses'), match.id, match.org_id, sha256(token), new Date(Date.now() + 24 * 3600 * 1000).toISOString(), now, req.ip, String(req.headers['user-agent'] ?? '')
    );
    state.db.run('UPDATE users SET last_login_at = ? WHERE id = ?', now, match.id);
    recordAudit(state, { orgId: match.org_id, actorId: match.id, action: 'USER_LOGIN', resourceType: 'user', resourceId: match.id, ip: req.ip });
    return reply.send({ token, orgId: match.org_id, userId: match.id, role: match.role });
  });

  // Me
  app.get('/auth/me', async (req, reply) => {
    const p = resolvePrincipal(req, state.db);
    if (!p) return reply.code(401).send({ error: 'unauthenticated' });
    const org = state.db.get('SELECT id, name, slug, plan FROM orgs WHERE id = ?', p.orgId);
    const user = state.db.get('SELECT id, email, name, role, mfa_enabled FROM users WHERE id = ?', p.userId);
    return reply.send({ principal: p, org, user });
  });

  // Logout
  app.post('/auth/logout', async (req, reply) => {
    const p = resolvePrincipal(req, state.db);
    if (p?.sessionId) {
      state.db.run('UPDATE sessions SET revoked_at = ? WHERE id = ?', new Date().toISOString(), p.sessionId);
    }
    return reply.send({ ok: true });
  });

  // API keys
  app.get('/api-keys', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'ADMIN');
    if (!p) return;
    const keys = state.db.all(
      'SELECT id, name, key_prefix, scopes_json, created_at, last_used_at, revoked_at FROM api_keys WHERE org_id = ? ORDER BY created_at DESC',
      p.orgId
    );
    return reply.send({ data: keys });
  });

  app.post('/api-keys', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'ADMIN');
    if (!p) return;
    const body = (req.body ?? {}) as { name?: string; scopes?: string[] };
    const raw = `ap_live_${crypto.randomBytes(24).toString('hex')}`;
    const id = randomId('key');
    state.db.run(
      'INSERT INTO api_keys (id, org_id, user_id, name, key_prefix, key_hash, scopes_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      id, p.orgId, p.userId, body.name || 'default-key', raw.slice(0, 12), sha256(raw), JSON.stringify(body.scopes || ['*']), new Date().toISOString()
    );
    recordAudit(state, { orgId: p.orgId, actorId: p.userId, action: 'API_KEY_CREATED', resourceType: 'api_key', resourceId: id });
    return reply.code(201).send({ id, key: raw, keyPrefix: raw.slice(0, 12), name: body.name || 'default-key' });
  });

  app.delete('/api-keys/:id', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'ADMIN');
    if (!p) return;
    const { id } = req.params as { id: string };
    state.db.run('UPDATE api_keys SET revoked_at = ? WHERE id = ? AND org_id = ?', new Date().toISOString(), id, p.orgId);
    recordAudit(state, { orgId: p.orgId, actorId: p.userId, action: 'API_KEY_REVOKED', resourceType: 'api_key', resourceId: id });
    return reply.send({ ok: true });
  });

  // Users management with last-owner lockout protection
  app.get('/users', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'VIEWER');
    if (!p) return;
    const rows = state.db.all('SELECT id, email, name, role, status, mfa_enabled, idp_provider, created_at, last_login_at FROM users WHERE org_id = ?', p.orgId);
    return reply.send({ data: rows });
  });

  app.post('/users', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'ADMIN');
    if (!p) return;
    const body = (req.body ?? {}) as { email?: string; name?: string; role?: OrgRole; password?: string };
    if (!body.email || !body.password || !body.role) return reply.code(400).send({ error: 'invalid_input' });
    const id = randomId('usr');
    try {
      state.db.run(
        'INSERT INTO users (id, org_id, email, name, role, status, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        id, p.orgId, body.email, body.name || body.email, body.role, 'ACTIVE', hashPassword(body.password), new Date().toISOString()
      );
    } catch {
      return reply.code(409).send({ error: 'user_exists' });
    }
    recordAudit(state, { orgId: p.orgId, actorId: p.userId, action: 'USER_CREATED', resourceType: 'user', resourceId: id, metadata: { role: body.role } });
    return reply.code(201).send({ id, email: body.email, role: body.role });
  });

  app.patch('/users/:id/role', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'ADMIN');
    if (!p) return;
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { role?: OrgRole };
    if (!body.role) return reply.code(400).send({ error: 'invalid_input' });
    const target = state.db.get<{ id: string; role: OrgRole }>('SELECT id, role FROM users WHERE id = ? AND org_id = ?', id, p.orgId);
    if (!target) return reply.code(404).send({ error: 'not_found' });
    if (target.role === 'OWNER' && body.role !== 'OWNER') {
      const owners = state.db.get<{ c: number }>("SELECT COUNT(*) AS c FROM users WHERE org_id = ? AND role = 'OWNER' AND status = 'ACTIVE'", p.orgId);
      if ((owners?.c ?? 0) <= 1) {
        return reply.code(409).send({ error: 'last_owner_lockout', message: 'Cannot demote the last active OWNER' });
      }
    }
    state.db.run('UPDATE users SET role = ? WHERE id = ? AND org_id = ?', body.role, id, p.orgId);
    recordAudit(state, { orgId: p.orgId, actorId: p.userId, action: 'USER_ROLE_CHANGED', resourceType: 'user', resourceId: id, metadata: { from: target.role, to: body.role } });
    return reply.send({ ok: true, id, role: body.role });
  });

  // Preferred-role check endpoint for internal testability
  app.get('/auth/role-check', async (req, reply) => {
    const p = requireAuth(req, reply, state.db, 'VIEWER');
    if (!p) return;
    return reply.send({ principal: p as Principal });
  });
}
