import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { createRuntime, type RuntimeState } from './store.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerAgentsRoutes } from './routes/agents.js';
import { registerPolicyRoutes } from './routes/policy.js';
import { registerGatewayRoutes } from './routes/gateway.js';
import { registerEvidenceRoutes } from './routes/evidence.js';
import { registerEnterpriseRoutes } from './routes/enterprise.js';
import { registerIntegrationRoutes } from './routes/integrations.js';

export function buildApp(dbPath?: string): { app: FastifyInstance; state: RuntimeState } {
  const state = createRuntime(dbPath);
  const app = Fastify({
    logger: { level: process.env.LOG_LEVEL || 'warn', redact: ['req.headers.authorization', 'req.headers["x-api-key"]', '*.password', '*.privateKeyPem'] },
    bodyLimit: 1024 * 1024, // 1MB max body
  });

  app.addHook('onSend', async (req, reply, payload) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('x-frame-options', 'DENY');
    reply.header('referrer-policy', 'strict-origin-when-cross-origin');
    reply.header('x-agentpassport-request-id', String(req.id));
    return payload;
  });

  app.get('/healthz', async () => ({ status: 'ok', service: 'agentpassport-gateway', timestamp: new Date().toISOString() }));
  app.get('/readyz', async (_req, reply) => {
    try {
      state.db.get('SELECT 1 AS ok');
      const ok = !state.circuitBreaker.isOpen();
      reply.code(ok ? 200 : 503).send({ ready: ok, circuitBreaker: state.circuitBreaker.getState() });
    } catch (err) {
      reply.code(503).send({ ready: false, error: String(err) });
    }
  });
  app.get('/livez', async () => ({ live: true }));

  app.register(async (v1) => {
    registerAuthRoutes(v1, state);
    registerAgentsRoutes(v1, state);
    registerPolicyRoutes(v1, state);
    registerGatewayRoutes(v1, state);
    registerEvidenceRoutes(v1, state);
    registerEnterpriseRoutes(v1, state);
    registerIntegrationRoutes(v1, state);
  }, { prefix: '/v1' });

  return { app, state };
}
