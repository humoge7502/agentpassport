import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import { AgentPassportClient, generateLocalKeypair } from '../dist/index.js';

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(TESTS_DIR, '../../..');
const IS_WIN = process.platform === 'win32';

function resolvePython() {
  if (process.env.AGENTPASSPORT_PYTHON) return process.env.AGENTPASSPORT_PYTHON;
  const venvPy = IS_WIN
    ? path.join(ROOT, '.venv', 'Scripts', 'python.exe')
    : path.join(ROOT, '.venv', 'bin', 'python');
  return fs.existsSync(venvPy) ? venvPy : IS_WIN ? 'python' : 'python3';
}

const PY = resolvePython();
const PORT = 18931;
const BASE = `http://127.0.0.1:${PORT}`;

function startServer() {
  return new Promise((resolve, reject) => {
    const proc = spawn(
      PY,
      ['-m', 'uvicorn', 'agentpassport.api.app:create_app', '--factory', '--host', '127.0.0.1', '--port', String(PORT)],
      {
        cwd: ROOT,
        env: {
          ...process.env,
          AGENTPASSPORT_DB: ':memory:',
          AGENTPASSPORT_SIGNUP_ENABLED: 'true',
          AGENTPASSPORT_RATE_LIMIT: '5000',
          PYTHONPATH: `${path.join(ROOT, 'src')}${path.delimiter}${path.join(ROOT, 'sdk', 'python')}`,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      }
    );
    const deadline = Date.now() + 25000;
    const poll = async () => {
      if (Date.now() > deadline) return reject(new Error('server did not start'));
      try {
        const res = await fetch(`${BASE}/healthz`);
        if (res.ok) return resolve(proc);
      } catch {
        /* retry */
      }
      setTimeout(poll, 250);
    };
    poll();
  });
}

test('TypeScript SDK end-to-end against live AgentPassport gateway', async () => {
  const server = await startServer();
  try {
    const suffix = Math.random().toString(16).slice(2, 8);
    const client = await AgentPassportClient.registerOrg(BASE, {
      orgName: `TS SDK ${suffix}`,
      email: `ts-${suffix}@example.test`,
      password: 'correct-horse-battery',
      name: 'TS Owner',
    });
    const me = await client.me();
    assert.equal(me.role, 'OWNER');

    await client.createTool('payments.charge');
    const reg = await client.registerAgent({
      name: 'TS Procurement Agent',
      framework: 'typescript-sdk',
      model: 'gpt-6',
    });
    assert.equal(reg.agent.status, 'ACTIVE');
    assert.ok(reg.credentials.private_key);

    await client.createPolicy('allow-payments', {
      effect: 'ALLOW',
      priority: 100,
      actions: ['payments.*'],
      resources: ['tool:payments.*'],
      conditions: { environments: ['production'], amount_lt: '1000' },
      reason_code: 'POLICY_ALLOW_PAYMENTS',
    });
    await client.issueCapability(
      reg.agent_id,
      ['payments.charge'],
      ['tool:payments.charge'],
      { max_amount: '500.00', currency: 'USD', environments: ['production'] },
      3600,
      0
    );

    const ok = await client.execute(reg.credentials, {
      action: 'payments.charge',
      resource: 'tool:payments.charge',
      params: { amount: '42.00' },
      amount: '42.00',
      currency: 'USD',
      purpose: 'invoice',
      environment: 'production',
    });
    assert.equal(ok.status_code, 200);
    assert.equal(ok.data.allowed, true);
    assert.equal(ok.data.receipt.outcome, 'succeeded');

    const verify = await client.verifyReceipt(ok.data.receipt);
    assert.equal(verify.valid, true);

    const chain = await client.verifyEvidence();
    assert.equal(chain.valid, true);

    // Amount exceeds capability -> DENY
    const denied = await client.execute(reg.credentials, {
      action: 'payments.charge',
      resource: 'tool:payments.charge',
      params: { amount: '900.00' },
      amount: '900.00',
      currency: 'USD',
      environment: 'production',
    });
    assert.equal(denied.status_code, 403);
    assert.equal(denied.data.decision.decision, 'DENY');

    // Revocation immediately denies
    await client.revokeAgent(reg.agent_id, 'test complete');
    const afterRevoke = await client.execute(reg.credentials, {
      action: 'payments.charge',
      resource: 'tool:payments.charge',
      params: { amount: '1.00' },
      amount: '1.00',
      currency: 'USD',
      environment: 'production',
    });
    assert.equal(afterRevoke.status_code, 403);

    // Local keypair helper shape
    const kp = generateLocalKeypair();
    assert.equal(kp.public_key.length, 43);
    assert.equal(kp.private_key.length, 43);
  } finally {
    server.kill();
  }
});
