import { AgentPassportClient } from '../sdk/typescript/dist/index.js';

const BASE = process.argv[2] || 'http://127.0.0.1:8000';
const suffix = Math.random().toString(16).slice(2, 8);

const client = await AgentPassportClient.registerOrg(BASE, {
  orgName: `TS Quickstart ${suffix}`,
  email: `ts-${suffix}@quickstart.test`,
  password: 'correct-horse-battery',
  name: 'TS Owner',
});
await client.createTool('payments.charge');
const agent = await client.registerAgent({ name: 'TS Agent', framework: 'typescript-sdk' });
await client.createPolicy('allow-payments', {
  effect: 'ALLOW', actions: ['payments.*'], resources: ['tool:payments.*'],
  conditions: { environments: ['production'], amount_lt: '1000' }, reason_code: 'POLICY_ALLOW_PAYMENTS',
});
await client.issueCapability(agent.agent_id, ['payments.charge'], ['tool:payments.charge'],
  { max_amount: '500.00', currency: 'USD', environments: ['production'] });

const res = await client.execute(agent.credentials, {
  action: 'payments.charge', resource: 'tool:payments.charge', params: { amount: '42.00' },
  amount: '42.00', currency: 'USD', environment: 'production',
});
if (!res.data.allowed) throw new Error('expected ALLOW');
const verified = await client.verifyReceipt(res.data.receipt);
if (!verified.valid) throw new Error('receipt invalid');
await client.revokeAgent(agent.agent_id, 'quickstart complete');
const denied = await client.execute(agent.credentials, {
  action: 'payments.charge', resource: 'tool:payments.charge', params: { amount: '1.00' },
  amount: '1.00', currency: 'USD', environment: 'production',
});
if (denied.status_code !== 403) throw new Error('expected denial after revoke');
console.log('TypeScript quickstart OK:', res.data.receipt.receipt_id);
