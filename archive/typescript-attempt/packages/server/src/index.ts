import { buildApp } from './app.js';

const port = Number(process.env.PORT || 4000);
const host = process.env.HOST || '0.0.0.0';
const dbPath = process.env.AGENTPASSPORT_DB_PATH || './data/agentpassport.db';

const { app, state } = buildApp(dbPath);

const shutdown = async () => {
  await app.close();
  state.db.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

app.listen({ port, host }).then(() => {
  console.log(`AgentPassport server listening on http://${host}:${port}`);
});
