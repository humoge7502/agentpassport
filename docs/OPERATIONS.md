# AgentPassport Operations Runbook

## Health & monitoring
- `/healthz` — service up.
- `/readyz` — DB migrations applied.
- `/metrics` — Prometheus text format (agents, orgs, decisions, receipts, evidence, avg decision latency).

## Backup & restore
SQLite database lives at `AGENTPASSPORT_DB`. Back up `agentpassport.db`, `-wal`, and `-shm`
atomically (or use `sqlite3 .backup`). Restore by stopping the service, replacing the files,
and restarting. Verify with `GET /readyz` and `GET /api/v1/evidence/verify`.

## Key management
Platform evidence/gateway keys are encrypted at rest with AES-256-GCM using a key derived
from `AGENTPASSPORT_MASTER_KEY`. Rotate by taking a maintenance window; losing the master key
makes encrypted private keys unrecoverable.

## Emergency revocation
- Revoke agent: `POST /api/v1/agents/{id}/revoke` — immediately blocks gateway and cascades caps.
- Revoke capability: `POST /api/v1/capabilities/{id}/revoke` — cascades to delegated children.
- Revoke external issuer trust: `POST /api/v1/federation/trust/{id}/revoke`.
- Revoke API key: `DELETE /api/v1/api-keys/{id}`.

## Common customer-support diagnostics
- Decision rejected? `GET /api/v1/decisions/{decision_id}` shows `reason_codes`, `explanation`,
  policy version, trust snapshot, risk signals.
- Receipt invalid? `POST /v1/gateway/receipts/verify` and `GET /api/v1/receipts/{id}/verify`.
- Evidence chain broken? `GET /api/v1/evidence/verify` returns `broken_at` and `reason`.

## Known operational limits
- Single-node SQLite store; horizontal scaling requires migrating to PostgreSQL + Redis.
- Rate limits are per-agent per-minute.
