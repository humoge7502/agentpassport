# Deployment Guide

## Environment variables

| Variable | Default | Notes |
|----------|---------|-------|
| `AGENTPASSPORT_ENV` | `development` | Set `production` for hardened validation |
| `AGENTPASSPORT_DB` | `./data/agentpassport.db` | SQLite path |
| `AGENTPASSPORT_HOST` | `127.0.0.1` | Bind address |
| `AGENTPASSPORT_PORT` | `8000` | Port |
| `AGENTPASSPORT_PUBLIC_URL` | `http://127.0.0.1:8000` | Public base URL |
| `AGENTPASSPORT_MASTER_KEY` | dev default | **Required in production**, >= 32 chars |
| `AGENTPASSPORT_SIGNUP_ENABLED` | `true` | Must be set explicitly in production |
| `AGENTPASSPORT_FAIL_CLOSED` | `true` | Fail-closed default |
| `AGENTPASSPORT_REQUEST_SKEW` | `300` | Max clock skew seconds (30–3600) |
| `AGENTPASSPORT_NONCE_TTL` | `600` | Nonce retention seconds |
| `AGENTPASSPORT_RATE_LIMIT` | `600` | Per-agent requests/minute |
| `AGENTPASSPORT_CORS_ORIGINS` | empty | Comma-separated allowed origins |
| `AGENTPASSPORT_WEB_DIR` | `web/` | Static website/console directory |

## Docker
```powershell
docker build -t agentpassport:0.1.0 .
docker run --rm -p 8000:8000 -v agentpassport-data:/data agentpassport:0.1.0
```

## Docker Compose
```powershell
docker compose up --build
```

## Kubernetes
```powershell
kubectl apply -f deploy/k8s/deployment.yaml
```
Create `agentpassport-secrets` with key `master-key` (>= 32 random chars) before deploying.

## Production checklist
- Set `AGENTPASSPORT_ENV=production`, a strong `AGENTPASSPORT_MASTER_KEY`, and
  `AGENTPASSPORT_SIGNUP_ENABLED=false` (invite users via API/admin).
- Terminate TLS at a reverse proxy.
- Back up `agentpassport.db` (plus `-wal`/`-shm`) regularly; restore by stopping the service and
  replacing the DB file.
- Configure external monitoring on `/readyz` and `/metrics`.
- Payment provider is disabled until merchant credentials exist (see `billing.py`).

## Health & readiness
- `GET /healthz`, `/livez`, `/readyz`, `/metrics`.
