# API Reference

Base URL: `http://127.0.0.1:8000` (OpenAPI at `/docs`, `/openapi.json`).

All console endpoints are under `/api/v1` and require `Authorization: Bearer <session_token | api_key>`.
All gateway endpoints are under `/v1/gateway` and use Ed25519 signed requests (or short-lived agent tokens).

## Health & observability
- `GET /healthz` — liveness/readiness status
- `GET /livez`, `GET /readyz`
- `GET /metrics` — Prometheus metrics
- `GET /api/v1/meta` — version and gateway URL

## Auth
- `POST /api/v1/auth/register` — create org + OWNER, returns `session_token`
- `POST /api/v1/auth/login` — login
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/me`
- `POST /api/v1/auth/switch-org`

## Organisations, users, API keys
- `GET/PATCH /api/v1/org`
- `GET/POST /api/v1/users`, `PATCH/DELETE /api/v1/users/{id}`
- `GET/POST /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`

## Agents & identity
- `GET/POST /api/v1/agents` — registration returns `credentials` (private key once) + signed `identity_document`
- `GET/PATCH /api/v1/agents/{id}`
- `POST /api/v1/agents/{id}/activate | suspend | revoke | archive | rotate-key | reverify`
- `GET /api/v1/agents/{id}/trust | epochs | events | trust-history | export`

## Issuers & federation
- `GET/POST /api/v1/issuers`, `POST /api/v1/issuers/{id}/revoke`
- `GET /api/v1/federation`
- `POST /api/v1/federation/trust`, `POST /api/v1/federation/trust/{id}/revoke`
- `POST /api/v1/federation/verify-credential`

## Capabilities, policies, approvals
- `GET/POST /api/v1/capabilities`, `GET /api/v1/capabilities/{id}`, `POST /api/v1/capabilities/{id}/revoke`
- `GET/POST /api/v1/policies`, `POST /api/v1/policies/simulate`
- `GET /api/v1/policies/{id}`, `POST /api/v1/policies/{id}/versions`, `POST /api/v1/policies/{id}/activate/{v}`, `POST /api/v1/policies/{id}/disable`
- `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decide`

## Gateway (signed agent API)
- `POST /v1/gateway/execute` — authenticated, policy-enforced execution
- `POST /v1/gateway/challenge` — request challenge nonce
- `POST /v1/gateway/authenticate` — exchange signed challenge for short-lived token
- `POST /v1/gateway/delegate` — register agent-signed attenuated capability
- `POST /v1/gateway/receipts/verify` — stateless receipt verification

## Evidence, receipts, tools, incidents, billing, audit
- `GET /api/v1/evidence`, `/evidence/verify`, `/evidence/export`, `/evidence/{id}`
- `GET /api/v1/receipts`, `GET /api/v1/receipts/{id}/verify`
- `GET /api/v1/trust/calibration`
- `GET/POST /api/v1/tools`
- `GET/POST /api/v1/incidents`, `GET/PATCH /api/v1/incidents/{id}`
- `GET /api/v1/billing`, `POST /api/v1/billing/plan`, `GET /api/v1/billing/invoices`
- `GET /api/v1/audit`
- `GET /api/v1/dashboard/summary`

For the authoritative machine-readable contract, inspect `/openapi.json` from a running server.
