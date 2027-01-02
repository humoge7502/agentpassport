# Architecture

## Overview

AgentPassport is a modular monolith (Python 3.12, FastAPI, SQLite) organized into clear domain
services that can be extracted into separate deployable components when load or compliance
justifies it. No microservice is introduced prematurely.

## Modules

| Layer | Module | Responsibility |
|-------|--------|----------------|
| Control Plane | `control.py`, `api/console.py` | Orgs, users, RBAC, sessions, API keys, audit, multi-org membership |
| Identity | `identity.py`, `keys.py`, `crypto.py` | Ed25519 identities, lifecycle, rotation, revocation, challenge-response, encrypted keys |
| Authorization | `authz/capabilities.py`, `policy.py`, `engine.py` | Signed attenuable capability tokens, delegation chains, versioned policies, deny-overrides decision engine, risk |
| Runtime Data Plane | `gateway.py`, `tools.py` | Signed request verification, replay/rate/quota checks, approval queue, tool mediation (builtin + SSRF-safe HTTP), signed receipts |
| Evidence | `evidence/ledger.py` | Per-org append-only hash chain, Ed25519 signatures, provenance classes, export, verification |
| Trust | `trust/engine.py` | 10 dimensions, recency decay, evidence-class weights, capability scoping, epochs, calibration (Brier/ECE) |
| Federation | `federation.py` | External issuer trust per purpose, credential verification → independently_verified evidence, revocation |
| Billing | `billing.py` | 5 plans, quotas, usage metering, draft invoices, disabled payment provider interface |
| Observability | `api/app.py` | `/healthz`, `/livez`, `/readyz`, Prometheus `/metrics`, structured errors |

## Data flow (protected execution)

```
Agent (Ed25519 key)
  │ POST /v1/gateway/execute  (signed 13-field canonical payload, nonce, timestamp)
  ▼
GatewayService.execute
  1. lookup agent (unknown -> 401, not attributed)
  2. verify signature / short-lived token (fail -> 401)
  3. agent status ACTIVE, timestamp skew, nonce single-use, rate limit
  4. authority chain: capability signature + full parent chain + attenuation + subject binding
  5. DecisionEngine: match active policies, deny-overrides, trust snapshot, risk signals
  6. outcome: ALLOW | DENY | HUMAN_APPROVAL | REVERIFY | UNKNOWN
     - UNKNOWN/DENY -> 403,  REVERIFY -> 409,  HUMAN_APPROVAL -> 202 + approval id
  7. ALLOW -> quota check -> tool execute (builtin/http SSRF-safe)
  8. sign receipt (platform gateway key), append evidence (hash chain), meter usage,
     resolve trust prediction, consume approval if used
```

## Service boundaries & trust boundaries

- **Agent boundary**: agents hold raw Ed25519 private keys; platform never needs them after
  registration (server-generated keys are returned once only).
- **Control-plane boundary**: console users authenticate with session tokens or API keys;
  RBAC enforced server-side; every query is scoped by `org_id`.
- **Data Plane boundary**: gateway accepts only signed requests or authenticated agent tokens.
- **Evidence integrity**: each record's hash includes `prev_hash`, `record_id`, `type`,
  `subject`, `occurred_at`, `payload_hash`; signed by platform evidence key.
- **Platform key custody**: evidence and gateway private keys encrypted at rest with AES-256-GCM
  using a master key derived from `AGENTPASSPORT_MASTER_KEY` (mandatory in production).

## Trust-boundary diagram

```
 ┌───────────────┐   signed req   ┌──────────────────────────┐  SQL (org-scoped)  ┌─────────────┐
 │  AI Agent     │ ─────────────▶ │ Runtime Gateway (Data)   │ ─────────────────▶ │   SQLite    │
 └───────────────┘                └──────────────────────────┘                    │  WAL file   │
        ▲                                   │ tool call                              └─────────────┘
        │ signed receipt                    ▼                                              ▲
 ┌──────┴────────┐  Bearer session  ┌──────────────────────────┐  console API             │
 │ Console User  │ ───────────────▶ │ Control Plane (FastAPI)  │ ─────────────────────────┘
 └───────────────┘                  └──────────────────────────┘
```

## Scalability path

- Stateless gateway logic can be extracted behind a load balancer with PostgreSQL shared state
  and Redis for nonce/rate counters; SQLite is the local/dev single-node store today.
- Per-org evidence chains shard naturally by `org_id`.
- Trust snapshots are computed per request from evidence tables; an async materialized view is
  the documented scale path for very high request volumes.

See `docs/adr/` for architecture decision records (if present) and `README.md` for the repository map.
