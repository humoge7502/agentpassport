# AgentPassport

**Agent identity, capability authorization, runtime enforcement, verifiable evidence and multidimensional trust infrastructure.**

AgentPassport is a modular platform for governing autonomous AI agents. It provides cryptographic agent identities (Ed25519), capability-based delegation with strict attenuation, versioned policy evaluation (`ALLOW | DENY | HUMAN_APPROVAL | REVERIFY | UNKNOWN`), a fail-closed runtime enforcement gateway, signed execution receipts, a hash-chained evidence ledger, multidimensional capability-conditioned trust with explicit trust epochs, federated trust across organisations, an enterprise multi-tenant control plane, commercial metering, and a dependency-free enterprise console and website.

## Status & Honesty

- **Implemented and tested**: Python platform (`src/agentpassport`), FastAPI API (72 OpenAPI paths), gateway, identity lifecycle, delegation engine, policy engine + simulator, evidence ledger, trust engine + calibration + epochs, federation verification, RBAC + tenant isolation, billing/metering, Python SDK, static website (15 pages), console SPA, and pytest suite.
- **This repository is not independently certified** (no SOC 2 / ISO 27001 audit, no third-party penetration test). See `SECURITY.md`.
- **Payment provider is disabled by default** until merchant credentials exist; local development and tests use draft invoices and explicit disabled state.

## Quickstart

Requirements: Python 3.12+, `uv` (or `pip`), Node.js 20+ only if using the TypeScript SDK.

```powershell
# Clone / open repository
uv sync

# Run the full test suite
uv run pytest -q

# Start local API + dashboard + website
uv run python -m agentpassport.api.app   # if script entrypoint exists, else:
uv run uvicorn agentpassport.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

Open:
- Website: `http://127.0.0.1:8000/`
- Console: `http://127.0.0.1:8000/app`
- API docs: `http://127.0.0.1:8000/docs`
- Health: `http://127.0.0.1:8000/healthz`

### Complete lifecycle example

```powershell
uv run python examples/quickstart/quickstart.py http://127.0.0.1:8000
```

1. Register organisation
2. Register agent (Ed25519 identity generated + encrypted at rest)
3. Issue narrow capability
4. Define allow policy
5. Execute protected tool through gateway with signed request
6. Receive & verify signed execution receipt (stateless + tenant ledger link)
7. Verify hash-chained evidence ledger
8. Revoke agent
9. Confirm subsequent access is denied

## Architecture Overview

```
Agent / Framework (MCP, A2A, LangGraph, CrewAI, OpenAI Agents, ADK, HTTP, SDKs)
        │  signed request (Ed25519) / short-lived agent token / delegated capability
        ▼
Runtime Enforcement Gateway (/v1/gateway/*)
  authenticate → nonce/replay → rate limit → authority & delegation chain →
  versioned policy engine → multidimensional trust → risk → decision →
  approval if required → protected tool mediation → signed receipt → evidence
        ▼
Control Plane (/api/v1/*) ── Organisations, Users/RBAC, Policies, Capabilities,
  Issuers, Federation, Approvals, Incidents, Billing/Metering, Audit, Dashboard
        ▼
SQLite (WAL) + encrypted platform keys + append-only hash-chained evidence ledger
```

See `docs/ARCHITECTURE.md` for diagrams, data flow, trust boundaries, and ADRs.

## Repository Layout

- `src/agentpassport/` — core Python platform (API, identity, authz, evidence, trust, gateway, federation, billing, control)
- `tests/` — pytest suite (unit, integration, security, RBAC/tenant isolation, migrations, SDK, billing/federation)
- `sdk/python/` — Python SDK (`agentpassport_sdk`)
- `sdk/typescript/` — TypeScript SDK (`@agentpassport/sdk`)
- `integrations/` — working MCP policy bridge, A2A verification adapter, and framework adapters (LangGraph, CrewAI, OpenAI Agents SDK, Google ADK)
- `examples/` — runnable quickstart and integration examples
- `benchmark/` — AgentTrustBench reproducible security & trust benchmark
- `web/` — static commercial website (15 pages) and dependency-free console SPA
- `deploy/` — Docker, Docker Compose, Kubernetes manifests, IaC notes
- `docs/` — architecture, security, threat model, API, operations, governance, ADRs, sales & DD pack

## Documentation Index

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/SECURITY.md](docs/SECURITY.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/API.md](docs/API.md)
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md)
- [docs/CODE_OF_CONDUCT.md](docs/CODE_OF_CONDUCT.md)
- [docs/PRIVACY.md](docs/PRIVACY.md)
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
- [docs/RESEARCH.md](docs/RESEARCH.md)
- [docs/DESIGN_SYSTEM.md](docs/DESIGN_SYSTEM.md)
- [docs/OPERATIONS.md](docs/OPERATIONS.md)
- [docs/INCIDENT_RESPONSE.md](docs/INCIDENT_RESPONSE.md)
- [docs/DATA_GOVERNANCE.md](docs/DATA_GOVERNANCE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
- [docs/CHANGELOG.md](docs/CHANGELOG.md)
- `docs/adr/README.md` — architecture decision records
- `docs/commercial/README.md` — sales enablement, customer validation, acquisition/IP readiness

## Security

Report vulnerabilities privately per `docs/SECURITY.md`. Do not file public issues for security bugs.

## License

Apache-2.0 (see `LICENSE`).
