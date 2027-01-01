# AgentPassport Execution Tracker

## Repository Audit (Phase 0)
- Repository: `c:\Users\shubh\Passport`
- State at audit: empty directory, no Git history, no existing code.
- Toolchain verified: Node v26.15.1 (`node:sqlite` built-in), npm 11.21.3, pnpm 12.30.1, Bun 1.5.0, Python 3.12.10 (cryptography 51.0.1, fastapi 0.168.5, httpx 0.29.0, pydantic 2.14.4, PyJWT 2.15.1, PyNaCl 1.6.2, pytest 9.2.0, ruff 0.17.8, uvicorn 0.58.0), Docker 29.10.2.
- Git initialized on `main`; feature work on `feat/agentpassport-platform`.

## Architecture Decisions
- ADR-001: Modular monolith in TypeScript (`packages/core`, `packages/server`) backed by SQLite (`node:sqlite`) with PostgreSQL-compatible SQL schema and migration runner.
- ADR-002: Node built-in `crypto` Ed25519 for identity, JWS-style compact signed credentials, and SHA-256 hash-chained evidence ledger. No custom cryptographic primitives.
- ADR-003: Policy decision engine with outcomes ALLOW | DENY | HUMAN_APPROVAL | REVERIFY | UNKNOWN (UNKNOWN never silently becomes ALLOW). Explicit DENY always overrides trust/reputation.
- ADR-004: Fastify HTTP server (`packages/server`) hosting REST API, runtime enforcement gateway, MCP-style JSON-RPC protected tool server, and A2A agent card/verification endpoints.
- ADR-005: Next.js 16 / React 19 / Tailwind CSS v4 enterprise dashboard + public website (`apps/web`), backed by real API endpoints; issues tracked in `ISSUES.md`.

## Completed
- [ ] Monorepo scaffold & shared core contracts
- [ ] Identity infrastructure (Ed25519, lifecycle, key rotation/revocation, replay protection, issuers)
- [ ] Authorization & delegation engine (capabilities, policies, simulator, explainer)
- [ ] Runtime enforcement gateway (auth, rate limit, replay, fail-closed, approvals, receipts, circuit breaker)
- [ ] Trust & reputation engine (8 dimensions, calibration, time decay, anomalies, epochs)
- [ ] Evidence ledger (append-only, hash chain, receipts, provenance levels, integrity verification, exports)
- [ ] Federation (issuers, org trust policies, cross-org delegation, A2A verification)
- [ ] Enterprise control plane (users, RBAC, sessions, SCIM/OIDC/SAML adapters, SCIM-compatible users, audit logs, tenant isolation)
- [ ] Billing & commercial metering (5 tiers, quotas, usage metering, invoices, webhook adapter)
- [ ] Server API & route handlers + OpenAPI spec
- [ ] Python SDK (`sdk/python`) with tests
- [ ] TypeScript SDK (`sdk/typescript`) with tests
- [ ] MCP protected tool server & A2A integration + examples
- [ ] Framework adapters (LangGraph, CrewAI, OpenAI Agents SDK, Google ADK) + examples
- [ ] Public website (14 pages) & enterprise dashboard (23 pages) + Policy Simulator + Agent Detail
- [ ] AgentTrustBench (16 attack scenarios, positive/negative, reproducible)
- [ ] Performance & reliability tests
- [ ] Documentation suite (19 docs + ADRs + DD/sales pack)
- [ ] Docker / Compose / Kubernetes / IaC

## Known External Dependencies
- Real merchant/payment processor credentials (billing provider is disabled by default with local mock adapter)
- OIDC/SAML identity provider metadata & client secrets for production SSO (local dev mock IdP adapter provided)
- Container registry / cloud deployment credentials (local Docker build verified where daemon available)
- Independent third-party penetration test, SOC 2 / ISO 27001 audit (architecture and evidence templates prepared only)
