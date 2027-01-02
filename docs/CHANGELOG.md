# Changelog

## [0.1.0] — Unreleased (first working platform)

### Added
- Core Python platform: identity, capabilities, policies, gateway, evidence ledger, trust engine,
  federation, billing, control plane, FastAPI API (`src/agentpassport`).
- FastAPI console API (`/api/v1`) and signed gateway (`/v1/gateway`).
- Python SDK (`sdk/python/agentpassport_sdk`), TypeScript SDK (`sdk/typescript`).
- MCP stdio proxy (`integrations/mcp/mcp_proxy.py`), A2A verifier (`integrations/a2a/verifier.py`),
  framework adapters (`integrations/frameworks/adapters.py`).
- Static website (15 pages) and dependency-free console SPA (`web/`).
- AgentTrustBench (`benchmark/`) with 17 reproducible scenarios.
- Tests: unit, integration, security, RBAC/tenant isolation, migrations, SDK, billing, federation,
  MCP/A2A/framework integrations.
- Docker, Docker Compose, Kubernetes manifests, CI workflow.
- Documentation suite under `docs/`.

### Fixed
- Gateway `_select_authority` now enforces capability subject binding (`subject_agent_id == agent_id`)
  when a caller supplies a `capability_id` from the same organisation (prevents same-org capability
  theft); surfaced by AgentTrustBench scenarios 8/9.
- Federation test fixture used a hardcoded past expiry; made clock-relative.
- `Capabilities.verify_chain` mypy type guard for action/resource presence.
- Ruff lint cleaned across `src`, `tests`, `sdk`, `benchmark`, `integrations`.
