# Changelog

## [0.1.1] — Enterprise completion & GitHub Actions

### Added
- Migration `002_enterprise_sso_mfa_scim_retention.sql`: `users.mfa_secret_enc`, `users.mfa_enabled`,
  `sessions.mfa_verified`, `oidc_configs`, `scim_tokens`, `scim_groups`, `retention_runs`.
- OIDC SSO config + callback login (`/api/v1/org/oidc`, `/api/v1/auth/oidc/callback`).
- SCIM 2.0 token + user provisioning/listing/deletion (`/api/v1/scim/tokens`, `/api/v1/scim/v2/Users`).
- TOTP MFA (RFC 6238) setup/verify/disable + session MFA gate (`/api/v1/auth/mfa/*`).
- Organisation deletion with name confirmation (`/api/v1/org/delete`) and retention sweep
  (`/api/v1/org/retention/run`).
- Calibration extended with Wilson 95% confidence interval, uncertainty std, FAR, FRR, drift.
- KMS key-provider abstraction (`src/agentpassport/kms.py`; reported in `/api/v1/meta`).
- MCP proxy capability-introspection discovery filtering (no ALLOW-policy dependency).
- 6 GitHub Actions workflows: `ci.yml` (4 jobs), `cd.yml` (GHCR + Trivy), `codeql.yml`,
  `security.yml` (dependency review + gitleaks + pip-audit), `benchmark.yml`, `release.yml`.
- Dependabot config, issue templates, PR template, root `SECURITY.md`, `scripts/validate_workflows.py`.
- `tests/test_enterprise_sso_mfa_scim.py` (7 new tests).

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
