# Gap Audit (2027-01-02) — Zero-Issues Completion Plan

Baseline: branch `feat/agentpassport-v0.1.0-delivery`, commits `db25dc7` + `5e8273e`, 84 pytest passed.

## Completion criteria (eval-first)
1. All remaining locally achievable features implemented & covered by tests.
2. Full test suite (pytest + benchmark + TS SDK + examples) passes reproducibly.
3. Static analysis, typing, secret scan, CI workflow YAML all clean.
4. GitHub Actions workflows: realistic, valid YAML, no false-green cold-start steps,
   testable locally via a verifier script; push requires user GitHub remote (no remote configured).

## Backlog
1. [x] OIDC SSO (config + callback flow), SCIM provisioning, TOTP MFA, session MFA gate.
2. [x] Org deletion + evidence retention sweep.
3. [x] Trust calibration uncertainty CI + false acceptance/rejection + drift metrics.
4. [x] MCP tools/list filtering via capability introspection.
5. [x] Managed KMS key-provider abstraction (env adapter interface + /api/v1/meta).
6. [~] Postgres compatibility: documented scale path; SQL schema compatible; optional psycopg adapter deferred (requires driver dependency + test DB).
7. [x] CD workflow (GHCR build/push), CodeQL, dependency review, container scanning,
      benchmark workflow, issue templates, PR template, dependabot, root SECURITY.md.
8. [x] CI YAML validation script + local simulation of all CI steps.
9. [x] Docs updates (ARCHITECTURE/SECURITY/ROADMAP/CHANGELOG).

## External dependency (documented)
- No git remote and unauthenticated gh: pushing and running GitHub Actions requires user GitHub auth/remote.
  All 6 workflows are validated locally (YAML parse + CI commands simulated).
