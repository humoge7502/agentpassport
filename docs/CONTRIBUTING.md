# Contributing to AgentPassport

## Pull request process
1. Fork or branch from `main` (use a focused branch).
2. Keep changes small and scoped.
3. Run `ruff check`, `mypy src`, and `pytest tests benchmark -q` before opening a PR.
4. Do not weaken or delete tests to pass CI; fix the underlying implementation.
5. Never commit secrets, private keys, `.env`, or database files.

## Good first issues (suggested)
- Add an OIDC adapter with local mock IdP tests.
- Add an evidence retention worker test covering plan limits.
- Add Postgres migration script for `migrations/001_initial.sql`.
- Extend MCP proxy to handle `resources/list` filtering.
- Add a TypeScript SDK method for `listDecisions` pagination.

## Reporting bugs
Open an issue with reproduction steps, expected vs actual, and environment.

## Security issues
Follow `docs/SECURITY.md` — do not file public issues.

## Code style
- Python 3.12+, type annotations, `ruff` (line length 120), `mypy`.
- No floating-point numbers in signed JSON payloads (use decimal strings).
