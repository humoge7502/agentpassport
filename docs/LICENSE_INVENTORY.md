# Third-Party Dependency & License Inventory

Generated manually for due diligence; verify exact versions with `uv.lock` / `package-lock.json`.

## Python runtime dependencies (`pyproject.toml`)
| Package | License (typical) | Purpose |
|---------|------------------|---------|
| fastapi | MIT | HTTP API framework |
| uvicorn | BSD-3-Clause | ASGI server |
| pydantic | MIT | Validation |
| cryptography | Apache-2.0 / BSD-3-Clause | Ed25519, AES-GCM, scrypt |
| python-multipart | Apache-2.0 | Multipart form support |

## Python dev dependencies
pytest (MIT), pytest-cov (MIT), httpx (BSD-3-Clause), ruff (MIT), mypy (MIT)

## TypeScript SDK (`sdk/typescript/package.json`)
Zero runtime dependencies. Dev: `@types/node` (MIT), TypeScript (Apache-2.0).

## Frontend (`web/`)
No third-party JS/CDN libraries. Plain HTML/CSS/JS written in this repository.

## Notes
- No GPL/AGPL/SSPL dependencies identified.
- Run `pip-licenses` / `license-checker` in CI for continuous inventory.
