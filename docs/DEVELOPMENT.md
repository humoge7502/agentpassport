# Development Guide

## Prerequisites
- Python 3.12+ (`uv` recommended), Node.js 20+ (only for TypeScript SDK), Docker (optional).

## Setup
```powershell
uv sync
uv run pytest -q
uv run ruff check src tests sdk benchmark integrations
uv run mypy src
```

## Run locally
```powershell
uv run uvicorn agentpassport.api.app:create_app --factory --host 127.0.0.1 --port 8000
```
- Website: `http://127.0.0.1:8000/`
- Console: `http://127.0.0.1:8000/app`
- Swagger: `http://127.0.0.1:8000/docs`

## Regenerate static website
```powershell
uv run python scripts/build_site.py
```

## Tests
- Unit/integration/security: `uv run pytest tests -q`
- AgentTrustBench: `uv run pytest benchmark -q`
- TypeScript SDK: `cd sdk/typescript && npm install && npm run typecheck && npm test`
- Run quickstart against local server: `uv run python examples/quickstart/quickstart.py http://127.0.0.1:8000`

## Adding an integration
1. Implement adapter under `integrations/<name>/`.
2. Add test under `tests/test_integrations.py` exercising a real gateway call.
3. Document compatibility/limitations in `docs/INTEGRATIONS.md`.
4. Do not claim support until a test passes.
