# Benchmarks (AgentTrustBench)

Run:
```powershell
uv run pytest benchmark -q
.venv\Scripts\python.exe -m pytest benchmark -q
```

## Current reproducible results

- **17/17 scenarios passing** (16 attack scenarios + 1 positive control).
- Test count at time of writing: see `pytest tests benchmark -q` output in `docs/FINAL_REPORT.md`.
- Harness: real FastAPI app + `Platform` + SQLite in-memory; no mocks inside the security boundary.

## Scenario summary
See `benchmark/README.md` for the full threat table (identity spoofing, signature forgery,
replay, excessive delegation, privilege escalation, evidence manipulation, reputation poisoning,
Sybil, collusion, revocation delay, trust laundering, gateway bypass, cross-tenant leakage,
policy confusion, model/config change, compromised tool server).

## Important caveat
These are first-party tests written by the maintainers, not an independent benchmark or
third-party pentest. Do not cite them as proof of production security. Reproducible for
external researchers to extend.
