# Measured Performance & Reliability Baseline

All numbers below were **measured locally** on 2027-01-02 via
`.venv\Scripts\python.exe scripts/bench_perf.py` (in-process FastAPI TestClient, SQLite
in-memory, real signatures and ledger). They are **not** production or distributed numbers.

## Gateway throughput & latency (200 signed executions, sequential)
- Throughput: ~110 req/s in-process
- Median latency: 7.97 ms; p95: 22.46 ms; p99: 31.29 ms; max: 33.00 ms
- Deny path (100 over-limit requests): median 3.77 ms; p95: 16.78 ms

## Reliability tests included in suite
- Replay protection, rate limiting, approval expiry, quota enforcement.
- Tool failure produces failed receipt (never silent allow).
- SSRF/private-IP blocking for HTTP tools.
- Evidence tamper detection.
- Migration tests (`tests/test_migrations.py`) on fresh DB.
- Graceful shutdown handler in `src/agentpassport/api/app.py`.

## Reproduce
```powershell
.venv\Scripts\python.exe scripts/bench_perf.py
```

## Honest limits
- Single-threaded / sequential measurement; no load generator against a network port.
- SQLite in-memory is faster than disk WAL; network + TLS + Postgres would change figures.
- No independent performance audit has been performed.
