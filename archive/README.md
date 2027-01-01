# Archive — unfinished TypeScript attempt

`typescript-attempt/` contains partial work produced by a concurrent agent
session that was building an alternative TypeScript implementation of the same
mandate in this repository between 14:18 and 14:40 on 2027-01-01.

It is preserved here for provenance and was **not** integrated: it contained a
partial `packages/core` (schema, trust, policy, gateway, evidence, federation,
billing, enterprise modules), a skeleton Fastify server, Next.js config with no
pages, no runnable server, and no recorded test results. Its `EXECUTION_TRACKER.md`
shows every work item unchecked.

The canonical implementation of AgentPassport is the Python platform in
`src/agentpassport` with the FastAPI server, the dashboard in `web/`, the SDKs
in `sdk/`, integrations in `integrations/`, and the benchmark in `benchmark/`.

Nothing in this directory is imported, built, or shipped.
