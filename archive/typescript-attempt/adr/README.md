# Architecture Decision Records — AgentPassport

## ADR-001: TypeScript Modular Monolith with SQLite (`node:sqlite`)
- **Status**: Accepted
- **Context**: Bootstrapped product must run from a clean checkout with low operational cost, deterministic local tests, and enterprise reliability.
- **Decision**: Implement domain engine in `packages/core`, HTTP gateway/API in `packages/server` (Fastify), and Next.js enterprise console/website in `apps/web`. Use Node v24+ built-in `node:sqlite` with parameterized SQL and migrations in `packages/core/src/db.ts`.
- **Consequences**: Zero external runtime DB daemon required locally; schema uses PostgreSQL-compatible relational design for future migration; horizontal scale path extracts gateway statelessly with shared PostgreSQL/Redis.

## ADR-002: Ed25519 Cryptography via OpenSSL-Backed Built-in `crypto`
- **Status**: Accepted
- **Context**: Agent identity credentials, execution receipts, evidence ledger records, and A2A cards require strong asymmetric signatures without bespoke cryptography.
- **Decision**: Use Node's built-in `crypto.generateKeyPairSync('ed25519')`, `crypto.sign`, `crypto.verify`, SHA-256, and scrypt. Credentials use compact base64url EdDSA JWS format with max 1-hour TTL.
- **Consequences**: No hand-rolled primitives; deterministic verification; keys remain in PEM form compatible with OpenSSL/KMS.

## ADR-003: Fail-Closed Policy Decision Engine (`ALLOW | DENY | HUMAN_APPROVAL | REVERIFY | UNKNOWN`)
- **Status**: Accepted
- **Context**: Autonomous agents must never inherit permission by ambiguity or high reputation.
- **Decision**: Explicit `DENY` rules execute before capability grants and trust checks. Missing active policy yields `UNKNOWN` (which maps to deny at gateway). `HUMAN_APPROVAL` creates a real approval queue entry. Policy simulation executes the same engine with `enforcementStatus: SIMULATED` and never invokes tool adapters.
- **Consequences**: Predictable enforcement; high trust cannot override security prohibition; simulation cannot cause side effects.

## ADR-004: Append-Only Hash-Chained Evidence Ledger with Provenance Levels
- **Status**: Accepted
- **Context**: Security investigations require tamper-evident execution receipts while distinguishing signed claims from verified outcomes.
- **Decision**: Every evidence record stores `sequence`, `prevHash`, `payloadHash`, `recordHash`, and Ed25519 `signature`. Records are tagged with levels 1–4 (agent-reported, platform-observed, tool-confirmed, independently verified). A valid signature proves integrity/authenticity of the signer, never the truth of the claim.
- **Consequences**: Tampering breaks hash-chain or signature verification; independent verification requires level 3/4 provenance.

## ADR-005: Multi-Dimensional Capability-Conditioned Trust & Reassessed Trust Epochs
- **Status**: Accepted
- **Context**: Single opaque scores cannot be audited or defended against reputation laundering.
- **Decision**: Maintain 8 weighted trust dimensions with confidence, sample counts, methodology, limitations, time decay, calibration metrics (Brier, ECE), and explicit trust epochs triggered by material changes (model, prompt hash, owner, issuer, key, capabilities, delegation chain). Trust never transfers silently across epochs.
- **Consequences**: Auditable explanations; policy rules can gate on minimum trust threshold without overriding explicit denies.

## ADR-006: SQLite Local Persistence + Injectable Interfaces for Cloud Services
- **Status**: Accepted
- **Context**: Founder bootstrapping requires zero paid infrastructure lock-in while preserving enterprise extension points.
- **Decision**: Provide local implementations for SSO (mock OIDC/SAML), billing (`DisabledBillingProvider` + `MockBillingProvider`), and federation peers. Never fabricate payment or deployment success when credentials are absent.
- **Consequences**: Full feature validation locally; production credentials are the sole external dependency for live payments and live IdP federation.
