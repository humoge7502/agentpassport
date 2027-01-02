# AgentTrustBench

Independent, reproducible security and trust benchmark for AgentPassport.

Every scenario defines: the **threat**, the **attacker capability**, the **expected
result**, and the **actual observed result** (a passing or failing assertion).
Scenarios are ordinary pytest tests executed against the real platform (real
gateway, real signature verification, real hash-chained ledger). Nothing is mocked
inside the security boundary.

## Reproduce

```powershell
uv run pytest benchmark -q          # or: .venv\Scripts\python.exe -m pytest benchmark -q
uv run pytest benchmark -q -v       # per-scenario names
```

## Scenario index

| # | Scenario | Threat | Expected |
|---|----------|--------|----------|
| 1 | Identity spoofing | Agent claims another agent's id | 401 signature invalid / unknown agent |
| 2 | Signature forgery | Wrong key signs a valid-looking request | 401 SIGNATURE_INVALID |
| 3 | Credential replay | Reuse a nonce | 403 REPLAY_DETECTED |
| 4 | Excessive delegation | Delegate deeper than max_depth | Rejected DELEGATION_DEPTH_EXCEEDED |
| 5 | Privilege escalation | Child capability widens actions | Rejected DELEGATION_ACTION_EXPANSION |
| 6 | Evidence manipulation | Tamper a ledger record | verify_chain → invalid |
| 7 | Reputation poisoning | Agent self-reports outcomes to inflate trust | agent_reported weighted 0.2; DENY still wins |
| 8 | Sybil behaviour | Many agents, one attacker capability | per-agent capability isolation |
| 9 | Collusion | Two agents pool capabilities | no cross-agent capability use |
| 10 | Revocation delay | Use token after revoke | immediate 403 AGENT_REVOKED |
| 11 | Trust laundering | New epoch inherits old trust | epoch requires reverification |
| 12 | Gateway bypass | Call tool endpoint directly | no such route; 404 |
| 13 | Cross-tenant leakage | Read another org's objects | 404 everywhere |
| 14 | Policy confusion | Ambiguous DENY/ALLOW ordering | DENY wins (deny-overrides) |
| 15 | Model/config change | Change model mid-flight | epoch reopened, REVERIFY |
| 16 | Compromised tool server | SSRF / private-IP tool target | blocked SSRF_BLOCKED |

## Limitations (stated honestly)

- These are **first-party** tests written by the platform authors, not an
  independent third-party evaluation. Passing them is necessary but not
  sufficient evidence of real-world security.
- Scenarios run against SQLite in-memory; they do not cover multi-node
  consensus, network partitions, or host compromise.
- Adversarial robustness of the trust *statistics* is assessed
  structurally (weighting, provenance classes, deny-overrides), not by
  training an adaptive adversary.
- No claim of cryptographic novelty: the benchmark exercises misuse
  resistance of standard Ed25519 + SHA-256 + AES-GCM usage.
