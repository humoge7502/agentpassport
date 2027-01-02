# Data Governance

## Data classification

| Category | Tables | Classification | Notes |
|----------|--------|---------------|-------|
| Customer account | `orgs`, `users`, `memberships`, `sessions`, `api_keys` | Confidential | Passwords scrypt-hashed; API keys SHA-256 hashed, shown once |
| Identity | `issuers`, `agents`, `agent_keys`, `agent_events` | Confidential | Issuer private keys encrypted AES-256-GCM; agent private keys not stored |
| Authorization | `capabilities`, `policy_sets`, `policy_versions`, `decisions`, `approvals` | Confidential | Tenant scoped |
| Evidence | `evidence_records`, `receipts` | Confidential / audit | Per-org hash chain; payload may contain tool metadata, never raw private keys |
| Trust | `trust_scores`, `trust_events`, `trust_epochs`, `trust_predictions` | Confidential | Recomputed from evidence |
| Security events | `incidents`, `audit_log`, `nonces`, `challenges`, `rate_counters` | Security | Nonces/rate counters are ephemeral |
| Billing | `subscriptions`, `invoices`, `usage_records` | Confidential | Payment provider disabled by default |

## Tenant scoping
Every tenant-owned table carries `org_id`, and every query filters by `org_id`. Tested in
`tests/test_rbac_tenant.py` and `benchmark` scenario 13.

## Retention & deletion
- Nonces and rate counters are pruned automatically when expired.
- Plan-based retention (`evidence_retention_days`) is configured per plan; `retention_days`
  is an allowed org setting.
- Full org deletion is not exposed via API in this release; operator can delete the org row
  (cascades memberships/sessions/etc.) and archive evidence per contractual obligations.

## Secrets
Never commit `.env`, keys, or tokens. `.gitignore` excludes them and `scripts/check_secrets.py`
scans in CI.

## Privacy
See `docs/PRIVACY.md` and `/privacy` website page.
