# Privacy Policy (technical summary)

This repository is a self-hosted platform. The operator running a deployment is responsible for
data protection obligations (GDPR/CCPA etc.) in their jurisdiction.

- Data stored: organisation/user accounts (passwords hashed), API key hashes, agent public keys,
  issuer private keys encrypted at rest, capabilities, policies, decisions, approvals, execution
  receipts (hashes + summaries, not raw sensitive payloads), hash-chained evidence records,
  incidents, audit logs, usage meters, draft invoices.
- No data is transmitted to an external analytics or telemetry service by this codebase.
- Payment processing is disabled until credentials are configured.
- Contact/owner information is controlled by whoever operates the deployment.
- This is not legal advice; obtain qualified legal review before production use.
