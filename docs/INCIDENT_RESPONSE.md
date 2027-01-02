# Incident Response Plan

1. **Detect** — alerts from `/metrics`, failed receipts, anomaly evidence (`security.anomaly`),
   customer report, or revocation event.
2. **Triage** — open an incident via `POST /api/v1/incidents` (severity low/medium/high/critical),
   link affected `agent_id`, and record timeline entries via `PATCH /api/v1/incidents/{id}`.
3. **Contain** — immediately revoke the suspect agent (`POST /api/v1/agents/{id}/revoke`),
   revoke its capabilities, revoke API keys, revoke federation trust if an external issuer is
   implicated, and suspend pending approvals.
4. **Investigate** — inspect `GET /api/v1/evidence`, `GET /api/v1/decisions`,
   `GET /api/v1/receipts`, `GET /api/v1/audit`, and `GET /api/v1/agents/{id}/events`.
5. **Eradicate & recover** — rotate keys, update policies, reverify agent identity/epoch,
   redeploy if platform key compromise is suspected.
6. **Post-incident** — document root cause, update threat model/benchmark if a new attack class
   was found, and notify affected parties per legal/contractual obligations.

Note: no independent incident response retainer or SOC exists yet; this is the product's
built-in workflow and a template for the operator.
