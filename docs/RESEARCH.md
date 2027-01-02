# Research Notes

## Core thesis
Identity for autonomous agents is necessary but insufficient. Agents need *authority*
(capabilities with strict attenuation), *runtime enforcement* (fail-closed gateway),
*verifiable evidence* (hash-chained provenance), and *trust conditioned on capability and
evidence quality* rather than one opaque opaque score.

## Trust model properties implemented
- 10 explicit dimensions with methodology and confidence.
- Recency decay (half-life 30 days) and evidence-class weights
  (`agent_reported 0.2`, `platform_observed 0.5`, `tool_confirmed 0.8`, `independently_verified 1.0`).
- Capability-conditioned scopes (`payments`, etc.) so high trust in one family does not
  automatically transfer to another.
- Calibration metrics (Brier score, ECE) computed only from resolved real gateway predictions.
- Trust epochs triggered by material changes (model, prompt hash, config, owner, issuer,
  key rotation, delegation chain, tool permissions); trust never silently carries over.

## Open problems / limitations
- Statistical calibration requires real-world outcome volume; current metrics are computed
  from observed executions only and are not yet benchmarked at scale.
- Sybil resistance relies on organisation-controlled issuers and capability binding; global
  identity proves *who issued*, not *who is trustworthy*.
- Prompt-injection and tool-poisoning are mitigated at the authorization/mediation layer, not
  by attempting to solve LLM alignment.

## No unsupported claims
No claims of cryptographic novelty, self-audited certifications, or real customers.
