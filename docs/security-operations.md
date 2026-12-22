# Security operations runbook (reference)

## Telemetry contract

A production service should emit structured events: timestamp, correlation ID, event type, issuer ID, target audience class, operation, outcome and coarse reason code. Pseudonymize account identifiers where possible. Do not log raw signed tokens, one-time codes, private keys, access tokens, credentials or unnecessary profile properties.

## Triage workflow

1. **Validate the signal:** identify affected component, time window, operation and error rate. Correlate issuer, verifier, identity and gateway logs using a correlation ID.
2. **Contain:** for a confirmed unauthorized issuer-key event, isolate the signing principal, quarantine the impacted key, update the trust registry and invalidate affected claims. Follow authorized change and incident procedures.
3. **Investigate:** compare recent key changes, role changes, sign-ins, authorization denials, consent history and workload changes. Preserve evidence securely.
4. **Recover:** rotate keys through approved KMS workflows, verify audience and policy configuration, reinstate controlled access and validate with negative tests.
5. **Document:** record impact, decision owners, evidence, timeline, root cause, corrective actions and follow-up controls. Coordinate any required notifications through legal/security leadership.

## Example detection priorities

- Sustained authorization denials or sudden spikes in conditional access failures.
- Privileged role changes outside an approved change window.
- Issuer signature failures, unknown issuer attempts, invalid audience and replay guard exhaustion.
- Unexpected key operations or unusual managed identity requests.
- Missing log ingestion or status-service outages.

The examples under `ops/` illustrate general Microsoft security operations. They require authorized log access/modules and the appropriate data sources. They are not proof of malicious activity, and use no live customer data.
