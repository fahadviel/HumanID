# Threat model and control coverage

**Scope:** educational issuer/verifier/policy modules, not a deployed SaaS.  
**Assets:** signing key, account/session boundary, identity claims, consent records, profile properties, replay state and audit records.

| Threat / failure mode | Control pattern | Lab evidence | Residual production risk |
|---|---|---|---|
| Tampered claim | Verify Ed25519 signature against configured issuer key | Tampering test | Key compromise or implementation defects |
| Issuer spoofing | Allowlisted issuer-to-public-key mapping | Unknown issuer test | Trust registry governance and rotation |
| Wrong relying party | Exact audience and expected subject checks | Wrong audience/subject test | Trusted session and holder binding prerequisite |
| Excess privilege | Exact scope check plus resource and property policies | Scope and property tests | All routes must consistently call enforcement |
| Replay | One-time consumption with expiry and bounded state | Replay/capacity tests | Durable atomic distributed storage required |
| Expired or revoked grant | Expiry, issuer status check, fail closed | Expiry and revocation tests | Status service availability, freshness and races |
| Cross-tenant disclosure | Explicit tenant and resource matching | Cross-tenant negative test | Database authorization and tenant validation |
| Excessive personal data | Property allowlist and expiring consent | Consent and owner tests | Data retention, inferred identities and human error |
| Denial of service | Bound envelope, bounded replay capacity | Oversize and capacity tests | Gateway throttling and distributed rate limits |
| Audit leakage | Redact credentials and raw claims | Design only | Logging integration and review required |
| Identity fraud | Distinguish account ID from verified identity | Design only | Independent enrollment, abuse prevention and recovery |

## Review checklist

- Require authenticated session claims from a verified identity provider.
- Treat caller-supplied tenant, subject, role and resource fields as untrusted.
- Check key rotation, storage and revocation under operational failure.
- Enforce deny-by-default and test every API route for object-level authorization.
- Define deletion, revocation, consent withdrawal, retention and incident notification processes.
- Test gateway limits, failure mode, concurrency and replay across replicas.
- Ensure logging contains correlation IDs and outcomes, not credential or unnecessary profile content.

The checklist uses OWASP API Security Top 10 as background: https://owasp.org/API-Security/
