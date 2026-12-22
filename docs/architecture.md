# Identity architecture and design decisions

## Trust boundaries

| Boundary | Trusted input | Explicitly untrusted input |
|---|---|---|
| Authentication | Verified server-side session from an identity provider | Browser-provided subject, role or tenant IDs |
| Issuer | Authorized enrollment event and KMS-protected signing key | Arbitrary profile assertions from a client |
| Verifier | Local issuer trust policy and expected audience/subject/scope | Envelope fields, URLs, keys and assertions |
| Profile service | Authenticated actor and server-owned grants/storage | Profile identifiers and requested data fields |
| Audit pipeline | Validated security outcome and correlation ID | Full tokens, credentials and unnecessary personal fields |

## Sequence

```mermaid
sequenceDiagram
    participant C as Account
    participant I as Issuer
    participant V as Verifier
    participant R as Replay/status service
    participant P as Policy service
    C->>I: Authenticated request (production prerequisite)
    I-->>C: Signed short-lived presentation
    C->>V: Present signed envelope
    V->>V: Strict schema, pinned issuer key, signature
    V->>V: Audience, subject, scope, issuance and expiry
    V->>R: Confirm status, consume ID atomically
    R-->>V: Allow only first valid use
    V->>P: Authorize resource and fields
    P-->>C: Minimum authorized response
```

Subject binding depends on the verifier obtaining the expected subject from a trusted session or equivalent holder-bound authentication; it must never accept an expected subject supplied by the caller alone.

## Architecture decisions

**ADR-001 — Separate identification from assurance.** A persistent identifier identifies an account, not necessarily a unique human. Verification levels and their evidence must be separately represented, time-bounded and revocable. Do not use numerical addresses as secrets.

**ADR-002 — Signatures are not authorization.** Verify the full trusted context, not just the signature. Authorize an actual resource and each requested data field using server-derived tenant and ownership information.

**ADR-003 — Privacy by default.** Do not disclose contact information, organisation or internal server properties by default. Public metadata is allowlisted; additional information needs active scoped consent. Never include biometric templates or government identifiers in a presentation.

**ADR-004 — Replay state and revocation fail closed.** Use a short expiry and atomic one-time consumption. An in-memory demo is insufficient for multiple replicas; use a shared store with unique issuer-and-ID keys, expiry and capacity controls. Fail closed if checks are unavailable.

**ADR-005 — Prefer standards and managed key storage in production.** The compact lab format is deliberately nonstandard. Production should employ vetted JWT/VC libraries, strict issuer metadata and appropriate standards, KMS/HSM-managed keys, versioned key IDs, rotation, revocation and recovery procedures. Never allow an untrusted token to direct arbitrary verifier key fetches.

## Azure-oriented deployment reference (conceptual, not provisioned)

- Front door or API gateway: managed TLS, authentication integration, request size and rate limits.
- Application tier: managed identities, minimal RBAC, isolated workloads, private access paths where appropriate.
- Data tier: tenant-scoped database authorization, encryption, backup and retention controls.
- Key management: Key Vault or managed HSM, dedicated issuer principal, separation of key administration and use.
- Security monitoring: diagnostic logs to authorized Log Analytics workspace; Sentinel detections for sign-in changes, authorization denials and key access anomalies.
- Change control: infrastructure as code, reviewed policy, staged releases, automated negative authorization tests, rollback and evidence retention.

## Production readiness gaps

The lab has no server, persistence, real authentication, key rotation, federation, external verification, biometric processing, generic identity claim issuance or live telemetry. Before deployment, scope a real risk assessment, regulatory/privacy review, abuse controls and independent penetration testing.
