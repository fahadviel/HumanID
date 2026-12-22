# HumanID | Identity & Security Engineering Lab

A hands-on reference implementation for designing **privacy-aware digital identity systems**, focused on explicit trust boundaries, least privilege, short-lived signed claims, replay prevention, data minimisation and object-level authorization.

**Maintainer:** Fahad Ahmad · Cloud, Security, Infrastructure & Modern Workplace Engineering  
[Professional portfolio](https://fahad-ahmad-portfolio.vercel.app)

> Status: educational security reference, not a production identity provider, identity-verification service, or proof of personhood. All demo accounts and keys are synthetic. This repository is independent of employer systems and contains no customer data or proprietary production scripts.

## Enterprise engineering workbench

Expanded portfolio covering **endpoint engineering, endpoint security, cloud engineering, cloud security, modern workplace, IAM/PAM, vulnerability management, SOC operations and infrastructure automation**.

- [Practice map and execution instructions](enterprise/README.md)
- [Azure / hybrid infrastructure migration and security control architecture](enterprise/architecture.md)
- [Evidence-aware endpoint, workload and vulnerability assessment engine](enterprise/src/assessment.mjs) — eight additional automated tests.
- [Read-only Intune inventory](enterprise/examples/intune-inventory.ps1) and [macOS readiness checks](enterprise/examples/macos-readiness.sh).
- [Sentinel identity correlation](enterprise/examples/identity-correlation.kql) and [Defender endpoint exposure hunting](enterprise/examples/endpoint-hunt.kql).

Run `npm test` for both labs (23 tests locally passed). Cloud scripts and KQL are reference examples requiring authorized environment validation.

## Identity engineering capabilities

| Domain | Demonstrated design |
|---|---|
| Identity assurance | An account identifier, authenticated session and verified real-world identity are separate concepts. |
| Cryptographic verification | Ed25519 verification using trusted issuer keys; strict payload shape, audience, subject, scope, time and signature checks. |
| Replay resistance | One-time presentation consumption with expiry and bounded memory; documented migration to a shared atomic store. |
| Zero Trust authorization | Tenant isolation, object ownership, expiring consent grants and explicit property allowlists. |
| Secure operations | Fail-closed issuer status checks, documented incident response, least-privilege monitoring and audit design. |
| Engineering quality | 15 identity-focused automated security tests on Node.js; no external runtime dependencies. |

## Reference architecture

```mermaid
flowchart LR
  U["Account holder"] --> A["Authentication boundary"]
  A --> I["Trusted issuer"]
  I --> K["Issuer key / KMS"]
  I --> C["Short-lived signed claim"]
  C --> V["Verifier"]
  V --> R["Issuer status + replay guard"]
  V --> P["Authorization policy"]
  P --> D["Scoped profile data"]
  P --> M["Redacted security audit"]
```

The demo implements the verifier, one-time presentation store and object/property authorization as local modules. The authentication provider, KMS, distributed replay store, database, audit pipeline and issuer status service in the architecture are production integration requirements, not deployed services.

## Run locally

Requires Node.js 20 or later. No credentials, cloud subscription or paid service required.

```bash
git clone https://github.com/fahadviel/HumanID.git
cd HumanID
npm test
npm run demo
```

Expected demo output:

```text
First verification: true
Second verification: replay-or-capacity
Public view: { displayName: 'Example Person', publicHandle: 'example' }
```

## Repository map

- [Claim issuance and verification](src/claims.mjs) — strict validation, Ed25519, audience and subject binding, required scope, revocation, bounded replay guard.
- [Authorization policy](src/authorization.mjs) — tenant isolation, owner access, consent expiry, resource checks and property filtering.
- [Security tests](test/security.test.mjs) — acceptance, tampering, replay, expiry, wrong audience, missing trust, unavailable status, cross-tenant isolation and revoked grants.
- [Architecture and decisions](docs/architecture.md) — trust boundaries, control design, trade-offs and production migration.
- [Threat model](docs/threat-model.md) — attack surfaces, preventive/detective controls and residual risks.
- [Operations runbook](docs/security-operations.md) — incident triage, key compromise response, telemetry and audit.
- [Operational examples](ops/) — illustrative KQL and PowerShell for authorized enterprise environments; no customer-specific code.

## What this project does not prove

An Ed25519 signature establishes that a trusted key signed a claim; it does not prove the holder is a unique human, that claim data is true, that an account is legally identified, or that the presentation is resistant to theft before its first use.

A production release must use reviewed standards implementations (OIDC/OAuth, appropriate VC protocols or signed-token libraries), a verified enrollment process, trusted session identity, durable status/replay storage, secure recovery, rate limits, key rotation, monitoring and an independent security review. This project is a reference for engineering discussion, not a replacement for production identity controls.

## References

- [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [Node.js crypto API](https://nodejs.org/api/crypto.html)
- [RFC 8725: JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725) (background for standards-based token validation; the lab envelope is not a JWT)
