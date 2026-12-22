# Enterprise Engineering Workbench

Companion lab for Fahad Ahmad's professional portfolio. These are newly authored, reproducible engineering demonstrations using synthetic inputs, not employer assets or proof of prior production deployments.

| Practice | Demonstration | Operational decision |
|---|---|---|
| Endpoint engineering / modern workplace | [Graph inventory](examples/intune-inventory.ps1), [macOS readiness](examples/macos-readiness.sh) | Identify stale or noncompliant devices; validate before remediation. |
| Endpoint security / vulnerability management | [Assessment engine](src/assessment.mjs), [endpoint hunting](examples/endpoint-hunt.kql) | Prioritize confirmed exposure, missing evidence and control failures. |
| Cloud engineering / infrastructure | [Cloud design & migration runbook](architecture.md), assessment engine | Assess private connectivity, backup, logging and privileged access before migration. |
| Cloud security / SOC / IAM | [Identity correlation](examples/identity-correlation.kql), architecture | Correlate authentication failures with success; verify evidence before escalation. |
| Microsoft 365 / compliance | [Operational control matrix](architecture.md) | Stage DLP, Conditional Access and security controls; review exceptions. |

## Local execution

From repository root, run:

```bash
node --test enterprise/test/assessment.test.mjs
node enterprise/src/assessment.mjs
```

No cloud credentials or packages are required for the synthetic assessment. The engine emits deterministic JSON findings, preserves unknown evidence as unknown, and distinguishes confirmed failures from review items. Its risk tiers are an illustrative operational decision policy, not CVSS or a validated risk model.

PowerShell requires Microsoft.Graph.Authentication, an authorized tenant and delegated DeviceManagementManagedDevices.Read.All permissions. The KQL examples require relevant data sources and workspace-specific validation. No live tenant tests were performed. Scripts are read-only, but outputs may contain sensitive asset identifiers; protect exports.
