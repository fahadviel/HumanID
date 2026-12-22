# Enterprise cloud, identity and workplace reference design

Conceptual design for a regulated organization. Not a customer topology or provisioned environment.

```mermaid
flowchart LR
  U[Managed endpoints] --> E[Entra ID and Conditional Access]
  E --> M[Microsoft 365]
  E --> A[Azure workload gateway]
  A --> W[Private workload subnet]
  W --> D[Private endpoint and data tier]
  W --> K[Key Vault via managed identity]
  E --> L[Log Analytics]
  W --> L
  L --> S[Sentinel and SOC triage]
  U --> X[Defender XDR]
  X --> S
```

## Architecture decisions and operational acceptance

| Control area | Design and validation | Rollback / evidence |
|---|---|---|
| Network | Hub/spoke segmentation, least-privilege NSGs, private endpoints and private DNS, tested routing and egress. | Preserve prior routes; test DNS, application dependency paths and deny rules. |
| Identity | Managed identities, scoped RBAC, PIM and report-only Conditional Access during staged rollout; emergency access procedure. | Exclude approved emergency access, document rollback and test sign-ins. |
| Cloud posture | Azure Policy audit before enforcement, Defender for Cloud recommendations, authorized exceptions with expiry. | Export compliance evidence; review impact of deny policies before promotion. |
| Endpoint | Intune pilot rings, Defender health, BitLocker escrow verification, Jamf FileVault and app lifecycle. | Stop rollout; use approved remediation and recovery-key procedure. |
| Microsoft 365 | Purview classification and DLP in simulation before enforcement; Exchange, SharePoint and OneDrive governance. | Verify test cases, exception approvals and policy impact; retain evidence. |
| Vulnerability management | Reconcile inventory, scanner findings, exploitability, exposure and asset criticality; assign owner and due date. | Validate remediation with rescanning; risk acceptance must have owner and expiration. |
| Infrastructure | Assess VMware dependencies, Azure/AWS target landing zone, capacity and backup; choose migration waves. | Define RTO/RPO with owners, test restoration and confirm business acceptance. |
| Security operation | Review logging completeness, Sentinel analytics, false positives, escalation and containment approvals. | Review playbooks in test environment; maintain incident timeline and RCA. |
| Automation | Terraform plan review, Ansible check mode where supported, secrets outside source, approval gates for changes. | Version-controlled configuration, tested recovery, change record and drift report. |

## Migration and change sequence

1. Discover inventory, dependency maps, ownership, data classification and baseline performance.
2. Define target design, security requirements, operational SLOs, RTO/RPO and change windows.
3. Validate in an isolated lab; plan infrastructure as code; review security and cost before applying.
4. Pilot representative low-risk workloads and devices. Require measured acceptance, backup restore evidence and documented rollback triggers.
5. Migrate in approved waves; watch connectivity, authentication, application behavior and endpoint posture.
6. Complete reconciliation, update CMDB/runbooks, hand over to operations, and track residual risks.

This design intentionally omits production tenant IDs, customer data, keys and live deployment instructions. Integrations and policy coverage must be validated against the actual service, license and environment.
