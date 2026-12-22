# Microsoft security operations examples

Illustrative, independently recreated public samples drawn from identity, endpoint and security monitoring workflows. These examples do not represent customer production code and have not been executed against live tenants.

| Example | Environment | Purpose |
|---|---|---|
| [Conditional Access failures](conditional-access-failures.kql) | Entra sign-in logs in Log Analytics / Sentinel | Scope application-level policy failure trends |
| [Privileged-role activity](privileged-role-audit.kql) | Entra audit logs | Review role-management activity with change evidence |
| [Endpoint vulnerability exposure](endpoint-vulnerability-prioritization.kql) | Defender XDR Advanced Hunting | Prioritize product/CVE exposure by affected device count |
| [Intune compliance inventory](intune-compliance-inventory.ps1) | Graph PowerShell SDK | Authorized read-only device inventory |
| [Defender health audit](defender-health-audit.ps1) | Windows with Defender modules | Inspect endpoint protection health without altering controls |

Test in an authorized lab, verify table schemas and least-privilege roles, and protect exported device data. Do not treat a query result alone as a confirmed incident.
