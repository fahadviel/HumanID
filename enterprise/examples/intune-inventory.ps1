# Read-only Microsoft Graph example. Run in an authorized tenant.
param([Parameter(Mandatory)][string]$TenantId)
$ErrorActionPreference = 'Stop'
Connect-MgGraph -TenantId $TenantId -Scopes 'DeviceManagementManagedDevices.Read.All' -NoWelcome
try {
    $uri = 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=id,operatingSystem,osVersion,complianceState,lastSyncDateTime'
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    while ($uri) {
        if (-not $seen.Add($uri)) { throw 'Repeated pagination URL' }
        $parsed = [uri]$uri
        if ($parsed.Scheme -ne 'https' -or $parsed.Host -ne 'graph.microsoft.com') { throw 'Unexpected pagination host' }
        $page = Invoke-MgGraphRequest -Method GET -Uri $uri
        foreach ($device in $page.value) {
            [pscustomobject]@{
                DeviceId = $device.id
                Platform = $device.operatingSystem
                Version = $device.osVersion
                Compliance = $device.complianceState
                LastSync = $device.lastSyncDateTime
            }
        }
        $uri = $page.'@odata.nextLink'
    }
} finally { Disconnect-MgGraph | Out-Null }
