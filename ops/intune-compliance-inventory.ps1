# Intune compliance reporting via Graph
# Illustrative sample; review and test with authorized access.
Connect-MgGraph -Scopes 'DeviceManagementManagedDevices.Read.All'
Get-MgDeviceManagementManagedDevice -All |
  Select-Object DeviceName, OperatingSystem, OSVersion,
    ComplianceState, ManagementAgent, LastSyncDateTime |
  Export-Csv -Path './intune-device-compliance.csv' -NoTypeInformation
