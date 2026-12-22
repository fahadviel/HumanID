# Defender health and protection audit
# Illustrative sample; review and test with authorized access.
$status = Get-MpComputerStatus -ErrorAction Stop
[pscustomobject]@{
  Device = $env:COMPUTERNAME
  AntivirusEnabled = $status.AntivirusEnabled
  RealTimeProtection = $status.RealTimeProtectionEnabled
  SignatureAgeDays = $status.AntivirusSignatureAge
  SenseService = (Get-Service Sense -ErrorAction SilentlyContinue).Status
}
