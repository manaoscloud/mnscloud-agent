param([string]$Version=$env:MNSCLOUD_AGENT_VERSION,[string]$ApiBase="",[string]$EnrollmentToken="",[string]$InstallLabel="",[string]$Proxy="")
$ErrorActionPreference="Stop"
if (-not $Version) { throw "-Version is required." }
& "$PSScriptRoot\install-agent-windows.ps1" -Version $Version -ApiBase $ApiBase -EnrollmentToken $EnrollmentToken -InstallLabel $InstallLabel -Proxy $Proxy
