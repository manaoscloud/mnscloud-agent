param([Alias('Ref')][string]$Version=$env:MNSCLOUD_AGENT_VERSION,[string]$SignerThumbprint=$env:MNSCLOUD_AGENT_SIGNER_THUMBPRINT,[string]$InstallLabel="",[string]$Proxy="")
$ErrorActionPreference="Stop"
if (-not $Version) { throw "-Version (or -Ref) is required." }
# Upgrades in place: API base, label, proxy and the enrollment state are kept by the MSI.
& "$PSScriptRoot\install-agent-windows.ps1" -Version $Version -SignerThumbprint $SignerThumbprint -InstallLabel $InstallLabel -Proxy $Proxy
