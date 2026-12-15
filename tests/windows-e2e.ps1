param(
  [Parameter(Mandatory = $true)][string]$MsiPath,
  [string]$ApiBase,
  [string]$LogPath = (Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock.json')
)
$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Wait-Until([scriptblock]$Condition, [int]$Seconds = 60) {
  $until = (Get-Date).AddSeconds($Seconds)
  do { if (& $Condition) { return }; Start-Sleep -Seconds 2 } while ((Get-Date) -lt $until)
  throw "Timed out after $Seconds seconds."
}

$mock = Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock-api.ts'
$mockLog = $LogPath
$mockOut = Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock-api.out'
$mockErr = Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock-api.err'
Copy-Item (Join-Path $PSScriptRoot 'windows-mock-api.ts') $mock -Force
$mockProcess = Start-Process deno -ArgumentList @('run', '--allow-net', '--allow-write', $mock, $mockLog) -RedirectStandardOutput $mockOut -RedirectStandardError $mockErr -PassThru
try {
  Wait-Until { (Test-Path $mockOut) -and (Get-Content $mockOut -Raw) -match 'http://127\.0\.0\.1:\d+' } 30
  $ApiBase = if ($ApiBase) { $ApiBase } else { ([regex]::Match((Get-Content $mockOut -Raw), 'http://127\.0\.0\.1:\d+')).Value }
  $msiLog = Join-Path $env:RUNNER_TEMP 'mnscloud-msi-install.log'
  $installArgs = @('/i', $MsiPath, '/qn', '/norestart', '/l*v', $msiLog, "APIBASE=$ApiBase", 'ENROLLMENTTOKEN=test-value', 'INSTALLLABEL="ci windows label"')
  $install = Start-Process msiexec.exe -ArgumentList $installArgs -Wait -NoNewWindow -PassThru
  Assert-True ($install.ExitCode -eq 0) "msiexec install failed with $($install.ExitCode)."
  Wait-Until { (Get-Service MNSCloudAgent).Status -eq 'Running' -and (Get-Service MNSCloudAgentHelper).Status -eq 'Running' } 60
  Assert-True ((Get-Service MNSCloudAgent).Status -eq 'Running') 'MNSCloudAgent is not running.'
  Assert-True ((Get-Service MNSCloudAgentHelper).Status -eq 'Running') 'MNSCloudAgentHelper is not running.'
  $agentSvc = Get-CimInstance Win32_Service -Filter "Name='MNSCloudAgent'"
  Assert-True ($agentSvc.StartName -eq 'NT SERVICE\MNSCloudAgent') 'Agent service account is incorrect.'
  Wait-Until { (Test-Path $mockLog) -and ((Get-Content $mockLog -Raw) -match '/agent/enroll') } 60
  Wait-Until { (Get-Content $mockLog -Raw) -match '/agent/heartbeat' } 90
  $requests = Get-Content $mockLog -Raw | ConvertFrom-Json
  $enroll = @($requests | Where-Object path -like '*/agent/enroll')
  $heartbeats = @($requests | Where-Object path -like '*/agent/heartbeat')
  Assert-True ($enroll.Count -ge 1 -and $heartbeats.Count -ge 1) 'Mock API did not receive enrollment and heartbeat.'
  Assert-True ($heartbeats[-1].body.version -match '^\d+\.\d+\.\d+$') 'Heartbeat version is missing.'
  Assert-True ($null -ne $heartbeats[-1].body.hostMetrics) 'Heartbeat host metrics are missing.'
  $token = 'C:\ProgramData\MNSCloud\Agent\agent.token'
  Assert-True (Test-Path $token) 'Agent token was not created.'
  Assert-True ((Get-ItemProperty 'HKLM:\SOFTWARE\MNSCloud\Agent\Install').InstallLabel -eq 'ci windows label') 'Install label with spaces was not preserved.'
  $acl = Get-Acl $token
  Assert-True (-not ($acl.Access | Where-Object { $_.IdentityReference -match 'BUILTIN\\Users' })) 'Agent token is readable by Users.'
  $policy = 'HKLM:\SOFTWARE\MNSCloud\Agent\Policy'
  Assert-True (Test-Path $policy) 'Signature policy registry key is missing.'
  $policyAcl = Get-Acl $policy
  Assert-True (-not ($policyAcl.Access | Where-Object { $_.IdentityReference -match 'MNSCloudAgent' })) 'Service account can write signature policy.'
  $staged = 'C:\Program Files\MNSCloud\Agent\staged'
  Assert-True (Test-Path $staged) 'Protected staged directory is missing.'
  $expectedVersion = (Get-Content (Join-Path $PSScriptRoot '..\VERSION') -Raw).Trim()
  $buildMetadataPath = 'C:\Program Files\MNSCloud\Agent\build.json'
  Assert-True (Test-Path $buildMetadataPath) 'build.json is not installed.'
  $expectedBuildRef = (& git -C (Split-Path -Parent $PSScriptRoot) rev-parse HEAD 2>$null | Select-Object -First 1).ToString().Trim()
  $buildMetadata = Get-Content $buildMetadataPath -Raw | ConvertFrom-Json
  Assert-True ($buildMetadata.buildRef -eq $expectedBuildRef) 'build.json buildRef does not match the checkout commit.'
  Wait-Until { (Test-Path 'C:\ProgramData\MNSCloud\Agent\health.json') -and ((Get-Content 'C:\ProgramData\MNSCloud\Agent\health.json' -Raw | ConvertFrom-Json).version -eq $expectedVersion) } 120

  $stagedAcl = Get-Acl $staged
  Assert-True (-not ($stagedAcl.Access | Where-Object { $_.IdentityReference -match 'MNSCloudAgent' })) 'Service account can write staged updates.'
  # The helper only accepts the installed service identity and the installed agent image. Verify
  # the pipe exists; the service-side identity/path rejection is covered by the native tests.
  Wait-Until { Test-Path '\\.\pipe\mnscloud-agent-helper' } 30
  $restart = Measure-Command { Restart-Service MNSCloudAgentHelper -Force }
  Assert-True ($restart.TotalSeconds -lt 30) 'Helper service did not stop promptly.'
  Assert-True ((Get-Service MNSCloudAgentHelper).Status -eq 'Running') 'Helper service did not restart.'
  Wait-Until { Test-Path '\\.\pipe\mnscloud-agent-helper' } 30
  # Full update/rollback requires the native test-only health_timeout_seconds setting and an
  # authorized helper client. Those are intentionally not emulated by this PowerShell harness.
} catch {
  Write-Host "::group::Diagnostics"
  if ($msiLog -and (Test-Path $msiLog)) { Get-Content $msiLog | Select-String -Pattern 'Return value 3|Error |error ' -Context 3,3 | Select-Object -First 40 | ForEach-Object { $_.ToString() } }
  foreach ($f in @($mockErr, 'C:\ProgramData\MNSCloud\Agent\logs\agent.log')) { if (Test-Path $f) { Write-Host "--- $f"; Get-Content $f -Tail 80 } }
  Get-Service MNSCloudAgent, MNSCloudAgentHelper -ErrorAction SilentlyContinue | Format-Table -AutoSize | Out-String | Write-Host
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = (Get-Date).AddMinutes(-15) } -ErrorAction SilentlyContinue | Select-Object -First 20 | Format-List TimeCreated, Id, Message | Out-String | Write-Host
  Write-Host "::endgroup::"
  throw
} finally {
  $product = Get-CimInstance Win32_Product -Filter "Name='MNSCloud Agent'" -ErrorAction SilentlyContinue
  $uninstallLog = Join-Path $env:RUNNER_TEMP 'mnscloud-msi-uninstall.log'
  if ($product) { Start-Process msiexec.exe -ArgumentList @('/x', $product.IdentifyingNumber, '/qn', '/norestart', '/l*v', $uninstallLog) -Wait -NoNewWindow }
  Wait-Until { -not (Get-Service MNSCloudAgent -ErrorAction SilentlyContinue) } 60
  if (Test-Path 'C:\ProgramData\MNSCloud\Agent') {
    Get-ChildItem 'C:\ProgramData\MNSCloud\Agent' -Recurse -Force | Select-Object -First 20 FullName | Out-String | Write-Host
    if (Test-Path $uninstallLog) { Select-String -Path $uninstallLog -Pattern 'RemoveFolder|AGENTSTATEFOLDER' | Select-Object -First 30 | ForEach-Object { $_.Line } | Write-Host }
  }
  Assert-True (-not (Test-Path 'C:\ProgramData\MNSCloud\Agent')) 'ProgramData remained after uninstall.'
  if ($mockProcess -and -not $mockProcess.HasExited) { Stop-Process -Id $mockProcess.Id -Force }
}
