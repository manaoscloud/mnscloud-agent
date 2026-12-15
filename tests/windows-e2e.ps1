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
  Wait-Until { Test-Path $mockOut -and (Get-Content $mockOut -Raw) -match 'http://127\.0\.0\.1:\d+' } 30
  $ApiBase = if ($ApiBase) { $ApiBase } else { ([regex]::Match((Get-Content $mockOut -Raw), 'http://127\.0\.0\.1:\d+')).Value }
  $installArgs = @('/i', $MsiPath, '/qn', '/norestart', "APIBASE=$ApiBase", 'ENROLLMENTTOKEN=test-value', 'INSTALLLABEL=ci-windows')
  Start-Process msiexec.exe -ArgumentList $installArgs -Wait -NoNewWindow
  Assert-True ((Get-Service MNSCloudAgent).Status -eq 'Running') 'MNSCloudAgent is not running.'
  Assert-True ((Get-Service MNSCloudAgentHelper).Status -eq 'Running') 'MNSCloudAgentHelper is not running.'
  $agentSvc = Get-CimInstance Win32_Service -Filter "Name='MNSCloudAgent'"
  Assert-True ($agentSvc.StartName -eq 'NT SERVICE\MNSCloudAgent') 'Agent service account is incorrect.'
  Wait-Until { Test-Path $mockLog -and ((Get-Content $mockLog -Raw) -match '/agent/enroll') } 60
  Wait-Until { (Get-Content $mockLog -Raw) -match '/agent/heartbeat' } 90
  $requests = Get-Content $mockLog -Raw | ConvertFrom-Json
  $enroll = @($requests | Where-Object path -like '*/agent/enroll')
  $heartbeats = @($requests | Where-Object path -like '*/agent/heartbeat')
  Assert-True ($enroll.Count -ge 1 -and $heartbeats.Count -ge 1) 'Mock API did not receive enrollment and heartbeat.'
  Assert-True ($heartbeats[-1].body.version -match '^\d+\.\d+\.\d+$') 'Heartbeat version is missing.'
  Assert-True ($null -ne $heartbeats[-1].body.hostMetrics) 'Heartbeat host metrics are missing.'
  $token = 'C:\ProgramData\MNSCloud\Agent\agent.token'
  Assert-True (Test-Path $token) 'Agent token was not created.'
  $acl = Get-Acl $token
  Assert-True (-not ($acl.Access | Where-Object { $_.IdentityReference -match 'BUILTIN\\Users' })) 'Agent token is readable by Users.'
  # The helper only accepts the installed service identity and the installed agent image. Verify
  # the pipe exists; the service-side identity/path rejection is covered by the native tests.
  Wait-Until { Test-Path '\\.\pipe\mnscloud-agent-helper' } 30
  # Full update/rollback requires the native test-only health_timeout_seconds setting and an
  # authorized helper client. Those are intentionally not emulated by this PowerShell harness.
} finally {
  $product = Get-CimInstance Win32_Product -Filter "Name='MNSCloud Agent'" -ErrorAction SilentlyContinue
  if ($product) { Start-Process msiexec.exe -ArgumentList @('/x', $product.IdentifyingNumber, '/qn', '/norestart') -Wait -NoNewWindow }
  Wait-Until { -not (Get-Service MNSCloudAgent -ErrorAction SilentlyContinue) } 60
  Assert-True (-not (Test-Path 'C:\ProgramData\MNSCloud\Agent')) 'ProgramData remained after uninstall.'
  if ($mockProcess -and -not $mockProcess.HasExited) { Stop-Process -Id $mockProcess.Id -Force }
}
