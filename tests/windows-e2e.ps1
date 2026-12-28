param(
  [Parameter(Mandatory = $true)][string]$MsiPath,
  [Parameter(Mandatory = $true)][string]$UpdateMsiPath,
  [Parameter(Mandatory = $true)][string]$TamperedMsiPath,
  [string]$ApiBase,
  [string]$LogPath = (Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock.json')
)
$ErrorActionPreference = 'Stop'
function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Get-MsiIdentity([string]$Path) {
  if (-not (Test-Path $Path)) { return }
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $database = $installer.OpenDatabase($Path, 0)
  $view = $database.OpenView("SELECT Property, `Value` FROM Property WHERE Property='ProductCode' OR Property='UpgradeCode' OR Property='ProductVersion'")
  $view.Execute()
  $values = @{}
  while ($record = $view.Fetch()) {
    $values[$record.StringData(1)] = $record.StringData(2)
  }
  $view.Close()
  [pscustomobject]@{ Path = $Path; ProductCode = $values.ProductCode; UpgradeCode = $values.UpgradeCode; ProductVersion = $values.ProductVersion }
}
function Write-E2EDiagnostics {
  Write-Host '::group::Windows E2E diagnostics'
  if (Test-Path $mockErr) {
    Write-Host '--- mock server stderr (last 40 lines) ---'
    Get-Content $mockErr -Tail 40
  } else {
    Write-Host 'Mock server stderr is not available.'
  }
  $agentLog = 'C:\ProgramData\MNSCloud\Agent\logs\agent.log'
  if (Test-Path $agentLog) {
    Write-Host '--- agent.log (last 40 lines) ---'
    Get-Content $agentLog -Tail 40
  } else {
    Write-Host 'agent.log is not available.'
  }
  $installDir = 'C:\Program Files\MNSCloud\Agent'
  $stateDir = 'C:\ProgramData\MNSCloud\Agent'
  $updateState = Join-Path $installDir 'staged\update.json'
  if (Test-Path $updateState) {
    Write-Host '--- update.json ---'
    Get-Content $updateState -Raw
  } else {
    Write-Host 'update.json is not available.'
  }
  $stagedDir = Join-Path $installDir 'staged'
  if (Test-Path $stagedDir) {
    Write-Host '--- staged files with sizes and SHA-256 ---'
    Get-ChildItem $stagedDir -File -Force | ForEach-Object {
      $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
      "{0} {1} {2}" -f $_.Length, $hash, $_.FullName
    }
  } else {
    Write-Host 'staged directory is not available.'
  }
  $msiLog = Join-Path $stateDir 'logs\update-msi.log'
  if (Test-Path $msiLog) {
    Write-Host '--- update-msi.log (last 40 lines) ---'
    Get-Content $msiLog -Tail 40
    Write-Host '--- update-msi.log action and upgrade lines ---'
    Select-String -Path $msiLog -Pattern 'Action start|ProductCode|FindRelatedProducts|RemoveExistingProducts|InstallFiles|StopServices|StartServices|DeleteServices|Won.t Overwrite|already installed|Skipping action|MIGRATE|UPGRADINGPRODUCTCODE' |
      Select-Object -Last 200 | ForEach-Object { $_.Line }
  } else {
    Write-Host 'update-msi.log is not available.'
  }
  $commandLog = Join-Path $stateDir 'logs\update-msi-command.log'
  if (Test-Path $commandLog) {
    Write-Host '--- exact helper msiexec command line ---'
    Get-Content $commandLog -Raw
  } else {
    Write-Host 'update-msi-command.log is not available.'
  }
  Write-Host '--- MSI identity ---'
  Get-MsiIdentity $MsiPath | Format-List | Out-String | Write-Host
  Get-MsiIdentity $UpdateMsiPath | Format-List | Out-String | Write-Host
  Write-Host '--- services ---'
  Get-Service MNSCloudAgent,MNSCloudAgentHelper -ErrorAction SilentlyContinue |
    Format-Table Name,Status,StartType -AutoSize | Out-String | Write-Host
  Write-Host '--- msiexec processes ---'
  Get-Process msiexec -ErrorAction SilentlyContinue |
    Select-Object Id,Path,StartTime,CPU | Format-List | Out-String | Write-Host
  Write-Host '--- recent MSI and Service Control Manager events ---'
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; MaxEvents = 20 } -ErrorAction SilentlyContinue |
    Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-List | Out-String | Write-Host
  Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; MaxEvents = 20 } -ErrorAction SilentlyContinue |
    Select-Object TimeCreated,Id,LevelDisplayName,Message | Format-List | Out-String | Write-Host
  $health = Join-Path $stateDir 'health.json'
  if (Test-Path $health) {
    Write-Host '--- health.json ---'
    Get-Content $health -Raw
  } else {
    Write-Host 'health.json is not available.'
  }
  Write-Host '::endgroup::'
}
# Self-hosted Windows builders (local CI mode) are much slower than GitHub-hosted runners: the first
# heartbeat waits for the Windows status collection, which takes about a minute there.
$WaitScale = if ($env:MNSCLOUD_E2E_WAIT_SCALE) { [double]$env:MNSCLOUD_E2E_WAIT_SCALE } else { 3 }
function Wait-Until([scriptblock]$Condition, [int]$Seconds = 60) {
  $Seconds = [int]($Seconds * $WaitScale)
  $until = (Get-Date).AddSeconds($Seconds)
  do { if (& $Condition) { return }; Start-Sleep -Seconds 2 } while ((Get-Date) -lt $until)
  Write-E2EDiagnostics
  throw "Timed out after $Seconds seconds."
}
$baseVersion = ((Get-Item $UpdateMsiPath).BaseName -replace '^mnscloud-agent-', '') -replace '-windows-x64$',''
$parts = $baseVersion.Split('.'); $tamperedVersion = "$($parts[0]).$($parts[1]).$([int]$parts[2] + 1)"
$targetRef = "v$baseVersion"; $tamperedRef = "v$tamperedVersion"
$mock = Join-Path $env:RUNNER_TEMP 'mnscloud-windows-update-mock.ts'
$mockOut = Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock.out'
$mockErr = Join-Path $env:RUNNER_TEMP 'mnscloud-windows-mock.err'
@'
const logPath = Deno.env.get("MNSCLOUD_E2E_LOG")!;
const goodBytes = await Deno.readFile(Deno.env.get("MNSCLOUD_E2E_GOOD_MSI")!);
const badBytes = await Deno.readFile(Deno.env.get("MNSCLOUD_E2E_BAD_MSI")!);
const goodRef = Deno.env.get("MNSCLOUD_E2E_GOOD_REF")!; const badRef = Deno.env.get("MNSCLOUD_E2E_BAD_REF")!;
const goodVersion = goodRef.slice(1); const badVersion = badRef.slice(1);
const digest = async (b: Uint8Array) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", b))].map((x) => x.toString(16).padStart(2, "0")).join("");
const goodHash = await digest(goodBytes); const requests: unknown[] = [];
let goodReady = false; let goodComplete = false; let badReady = false; let badLeased = false; let badFailed = false;
async function record(request: Request, body: unknown) { requests.push({ at: new Date().toISOString(), method: request.method, path: new URL(request.url).pathname, body }); await Deno.writeTextFile(logPath, JSON.stringify(requests, null, 2)); }
const server = Deno.serve({ hostname: "127.0.0.1", port: 0 }, async (request) => {
  const url = new URL(request.url); let body: unknown = null;
  if (request.method !== "GET") { const text = await request.text(); try { body = text ? JSON.parse(text) : null; } catch { body = text; } }
  await record(request, body);
  if (url.pathname.endsWith("/agent/enroll")) return Response.json({ data: { agentUUID: "00000000-0000-0000-0000-000000000001", agentToken: "mock-agent-token" } });
  if (url.pathname.endsWith("/agent/heartbeat")) return Response.json({ data: { jobs: [] } });
  if (url.pathname.endsWith("/agent/capabilities")) return Response.json({ data: { "mnscloud.agent.update": true } });
  if (url.pathname.endsWith("/agent/jobs/lease")) {
    if (goodReady && !goodComplete) return Response.json({ data: { jobs: [{ jobUUID: "00000000-0000-0000-0000-000000000002", jobType: "runtime.update", product: "mnscloud-agent", capability: "mnscloud.agent.update", targetRef: goodRef, targetVersion: goodVersion }], waitSeconds: 0 } });
    if (badReady && !badLeased && !badFailed) { badLeased = true; return Response.json({ data: { jobs: [{ jobUUID: "00000000-0000-0000-0000-000000000003", jobType: "runtime.update", product: "mnscloud-agent", capability: "mnscloud.agent.update", targetRef: badRef, targetVersion: badVersion }], waitSeconds: 0 } }); }
    return Response.json({ data: { jobs: [], waitSeconds: 0 } });
  }
  if (url.pathname.endsWith("/complete")) { if (url.pathname.includes("00000000-0000-0000-0000-000000000002")) goodComplete = true; return Response.json({ data: {} }); }
  if (url.pathname.endsWith("/fail")) { if (url.pathname.includes("00000000-0000-0000-0000-000000000003")) badFailed = true; return Response.json({ data: {} }); }
  if (url.pathname.endsWith("/e2e/allow-update")) { goodReady = true; return Response.json({ data: {} }); }
  if (url.pathname.endsWith("/e2e/allow-tampered")) { badReady = true; return Response.json({ data: {} }); }
  const goodName = `mnscloud-agent-${goodVersion}-windows-x64.msi`; const badName = `mnscloud-agent-${badVersion}-windows-x64.msi`;
  if (url.pathname.endsWith(`/${goodName}`)) return new Response(goodBytes); if (url.pathname.endsWith(`/${badName}`)) return new Response(badBytes);
  if (url.pathname.endsWith("/SHA256SUMS")) return new Response(`${goodHash}  ${goodName}\n${goodHash}  ${badName}\n`);
  return Response.json({ data: {} });
});
console.log(`http://127.0.0.1:${server.addr.port}`); await server.finished;
'@ | Set-Content -LiteralPath $mock -Encoding utf8
$env:MNSCLOUD_E2E_LOG = $LogPath; $env:MNSCLOUD_E2E_GOOD_MSI = $UpdateMsiPath; $env:MNSCLOUD_E2E_BAD_MSI = $TamperedMsiPath
$env:MNSCLOUD_E2E_GOOD_REF = $targetRef; $env:MNSCLOUD_E2E_BAD_REF = $tamperedRef
$mockProcess = Start-Process deno -ArgumentList @(
  'run',
  '--allow-net=127.0.0.1',
  "--allow-read=$mock,$UpdateMsiPath,$TamperedMsiPath",
  "--allow-write=$LogPath",
  '--allow-env=MNSCLOUD_E2E_LOG,MNSCLOUD_E2E_GOOD_MSI,MNSCLOUD_E2E_BAD_MSI,MNSCLOUD_E2E_GOOD_REF,MNSCLOUD_E2E_BAD_REF',
  $mock
) -RedirectStandardOutput $mockOut -RedirectStandardError $mockErr -PassThru
$msiLog = Join-Path $env:RUNNER_TEMP 'mnscloud-msi-install.log'
try {
  Wait-Until { (Test-Path $mockOut) -and (Get-Content $mockOut -Raw) -match 'http://127\.0\.0\.1:\d+' } 30
  $ApiBase = if ($ApiBase) { $ApiBase } else { ([regex]::Match((Get-Content $mockOut -Raw), 'http://127\.0\.0\.1:\d+')).Value }
  $env:MNSCLOUD_WINDOWS_UPDATE_TEST_MODE = '1'; $env:MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL = "$ApiBase/releases/download"
  [Environment]::SetEnvironmentVariable('MNSCLOUD_WINDOWS_UPDATE_TEST_MODE', '1', 'Machine')
  [Environment]::SetEnvironmentVariable('MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL', "$ApiBase/releases/download", 'Machine')
  $install = Start-Process msiexec.exe -ArgumentList @('/i', $MsiPath, '/qn', '/norestart', '/l*v', $msiLog, "APIBASE=$ApiBase", 'ENROLLMENTTOKEN=test-value', 'INSTALLLABEL="ci windows label"') -Wait -NoNewWindow -PassThru
  Assert-True ($install.ExitCode -eq 0) "msiexec install failed with $($install.ExitCode)."
  Wait-Until { (Get-Service MNSCloudAgent).Status -eq 'Running' -and (Get-Service MNSCloudAgentHelper).Status -eq 'Running' } 60
  Wait-Until { (Test-Path $LogPath) -and ((Get-Content $LogPath -Raw) -match '/agent/heartbeat') } 90
  $expectedVersion = (Get-Content (Join-Path $PSScriptRoot '..\VERSION') -Raw).Trim()
  Wait-Until { (Test-Path 'C:\ProgramData\MNSCloud\Agent\health.json') -and ((Get-Content 'C:\ProgramData\MNSCloud\Agent\health.json' -Raw | ConvertFrom-Json).version -eq $expectedVersion) } 120
  Invoke-WebRequest -Method Post -Uri "$ApiBase/e2e/allow-update" | Out-Null
  Wait-Until { (Get-Content $LogPath -Raw) -match '00000000-0000-0000-0000-000000000002/complete' } 180
  $requests = Get-Content $LogPath -Raw | ConvertFrom-Json; $complete = @($requests | Where-Object path -like '*/00000000-0000-0000-0000-000000000002/complete')
  Assert-True ($complete.Count -ge 1) 'Signed self-update was not completed by the mock API.'
  $installDir = 'C:\Program Files\MNSCloud\Agent'
  $statePath = Join-Path $installDir 'staged\update.json'
  Wait-Until {
    if (-not (Test-Path $statePath) -or -not (Test-Path (Join-Path $installDir 'build.json')) -or
      -not (Test-Path (Join-Path $installDir 'VERSION')) -or
      -not (Test-Path 'C:\ProgramData\MNSCloud\Agent\health.json')) { return $false }
    $state = Get-Content $statePath -Raw | ConvertFrom-Json
    $build = Get-Content (Join-Path $installDir 'build.json') -Raw | ConvertFrom-Json
    $version = (Get-Content (Join-Path $installDir 'VERSION') -Raw).Trim()
    $health = Get-Content 'C:\ProgramData\MNSCloud\Agent\health.json' -Raw | ConvertFrom-Json
    return $state.pending -eq $false -and $state.failed -eq $false -and
      $build.version -eq $baseVersion -and $version -eq $baseVersion -and
      $health.version -eq $baseVersion -and
      (Test-Path 'C:\ProgramData\MNSCloud\Agent\agent.conf') -and
      (Test-Path 'C:\ProgramData\MNSCloud\Agent\agent.token') -and
      (Get-Service MNSCloudAgent).Status -eq 'Running' -and
      (Get-Service MNSCloudAgentHelper).Status -eq 'Running'
  } 240
  Invoke-WebRequest -Method Post -Uri "$ApiBase/e2e/allow-tampered" | Out-Null
  Wait-Until { (Get-Content $LogPath -Raw) -match '00000000-0000-0000-0000-000000000003/fail' } 180
  $requests = Get-Content $LogPath -Raw | ConvertFrom-Json; $failure = @($requests | Where-Object path -like '*/00000000-0000-0000-0000-000000000003/fail') | Select-Object -Last 1
  Assert-True ($null -ne $failure) 'Tampered MSI was not refused through /fail.'
  Assert-True ($failure.body.message -match 'checksum mismatch|signature rejected|HashMismatch|not signed') "Tampered MSI failure was not specific: $($failure.body.message)"
  Assert-True ((Get-Content 'C:\ProgramData\MNSCloud\Agent\health.json' -Raw | ConvertFrom-Json).version -eq $baseVersion) 'Health version changed after the tampered update.'
} catch {
  Write-Host '::group::Diagnostics'; if (Test-Path $LogPath) { Get-Content $LogPath -Tail 80 }; if (Test-Path 'C:\ProgramData\MNSCloud\Agent\logs\agent.log') { Get-Content 'C:\ProgramData\MNSCloud\Agent\logs\agent.log' -Tail 40 }; if (Test-Path $mockErr) { Get-Content $mockErr -Tail 40 }; Write-Host '::endgroup::'; throw
} finally {
  $product = Get-CimInstance Win32_Product -Filter "Name='MNSCloud Agent'" -ErrorAction SilentlyContinue; $uninstallLog = Join-Path $env:RUNNER_TEMP 'mnscloud-msi-uninstall.log'
  if ($product) { Start-Process msiexec.exe -ArgumentList @('/x', $product.IdentifyingNumber, '/qn', '/norestart', '/l*v', $uninstallLog) -Wait -NoNewWindow }
  Wait-Until { -not (Get-Service MNSCloudAgent -ErrorAction SilentlyContinue) } 60
  if ($mockProcess -and -not $mockProcess.HasExited) { Stop-Process -Id $mockProcess.Id -Force }
  [Environment]::SetEnvironmentVariable('MNSCLOUD_WINDOWS_UPDATE_TEST_MODE', $null, 'Machine')
  [Environment]::SetEnvironmentVariable('MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL', $null, 'Machine')
  Remove-Item Env:MNSCLOUD_WINDOWS_UPDATE_TEST_MODE,Env:MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL -ErrorAction SilentlyContinue
}
