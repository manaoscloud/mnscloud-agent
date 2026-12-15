param(
  [string]$ApiBase = $env:MNSCLOUD_API_BASE,
  [string]$EnrollmentToken = $env:MNSCLOUD_AGENT_ENROLLMENT_TOKEN,
  [string]$InstallLabel = $env:MNSCLOUD_AGENT_INSTALL_LABEL,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ServiceName = "MNSCloudAgent"
$RepoDir = Split-Path -Parent $PSScriptRoot
$InstallDir = "C:\Program Files\MNSCloud\Agent"
$ConfigDir = Join-Path $env:ProgramData "MNSCloud\Agent"
$ConfigFile = Join-Path $ConfigDir "agent.conf"
$UuidFile = Join-Path $ConfigDir "agent.uuid"
$TokenFile = Join-Path $ConfigDir "agent.token"
$RunScript = Join-Path $InstallDir "run-agent.ps1"
$DefaultApiBase = if ($ApiBase) { $ApiBase.TrimEnd("/") } else { "https://api.publichost.cloud" }
$AgentInstallLabel = if ($InstallLabel) { $InstallLabel } else { $env:COMPUTERNAME }

function Write-Step([string]$Message) {
  Write-Host "[install-agent-windows] $Message"
}

function Get-AgentVersion {
  $versionPath = Join-Path $PSScriptRoot "..\VERSION"
  if (Test-Path $versionPath) {
    return (Get-Content $versionPath -Raw).Trim()
  }
  return "1.0.0"
}

function Get-AgentBuildRef {
  try {
    $ref = git -C (Join-Path $PSScriptRoot "..") rev-parse --short=12 HEAD 2>$null
    if ($ref) { return $ref.Trim() }
  } catch {}
  return "unknown"
}

function Write-AgentBuildMetadata {
  $version = Get-AgentVersion
  $buildRef = Get-AgentBuildRef
  $buildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  Invoke-Step {
    Set-Content -Path (Join-Path $InstallDir "VERSION") -Value $version -Encoding ASCII
    @{
      version = $version
      buildRef = $buildRef
      buildDate = $buildDate
      updateChannel = "stable"
      sourceRepo = "manaoscloud/mnscloud-agent"
    } | ConvertTo-Json | Set-Content -Path (Join-Path $InstallDir "build.json") -Encoding UTF8
  }
}

function Invoke-Step([scriptblock]$Block) {
  if ($DryRun) {
    Write-Step "DRY-RUN: $Block"
    return
  }
  & $Block
}

function Ensure-Deno {
  $deno = Get-Command deno -ErrorAction SilentlyContinue
  if ($deno) {
    Write-Step "Deno is available: $($deno.Source)"
    return $deno.Source
  }

  Write-Step "Installing Deno for Windows"
  Invoke-Step { irm https://deno.land/install.ps1 | iex }
  $candidate = Join-Path $env:USERPROFILE ".deno\bin\deno.exe"
  if (!(Test-Path $candidate)) {
    throw "Deno installation did not create $candidate"
  }
  return $candidate
}

function Write-AgentConfig([string]$DenoPath) {
  $metricsEnabled = "true"
  $metricsInterval = "60000"
  $ioSettings = @{ request_timeout_ms = "30000"; transfer_timeout_ms = "900000"; transfer_max_bytes = "1073741824" }
  if (Test-Path $ConfigFile) {
    $existingConfig = Get-Content $ConfigFile -Raw
    $agentSection = [regex]::Match($existingConfig, '(?ms)^\[agent\]\s*\r?\n(.*?)(?=^\[|\z)').Groups[1].Value
    $enabledMatch = [regex]::Match($agentSection, '(?m)^host_metrics_enabled\s*=\s*([^\r\n]+)')
    $intervalMatch = [regex]::Match($agentSection, '(?m)^host_metrics_interval_ms\s*=\s*([^\r\n]+)')
    foreach ($key in @($ioSettings.Keys)) {
      $match = [regex]::Match($agentSection, "(?m)^$key\s*=\s*([^\r\n]+)")
      if ($match.Success) { $ioSettings[$key] = $match.Groups[1].Value.Trim() }
    }
    if ($enabledMatch.Success) { $metricsEnabled = $enabledMatch.Groups[1].Value.Trim() }
    if ($intervalMatch.Success) { $metricsInterval = $intervalMatch.Groups[1].Value.Trim() }
  }
  $content = @"
# MNSCloud Agent configuration
# Managed by scripts/install-agent-windows.ps1

[agent]
name = $AgentInstallLabel
hostname = $env:COMPUTERNAME
api_base = $DefaultApiBase
update_repo_dir = $RepoDir
request_timeout_ms = $($ioSettings.request_timeout_ms)
transfer_timeout_ms = $($ioSettings.transfer_timeout_ms)
transfer_max_bytes = $($ioSettings.transfer_max_bytes)
poll_interval_ms = 15000
heartbeat_interval_ms = 60000
host_metrics_enabled = $metricsEnabled
host_metrics_interval_ms = $metricsInterval
cyber_security_sync_interval_ms = 60000

[identity]
agent_uuid_file = $UuidFile
agent_token_file = $TokenFile

[recordings]
roots = $($env:ProgramData)\MNSCloud\Recordings
mounts =
delete_after_upload = true

[media_files]
roots = $($env:ProgramData)\MNSCloud\MediaFiles
mounts =

[capabilities]
windows.package.install = true
windows.service.manage = true
mnscloud.agent.update = true
security.crowdsec.manage = true
security.windows.firewall.manage = true
security.windows.defender.manage = false
shell.exec = false

[commands]
timeout_ms = 15000
"@
  Invoke-Step { Set-Content -Path $ConfigFile -Value $content -Encoding UTF8 }
}

function Enroll-Agent {
  if (-not $EnrollmentToken) {
    if (Test-Path $TokenFile) {
      Write-Step "Existing agent token found at $TokenFile"
      return
    }
    throw "Provide -EnrollmentToken or MNSCLOUD_AGENT_ENROLLMENT_TOKEN to enroll this agent."
  }

  $uuid = (Get-Content $UuidFile -Raw).Trim()
  $endpoint = "$DefaultApiBase/api/v1/agent/enroll"
  $payload = @{
    enrollmentToken = $EnrollmentToken
    agentUUID = $uuid
    installationName = $AgentInstallLabel
    hostname = $env:COMPUTERNAME
  } | ConvertTo-Json -Depth 5

  Write-Step "Enrolling agent through $endpoint"
  if ($DryRun) {
    Write-Step "DRY-RUN: enrollment request skipped"
    return
  }

  $response = Invoke-RestMethod -Method Post -Uri $endpoint -ContentType "application/json" -Body $payload
  $runtimeToken = $response.data.agentToken
  $activatedUuid = $response.data.agentUUID
  if (-not $runtimeToken) {
    throw "Enrollment response did not include an agent runtime token."
  }

  if ($activatedUuid) {
    Set-Content -Path $UuidFile -Value $activatedUuid -Encoding ASCII -NoNewline
  }
  Set-Content -Path $TokenFile -Value $runtimeToken -Encoding ASCII -NoNewline
}

function Test-AgentIdentity {
  if ($EnrollmentToken) {
    return
  }
  if ($DryRun) {
    Write-Step "DRY-RUN: identity validation request skipped"
    return
  }
  if (!(Test-Path $UuidFile) -or !(Test-Path $TokenFile)) {
    throw "Existing Agent UUID/token not found. Generate a new install command from MNSCloud and pass -EnrollmentToken."
  }

  $uuid = (Get-Content $UuidFile -Raw).Trim()
  $runtimeToken = (Get-Content $TokenFile -Raw).Trim()
  $endpoint = "$DefaultApiBase/api/v1/agent/heartbeat"
  $payload = @{
    hostname = $env:COMPUTERNAME
    version = Get-AgentVersion
    buildRef = Get-AgentBuildRef
    updateChannel = "stable"
    installerValidation = $true
  } | ConvertTo-Json -Depth 5

  Write-Step "Validating existing Agent identity with MNSCloud API."
  try {
    Invoke-RestMethod `
      -Method Post `
      -Uri $endpoint `
      -ContentType "application/json" `
      -Headers @{
        "X-MNSCloud-Agent-UUID" = $uuid
        "Authorization" = "Bearer $runtimeToken"
      } `
      -Body $payload | Out-Null
  } catch {
    throw "Existing Agent identity is not valid in MNSCloud. Run scripts\uninstall-agent-windows.ps1 and generate a new install command."
  }
}

function Install-Service([string]$DenoPath) {
  $runContent = @"
`$env:MNSCLOUD_AGENT_CONFIG = "$ConfigFile"
& "$DenoPath" run --allow-read --allow-write --allow-net --allow-run --allow-env "$InstallDir\main.ts"
"@
  Invoke-Step { Set-Content -Path $RunScript -Value $runContent -Encoding UTF8 }

  $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($existing) {
    Write-Step "Stopping existing service"
    Invoke-Step { Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue }
    Invoke-Step { sc.exe delete $ServiceName | Out-Null }
    Start-Sleep -Seconds 2
  }

  $binPath = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$RunScript`""
  Write-Step "Creating Windows service $ServiceName"
  Invoke-Step { sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "MNSCloud Agent" | Out-Null }
  Invoke-Step { sc.exe description $ServiceName "MNSCloud native agent" | Out-Null }
  Invoke-Step { Start-Service -Name $ServiceName }
}

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
  throw "Run this installer from an elevated PowerShell session."
}

if (-not $EnrollmentToken) {
  Test-AgentIdentity
}

Write-Step "Preparing directories"
Invoke-Step {
  New-Item -ItemType Directory -Force -Path $InstallDir, $ConfigDir, "$($env:ProgramData)\MNSCloud\Recordings", "$($env:ProgramData)\MNSCloud\MediaFiles" | Out-Null
}

$DenoSource = Ensure-Deno
$DenoPath = Join-Path $InstallDir "deno.exe"
Write-Step "Copying agent runtime"
Invoke-Step {
  Copy-Item -Path $DenoSource -Destination $DenoPath -Force
  Copy-Item -Path "$PSScriptRoot\..\main.ts" -Destination "$InstallDir\main.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\windows-privileged.ts" -Destination "$InstallDir\windows-privileged.ts" -Force
  New-Item -ItemType Directory -Force -Path "$InstallDir\windows\ps" | Out-Null
  Copy-Item -Path "$PSScriptRoot\..\windows\ps\*" -Destination "$InstallDir\windows\ps" -Recurse -Force
  Copy-Item -Path "$PSScriptRoot\..\host-resources.ts" -Destination "$InstallDir\host-resources.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\bounded-io.ts" -Destination "$InstallDir\bounded-io.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\scheduler.ts" -Destination "$InstallDir\scheduler.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\schema-release.ts" -Destination "$InstallDir\schema-release.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\storage-guard.ts" -Destination "$InstallDir\storage-guard.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\openvault-status.ts" -Destination "$InstallDir\openvault-status.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\webapps-status.ts" -Destination "$InstallDir\webapps-status.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\webapps-update.ts" -Destination "$InstallDir\webapps-update.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\nginx-webapps.ts" -Destination "$InstallDir\nginx-webapps.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\database-maintenance.ts" -Destination "$InstallDir\database-maintenance.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\runtime-reconcile.ts" -Destination "$InstallDir\runtime-reconcile.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\database-principal.ts" -Destination "$InstallDir\database-principal.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\pabx-state.ts" -Destination "$InstallDir\pabx-state.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\voip-load.ts" -Destination "$InstallDir\voip-load.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\voip-rate.ts" -Destination "$InstallDir\voip-rate.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\pabx-registration-insight.ts" -Destination "$InstallDir\pabx-registration-insight.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\pabx-presence.ts" -Destination "$InstallDir\pabx-presence.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\pabx-freeswitch-user-agent.ts" -Destination "$InstallDir\pabx-freeswitch-user-agent.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\pabx-events.ts" -Destination "$InstallDir\pabx-events.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\logs-refresh.ts" -Destination "$InstallDir\logs-refresh.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\dns-probe.ts" -Destination "$InstallDir\dns-probe.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\dns-monitor.ts" -Destination "$InstallDir\dns-monitor.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\job-report.ts" -Destination "$InstallDir\job-report.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\website-edge.ts" -Destination "$InstallDir\website-edge.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\cyber-security-policy.ts" -Destination "$InstallDir\cyber-security-policy.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\security-inventory.ts" -Destination "$InstallDir\security-inventory.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\security-patch.ts" -Destination "$InstallDir\security-patch.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\security-patch-simulate.ts" -Destination "$InstallDir\security-patch-simulate.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\security-posture.ts" -Destination "$InstallDir\security-posture.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\network-device.ts" -Destination "$InstallDir\network-device.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\macos-agent.ts" -Destination "$InstallDir\macos-agent.ts" -Force
  Copy-Item -Path "$PSScriptRoot\..\deno.jsonc" -Destination "$InstallDir\deno.jsonc" -Force
}
Write-AgentBuildMetadata

if (!(Test-Path $UuidFile)) {
  Write-Step "Creating agent UUID"
  Invoke-Step { Set-Content -Path $UuidFile -Value ([guid]::NewGuid().ToString()) -Encoding ASCII }
}

Write-AgentConfig -DenoPath $DenoPath
Enroll-Agent
Test-AgentIdentity
Install-Service -DenoPath $DenoPath

$uuid = if (Test-Path $UuidFile) { (Get-Content $UuidFile -Raw).Trim() } else { "<dry-run>" }
Write-Step "mnscloud-agent installed as Windows service."
Write-Step "Agent UUID: $uuid"
if ($EnrollmentToken) {
  Write-Step "Agent enrolled and service started."
} else {
  Write-Step "Existing Agent identity validated and service started."
}
