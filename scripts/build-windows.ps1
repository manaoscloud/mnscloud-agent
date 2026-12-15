param([switch]$RequireSignature)
# Builds the Windows Agent package on a Windows host: the compiled Agent, the native service host
# and the WiX v5 MSI, signed when SIGN_PFX_BASE64/SIGN_PFX_PASSWORD are set, plus SHA256SUMS.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"
$Version = (Get-Content (Join-Path $Root "VERSION") -Raw).Trim()
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "VERSION must be semantic without v." }
New-Item -ItemType Directory -Force $Dist | Out-Null

function Invoke-Native([string]$What, [scriptblock]$Command) {
  & $Command
  if ($LASTEXITCODE -ne 0) { throw "$What failed ($LASTEXITCODE)." }
}

function Find-SignTool {
  $found = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if ($found) { return $found.Source }
  $kits = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
  $candidate = Get-ChildItem $kits -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
  if (-not $candidate) { throw "signtool.exe was not found (install the Windows SDK)." }
  return $candidate.FullName
}

$Sign = [bool]($env:SIGN_PFX_BASE64 -and $env:SIGN_PFX_PASSWORD)
if ($RequireSignature -and -not $Sign) { throw 'SIGN_PFX_BASE64 and SIGN_PFX_PASSWORD are required when -RequireSignature is set.' }
$Pfx = Join-Path $env:TEMP "mnscloud-agent-signing.pfx"
function Set-Signature([string]$Path) {
  if (-not $Sign) { return }
  $tool = Find-SignTool
  try { Invoke-Native "Signing $Path" { & $tool sign /fd sha256 /tr http://timestamp.digicert.com /td sha256 /f $Pfx /p $env:SIGN_PFX_PASSWORD $Path } }
  catch { if ($RequireSignature) { throw }; Write-Warning "Signing $Path failed: $_" }
}

function Assert-Signature([string]$Path) {
  if (-not $RequireSignature) { return }
  $signature = Get-AuthenticodeSignature $Path
  # A provisional self-signed certificate is not in the build host root store ("UnknownError");
  # it is accepted only when its thumbprint is pinned (checked below).
  $allowed = if ($env:MNSCLOUD_SIGNER_THUMBPRINTS) { @('Valid', 'UnknownError') } else { @('Valid') }
  if ($signature.Status -notin $allowed) { throw "Authenticode signature is not valid for $Path ($($signature.Status))." }
  if ($env:SIGNER_SUBJECT -and $signature.SignerCertificate.Subject -ne $env:SIGNER_SUBJECT) {
    throw "Unexpected signer subject for ${Path}: $($signature.SignerCertificate.Subject)"
  }
  if ($env:MNSCLOUD_SIGNER_THUMBPRINTS -and ($env:MNSCLOUD_SIGNER_THUMBPRINTS -split '[,; ]+' -notcontains $signature.SignerCertificate.Thumbprint)) {
    throw "Unexpected signer thumbprint for ${Path}: $($signature.SignerCertificate.Thumbprint)"
  }
}

Push-Location $Root
try {
  if ($Sign) { [IO.File]::WriteAllBytes($Pfx, [Convert]::FromBase64String($env:SIGN_PFX_BASE64)) }
  $agentExe = Join-Path $Dist "mnscloud-agent.exe"
  $svcExe = Join-Path $Dist "mnscloud-agent-svc.exe"
  $msi = Join-Path $Dist "mnscloud-agent-$Version-windows-x64.msi"
  # Reads are bounded by the OS ACLs of the unprivileged NT SERVICE\MNSCloudAgent account (shared
  # code probes optional Linux paths); writes stay limited to the state and temp directories.
  Invoke-Native "deno compile" {
    deno compile --target x86_64-pc-windows-msvc --allow-net --allow-env --allow-sys `
      --allow-read="C:\ProgramData\MNSCloud,\\.\pipe\mnscloud-agent-helper" `
      --allow-write="C:\ProgramData\MNSCloud,$env:TEMP,\\.\pipe\mnscloud-agent-helper" `
      --allow-run="powershell.exe,msiexec.exe" `
      --include windows/ps --output $agentExe main.ts
  }
  if ($env:SIGNER_SUBJECT) { $env:MNSCLOUD_SIGNER_SUBJECT = $env:SIGNER_SUBJECT }
  if ($Sign) {
    # Pins the signing certificate itself (thumbprint) in the service host, plus any extra
    # thumbprints listed for a planned certificate rotation.
    $signingCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Pfx, $env:SIGN_PFX_PASSWORD)
    $pins = @($signingCert.Thumbprint.ToUpperInvariant())
    if ($env:SIGNER_THUMBPRINTS_EXTRA) { $pins += ($env:SIGNER_THUMBPRINTS_EXTRA -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { $_.ToUpperInvariant() }) }
    $env:MNSCLOUD_SIGNER_THUMBPRINTS = ($pins -join ',')
    $signingCert.Dispose()
  }
  Invoke-Native "cargo build" { cargo build --manifest-path svc\Cargo.toml --release --target x86_64-pc-windows-msvc }
  Copy-Item svc\target\x86_64-pc-windows-msvc\release\mnscloud-agent-svc.exe $svcExe -Force
  # Binaries are signed before packaging so the MSI carries signed executables.
  Set-Signature $agentExe
  Set-Signature $svcExe
  if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    Invoke-Native "WiX installation" { dotnet tool install --global wix --version 5.0.2 }
  }
  Invoke-Native "WiX Util extension" { wix extension add -g WixToolset.Util.wixext/5.0.2 }
  # Build metadata ships inside the MSI: the Agent reports this version and health.json uses it
  # to confirm an update.
  $buildRef = $null
  try {
    if (Get-Command git -ErrorAction Stop) {
      $gitRef = (& git -C $Root rev-parse HEAD 2>$null | Select-Object -First 1)
      if ($gitRef) { $gitRef = $gitRef.ToString().Trim() }
      if ($gitRef -match '^[0-9a-f]{40}$') { $buildRef = $gitRef }
    }
  } catch {}
  if (-not $buildRef -and $env:GITHUB_SHA -match '^[0-9a-f]{40}$') { $buildRef = $env:GITHUB_SHA }
  if (-not $buildRef) { $buildRef = 'unknown' }
  @{ version = $Version; buildRef = $buildRef; buildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); updateChannel = "stable" } |
    ConvertTo-Json | ForEach-Object { [IO.File]::WriteAllText((Join-Path $Dist "build.json"), $_, (New-Object System.Text.UTF8Encoding($false))) }
  Copy-Item VERSION (Join-Path $Dist "VERSION") -Force
  Invoke-Native "WiX build" {
    wix build windows\msi\Package.wxs -ext WixToolset.Util.wixext -arch x64 -d Version=$Version `
      -o $msi
  }
  Set-Signature $msi
  Assert-Signature $agentExe
  Assert-Signature $svcExe
  Assert-Signature $msi
  $sums = foreach ($file in @($agentExe, $svcExe, $msi)) {
    "{0}  {1}" -f (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path $file -Leaf)
  }
  Set-Content (Join-Path $Dist "SHA256SUMS") $sums -Encoding ascii
} finally {
  if (Test-Path $Pfx) { Remove-Item $Pfx -Force }
  Pop-Location
}
