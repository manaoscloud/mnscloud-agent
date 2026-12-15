$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"
$Version = (Get-Content (Join-Path $Root "VERSION") -Raw).Trim()
New-Item -ItemType Directory -Force $Dist | Out-Null
Push-Location $Root
try {
  deno compile --target x86_64-pc-windows-msvc --allow-net --allow-env --allow-read="C:\ProgramData\MNSCloud;C:\Program Files\MNSCloud\Agent;$env:TEMP" --allow-write="C:\ProgramData\MNSCloud;C:\Program Files\MNSCloud\Agent;$env:TEMP" --allow-run="powershell.exe,msiexec.exe,git.exe" --allow-sys --include windows/ps --output $Dist\mnscloud-agent.exe main.ts
  cargo build --manifest-path svc\Cargo.toml --release --target x86_64-pc-windows-msvc
  Copy-Item target\x86_64-pc-windows-msvc\release\mnscloud-agent-svc.exe $Dist\mnscloud-agent-svc.exe -Force
  dotnet tool restore
  dotnet wix build windows\msi\Package.wxs -arch x64 -o $Dist\mnscloud-agent-$Version-windows-x64.msi
  @{ version = $Version; buildRef = $env:GITHUB_SHA; buildDate = (Get-Date).ToUniversalTime().ToString("o"); updateChannel = "stable" } | ConvertTo-Json | Set-Content $Dist\build.json -Encoding UTF8
  Copy-Item VERSION $Dist\VERSION -Force
  if ($env:SIGN_PFX_BASE64 -and $env:SIGN_PFX_PASSWORD) {
    $pfx = Join-Path $env:TEMP "mnscloud-agent-signing.pfx"
    [IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:SIGN_PFX_BASE64))
    foreach ($file in @("$Dist\mnscloud-agent.exe", "$Dist\mnscloud-agent-svc.exe", "$Dist\mnscloud-agent-$Version-windows-x64.msi")) { signtool sign /fd sha256 /tr http://timestamp.digicert.com /f $pfx /p $env:SIGN_PFX_PASSWORD $file }
    Remove-Item $pfx -Force
  }
  Get-ChildItem $Dist -File | Where-Object { $_.Extension -in ".exe", ".msi" } | ForEach-Object { "$(Get-FileHash $_ -Algorithm SHA256).Hash  $($_.Name)" } | Set-Content $Dist\SHA256SUMS
} finally { Pop-Location }
