param([string]$ApiBase=$env:MNSCLOUD_API_BASE,[SecureString]$EnrollmentToken,[string]$InstallLabel=$env:MNSCLOUD_AGENT_INSTALL_LABEL,[string]$Proxy=$env:HTTPS_PROXY,[string]$Version="latest")
$ErrorActionPreference="Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) { throw "Run from an elevated PowerShell session." }
$root="https://github.com/manaoscloud/mnscloud-agent/releases/download"; $tmp=Join-Path $env:TEMP "mnscloud-agent-install"; New-Item -ItemType Directory -Force $tmp | Out-Null
if ($Version -eq "latest") { $Version=(Invoke-RestMethod -Uri "https://api.github.com/repos/manaoscloud/mnscloud-agent/releases/latest").tag_name }
if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw "Version must be a release tag such as v1.2.3." }
$ver=$Version.Substring(1); $msi=Join-Path $tmp "mnscloud-agent-$ver-windows-x64.msi"; $sums=Join-Path $tmp "SHA256SUMS"
Invoke-WebRequest "$root/$Version/mnscloud-agent-$ver-windows-x64.msi" -OutFile $msi; Invoke-WebRequest "$root/$Version/SHA256SUMS" -OutFile $sums
$expected=((Get-Content $sums | Where-Object { $_ -match "mnscloud-agent-$ver-windows-x64\.msi" } | Select-Object -First 1) -split '\s+')[0]
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $expected.ToUpperInvariant()) { throw "MSI checksum mismatch." }
$legacy=Get-CimInstance Win32_Service -Filter "Name='MNSCloudAgent'" -ErrorAction SilentlyContinue
if ($legacy -and $legacy.PathName -match 'powershell\.exe') { Stop-Service MNSCloudAgent -Force -ErrorAction SilentlyContinue; sc.exe delete MNSCloudAgent | Out-Null; Remove-Item 'C:\Program Files\MNSCloud\Agent' -Recurse -Force -ErrorAction SilentlyContinue }
$msiArgs=@('/i', $msi, '/qn', '/norestart', "APIBASE=$ApiBase", "INSTALLLABEL=$InstallLabel", "PROXY=$Proxy")
$process=Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru -NoNewWindow
if($process.ExitCode -notin @(0,3010)){throw "MSI installation failed ($($process.ExitCode))."}
if(-not $EnrollmentToken -and $env:MNSCLOUD_AGENT_ENROLLMENT_TOKEN){ $EnrollmentToken=ConvertTo-SecureString $env:MNSCLOUD_AGENT_ENROLLMENT_TOKEN -AsPlainText -Force; Remove-Item Env:MNSCLOUD_AGENT_ENROLLMENT_TOKEN }
if($EnrollmentToken -and $EnrollmentToken.Length -gt 0){
  $bstr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($EnrollmentToken)
  try { $token=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr); Set-ItemProperty -Path 'HKLM:\SOFTWARE\MNSCloud\Agent\Install' -Name EnrollmentToken -Value $token -Type String }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
  Restart-Service MNSCloudAgentHelper -Force
}
for($i=0;$i -lt 60;$i++){ $svc=Get-Service MNSCloudAgent -ErrorAction SilentlyContinue; if($svc.Status -eq 'Running'){return}; Start-Sleep 2 }
throw "MNSCloudAgent did not reach Running state."
