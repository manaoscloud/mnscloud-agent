param([string]$ApiBase=$env:MNSCLOUD_API_BASE,[SecureString]$EnrollmentToken,[string]$InstallLabel=$env:MNSCLOUD_AGENT_INSTALL_LABEL,[string]$Proxy=$env:HTTPS_PROXY,[string]$Version="latest",[string]$SignerThumbprint=$env:MNSCLOUD_AGENT_SIGNER_THUMBPRINT,[string]$SignerSubject=$env:MNSCLOUD_AGENT_SIGNER_SUBJECT)
$ErrorActionPreference="Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) { throw "Run from an elevated PowerShell session." }
function New-MnsPrivateDirectory {
  # A fresh directory only SYSTEM and Administrators can reach; a pre-created path or a reparse point is refused.
  $path=Join-Path $env:ProgramData ("MNSCloud\bootstrap-" + [guid]::NewGuid().ToString("N"))
  if(Test-Path -LiteralPath $path){ throw "Bootstrap directory already exists." }
  $security=New-Object System.Security.AccessControl.DirectorySecurity
  $security.SetAccessRuleProtection($true,$false)
  foreach($sid in 'S-1-5-18','S-1-5-32-544'){
    $identity=New-Object System.Security.Principal.SecurityIdentifier($sid)
    $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
  }
  $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  $parent=Split-Path -Parent $path
  if(-not (Test-Path -LiteralPath $parent)){ New-Item -ItemType Directory $parent | Out-Null }
  if((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){ throw "MNSCloud data directory is a reparse point." }
  $info=New-Object System.IO.DirectoryInfo($path)
  # Windows PowerShell 5.1 (.NET Framework) has DirectoryInfo.Create(DirectorySecurity); PowerShell 7 uses the extension.
  if(($info.PSObject.Methods['Create'].OverloadDefinitions -join ' ') -match 'DirectorySecurity'){ $info.Create($security) }
  else { [System.IO.FileSystemAclExtensions]::Create($info,$security) }
  if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){ throw "Bootstrap directory is a reparse point." }
  $acl=Get-Acl -LiteralPath $path
  $ownerSid=(New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
  $foreign=$acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') }
  if(-not $acl.AreAccessRulesProtected -or $ownerSid -notin @('S-1-5-18','S-1-5-32-544') -or $foreign){ throw "Bootstrap directory does not have the expected private ACL." }
  return $path
}
$root="https://github.com/manaoscloud/mnscloud-agent/releases/download"; $tmp=New-MnsPrivateDirectory
if ($Version -eq "latest") { $Version=(Invoke-RestMethod -Uri "https://api.github.com/repos/manaoscloud/mnscloud-agent/releases/latest").tag_name }
if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw "Version must be a release tag such as v1.2.3." }
$ver=$Version.Substring(1); $msi=Join-Path $tmp "mnscloud-agent-$ver-windows-x64.msi"; $sums=Join-Path $tmp "SHA256SUMS"
Invoke-WebRequest "$root/$Version/mnscloud-agent-$ver-windows-x64.msi" -OutFile $msi; Invoke-WebRequest "$root/$Version/SHA256SUMS" -OutFile $sums
$expected=((Get-Content $sums | Where-Object { $_ -match "mnscloud-agent-$ver-windows-x64\.msi" } | Select-Object -First 1) -split '\s+')[0]
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $expected.ToUpperInvariant()) { throw "MSI checksum mismatch." }
$signature=Get-AuthenticodeSignature -LiteralPath $msi
$pins=@($SignerThumbprint -split '[,; ]+' | Where-Object { $_ } | ForEach-Object { $_.ToUpperInvariant() })
if($pins.Count -eq 0){ throw "SignerThumbprint (or MNSCLOUD_AGENT_SIGNER_THUMBPRINT) is required: copy the install command from the App." }
# "UnknownError" = intact signature by a certificate outside the machine root store (provisional
# MNSCloud certificate); accepted only together with the pinned thumbprint checked below.
if($signature.Status -notin @('Valid','UnknownError')){ throw "MSI Authenticode signature is not valid ($($signature.Status))." }
if($pins -notcontains $signature.SignerCertificate.Thumbprint.ToUpperInvariant()){ throw "Unexpected MSI signer thumbprint: $($signature.SignerCertificate.Thumbprint)" }
if($SignerSubject -and $signature.SignerCertificate.Subject -ne $SignerSubject){ throw "Unexpected MSI signer: $($signature.SignerCertificate.Subject)" }
$legacy=Get-CimInstance Win32_Service -Filter "Name='MNSCloudAgent'" -ErrorAction SilentlyContinue
if ($legacy -and $legacy.PathName -match 'powershell\.exe') { Stop-Service MNSCloudAgent -Force -ErrorAction SilentlyContinue; sc.exe delete MNSCloudAgent | Out-Null; Remove-Item 'C:\Program Files\MNSCloud\Agent' -Recurse -Force -ErrorAction SilentlyContinue }
# Start-Process joins arguments with spaces and does not quote them: every MSI property value is
# quoted (embedded quotes doubled), otherwise a label with spaces makes msiexec stop on its usage dialog.
function Format-MsiProperty([string]$Name,[string]$Value){ '{0}="{1}"' -f $Name, ($Value -replace '"','""') }
$msiArgs=@('/i', ('"{0}"' -f $msi), '/qn', '/norestart', (Format-MsiProperty 'APIBASE' $ApiBase), (Format-MsiProperty 'INSTALLLABEL' $InstallLabel), (Format-MsiProperty 'PROXY' $Proxy))
$process=Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru -NoNewWindow
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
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
