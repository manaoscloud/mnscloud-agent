param([switch]$KeepState)
$ErrorActionPreference="Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) { throw "Run from an elevated PowerShell session." }
$product=Get-CimInstance Win32_Product -Filter "Name='MNSCloud Agent'" -ErrorAction SilentlyContinue
if($product){ Start-Process msiexec.exe -ArgumentList '/x',$product.IdentifyingNumber,'/qn','/norestart' -Wait -Verb RunAs }
else { $svc=Get-Service MNSCloudAgent -ErrorAction SilentlyContinue; if($svc){Stop-Service MNSCloudAgent -Force -ErrorAction SilentlyContinue;sc.exe delete MNSCloudAgent|Out-Null}; Remove-Item 'C:\Program Files\MNSCloud\Agent' -Recurse -Force -ErrorAction SilentlyContinue; if(-not $KeepState){Remove-Item 'C:\ProgramData\MNSCloud\Agent' -Recurse -Force -ErrorAction SilentlyContinue} }
