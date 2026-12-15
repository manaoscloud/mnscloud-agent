param([switch]$KeepState)
$ErrorActionPreference="Stop"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) { throw "Run from an elevated PowerShell session." }
$productKey=Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue | Where-Object { (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName -eq 'MNSCloud Agent' } | Select-Object -First 1
if($productKey){ $product=Get-ItemProperty $productKey.PSPath; Start-Process msiexec.exe -ArgumentList '/x',$product.PSChildName,'/qn','/norestart' -Wait -Verb RunAs }
else { $svc=Get-Service MNSCloudAgent -ErrorAction SilentlyContinue; if($svc){Stop-Service MNSCloudAgent -Force -ErrorAction SilentlyContinue;sc.exe delete MNSCloudAgent|Out-Null}; Remove-Item 'C:\Program Files\MNSCloud\Agent' -Recurse -Force -ErrorAction SilentlyContinue; if(-not $KeepState){Remove-Item 'C:\ProgramData\MNSCloud\Agent' -Recurse -Force -ErrorAction SilentlyContinue} }
