$ErrorActionPreference = 'Stop'
$p = Get-Content -Raw -LiteralPath $env:MNSCLOUD_PS_PARAMS | ConvertFrom-Json
$kbs = @($p.kbs)
if ($null -eq $p.kbs -or $kbs.Count -gt 200 -or @($kbs | Where-Object { $_ -notmatch '^KB\d{4,8}$' }).Count) { throw 'Invalid kbs' }
$wanted = @($kbs)
$session = New-Object -ComObject Microsoft.Update.Session
$session.ClientApplicationID = 'MNSCloud Agent'
$found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$selected = New-Object -ComObject Microsoft.Update.UpdateColl; $items = @()
foreach ($update in $found.Updates) { $ids = @($update.KBArticleIDs | ForEach-Object { 'KB' + $_ }); $categories = @($update.Categories | ForEach-Object { $_.Name }); $security = ($categories -contains 'Security Updates') -or ($categories -contains 'Critical Updates'); $match = if ($wanted.Count) { @($ids | Where-Object { $wanted -contains $_ }).Count -gt 0 } else { $security }; if ($match) { if (-not $update.EulaAccepted) { $update.AcceptEula() }; [void]$selected.Add($update); $items += [ordered]@{ kb = ($ids -join ','); title = [string]$update.Title } } }
$installed = @(); $rebootRequired = $false; $resultCode = 0
if ($selected.Count -gt 0) { $downloader = $session.CreateUpdateDownloader(); $downloader.Updates = $selected; [void]$downloader.Download(); $installer = $session.CreateUpdateInstaller(); $installer.Updates = $selected; $result = $installer.Install(); $resultCode = [int]$result.ResultCode; $rebootRequired = [bool]$result.RebootRequired; for ($i = 0; $i -lt $selected.Count; $i++) { $installed += [ordered]@{ kb = $items[$i].kb; title = $items[$i].title; resultCode = [int]$result.GetUpdateResult($i).ResultCode } } }
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ selected = $selected.Count; resultCode = $resultCode; installed = $installed; rebootRequired = ($rebootRequired -or $pending) })
