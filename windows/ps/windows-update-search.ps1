$ErrorActionPreference = 'Stop'
$p = Get-Content -Raw -LiteralPath $env:MNSCLOUD_PS_PARAMS | ConvertFrom-Json; $kbs = @($p.kbs)
if ($null -eq $p.kbs -or $kbs.Count -gt 200 -or @($kbs | Where-Object { $_ -notmatch '^KB\d{4,8}$' }).Count) { throw 'Invalid kbs' }
$session = New-Object -ComObject Microsoft.Update.Session; $session.ClientApplicationID = 'MNSCloud Agent'; $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'"); $wanted = @($kbs); $items = @()
foreach ($update in $found.Updates) { $ids = @($update.KBArticleIDs | ForEach-Object { 'KB' + $_ }); $categories = @($update.Categories | ForEach-Object { $_.Name }); $security = ($categories -contains 'Security Updates') -or ($categories -contains 'Critical Updates'); $match = if ($wanted.Count) { @($ids | Where-Object { $wanted -contains $_ }).Count -gt 0 } else { $security }; if ($match) { $items += [ordered]@{ kb = ($ids -join ','); title = [string]$update.Title; reboot = [int]$update.InstallationBehavior.RebootBehavior } } }
ConvertTo-Json -Compress -Depth 4 -InputObject ([ordered]@{ updates = @($items) })
