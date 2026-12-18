$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$roles=@{}

try {
  Import-Module WebAdministration -ErrorAction Stop
  $sites=@()
  foreach ($site in @(Get-Website)) {
    $requests=0
    $connections=0
    try {
      $counter=Get-Counter -Counter @("\Web Service($($site.Name))\Get Requests/sec","\Web Service($($site.Name))\Current Connections") -ErrorAction Stop
      if ($counter.CounterSamples.Count -ge 2) {
        $requests=[double]$counter.CounterSamples[0].CookedValue
        $connections=[double]$counter.CounterSamples[1].CookedValue
      }
    } catch {}
    $sites+=@{name=[string]$site.Name;up=([int]([string]$site.State -eq 'Started'));requests_per_sec=$requests;connections=$connections}
  }
  if ($sites.Count -gt 0) { $roles.iis_sites=@($sites | Select-Object -First 20) }
} catch {}

try {
  Import-Module WebAdministration -ErrorAction Stop
  $pools=@()
  foreach ($pool in @(Get-ChildItem IIS:\AppPools)) {
    $state=(Get-WebAppPoolState -Name $pool.Name -ErrorAction Stop).Value
    $pools+=@{name=[string]$pool.Name;up=([int]($state -eq 'Started'))}
  }
  if ($pools.Count -gt 0) { $roles.iis_app_pools=@($pools | Select-Object -First 20) }
} catch {}

try {
  $instances=@()
  foreach ($service in @(Get-Service | Where-Object { $_.Name -match '^MSSQL(?:\$.*)?$' })) {
    $name=if ($service.Name -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { $service.Name.Substring(6) }
    $user=0
    $locks=0
    try {
      $counter=Get-Counter -Counter '\SQLServer:General Statistics\User Connections','\SQLServer:Locks(_Total)\Lock Waits/sec' -ErrorAction Stop
      if ($counter.CounterSamples.Count -ge 2) { $user=[double]$counter.CounterSamples[0].CookedValue; $locks=[double]$counter.CounterSamples[1].CookedValue }
    } catch {}
    $instances+=@{name=$name;up=([int]($service.Status -eq 'Running'));user_connections=$user;lock_waits_per_sec=$locks}
  }
  if ($instances.Count -gt 0) { $roles.sql_instances=@($instances | Select-Object -First 20) }
} catch {}

try {
  $databases=@()
  foreach ($service in @(Get-Service | Where-Object { $_.Name -match '^MSSQL(?:\$.*)?$' })) {
    try {
      $name=if ($service.Name -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { $service.Name.Substring(6) }
      $server=if ($name -eq 'MSSQLSERVER') { 'localhost' } else { "localhost\$name" }
      $connection=New-Object System.Data.SqlClient.SqlConnection("Server=$server;Integrated Security=True;Connection Timeout=3")
      $connection.Open()
      $command=$connection.CreateCommand();$command.CommandText='SELECT name,state_desc FROM sys.databases'
      $reader=$command.ExecuteReader()
      while ($reader.Read()) { $databases+=@{name="$name/$($reader.GetString(0))";online=([int]($reader.GetString(1) -eq 'ONLINE'))} }
      $reader.Close();$connection.Close()
    } catch {}
  }
  if ($databases.Count -gt 0) { $roles.sql_databases=@($databases | Select-Object -First 20) }
} catch {}

try {
  Import-Module DhcpServer -ErrorAction Stop
  $scopes=@()
  foreach ($scope in @(Get-DhcpServerv4ScopeStatistics -ErrorAction Stop)) {
    $percent=if ([double]$scope.InUse -gt 0 -or [double]$scope.Free -gt 0) { 100 * [double]$scope.InUse / ([double]$scope.InUse + [double]$scope.Free) } else { 0 }
    $scopes+=@{name=[string]$scope.ScopeId;usage_percent=$percent}
  }
  if ($scopes.Count -gt 0) { $roles.dhcp_scopes=@($scopes | Select-Object -First 20) }
} catch {}

try {
  Import-Module Hyper-V -ErrorAction Stop
  $vms=@(Get-VM -ErrorAction Stop | Select-Object -First 20 | ForEach-Object { @{name=[string]$_.Name;running=([int]($_.State -eq 'Running'))} })
  if ($vms.Count -gt 0) { $roles.hyperv_vms=$vms }
} catch {}

try {
  $certificates=@()
  foreach ($certificate in @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop)) {
    $serverAuth=$false
    try { $serverAuth=@($certificate.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.5.5.7.3.1' }).Count -gt 0 } catch {}
    if ($certificate.HasPrivateKey -or $serverAuth) {
      $suffix=if ($certificate.Thumbprint.Length -gt 8) { $certificate.Thumbprint.Substring($certificate.Thumbprint.Length-8) } else { $certificate.Thumbprint }
      $certificates+=@{name="$($certificate.Subject) [$suffix]";days_to_expiry=([int](($certificate.NotAfter-(Get-Date)).TotalDays))}
    }
  }
  if ($certificates.Count -gt 0) { $roles.certificates=@($certificates | Select-Object -First 20) }
} catch {}

try {
  $tasks=@()
  foreach ($task in @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.Enabled -and $_.TaskPath -notlike '\Microsoft\*' } | Select-Object -First 20)) {
    $info=Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop
    $failed=0
    if ($info.LastRunTime -and $info.LastRunTime -gt [datetime]::MinValue -and $task.State -ne 'Running' -and [int64]$info.LastTaskResult -ne 0) { $failed=1 }
    $tasks+=@{name="$($task.TaskPath)$($task.TaskName)";last_run_failed=$failed}
  }
  if ($tasks.Count -gt 0) { $roles.scheduled_tasks=@($tasks | Select-Object -First 20) }
} catch {}

try {
  Import-Module ActiveDirectory -ErrorAction Stop
  $domain=(Get-ADDomain -ErrorAction Stop).DNSRoot
  $failures=@(Get-ADReplicationFailure -Target $domain -ErrorAction Stop | Where-Object { $_.FailureCount -gt 0 }).Count
  $roles.ad_ds=@(@{name=[string]$domain;replication_failures=[int]$failures})
} catch {}

$json=@{roles=$roles} | ConvertTo-Json -Compress -Depth 8
while ($json.Length -gt (250*1024) -and $roles.Keys.Count -gt 0) {
  $largest=$roles.Keys | Sort-Object { @($roles[$_]).Count } -Descending | Select-Object -First 1
  $roles.Remove($largest)
  $json=@{roles=$roles} | ConvertTo-Json -Compress -Depth 8
}
$json
