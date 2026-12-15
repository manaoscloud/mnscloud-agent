$ErrorActionPreference='Stop'; if((Get-Content -Raw $env:MNSCLOUD_PS_PARAMS|ConvertFrom-Json).action -ne 'full_scan'){throw 'Invalid action'}; Start-MpScan -ScanType FullScan
