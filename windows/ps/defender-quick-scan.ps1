$ErrorActionPreference='Stop'; if((Get-Content -Raw $env:MNSCLOUD_PS_PARAMS|ConvertFrom-Json).action -ne 'quick_scan'){throw 'Invalid action'}; Start-MpScan -ScanType QuickScan
