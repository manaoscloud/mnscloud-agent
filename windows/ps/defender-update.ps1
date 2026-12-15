$ErrorActionPreference='Stop'; if((Get-Content -Raw $env:MNSCLOUD_PS_PARAMS|ConvertFrom-Json).action -ne 'update'){throw 'Invalid action'}; Update-MpSignature
