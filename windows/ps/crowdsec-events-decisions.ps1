$ErrorActionPreference='Stop'; if((Get-Content -Raw $env:MNSCLOUD_PS_PARAMS|ConvertFrom-Json).confirm -ne $true){throw 'Invalid confirm'}; try { cscli decisions list -o json 2>$null } catch { '[]' }
