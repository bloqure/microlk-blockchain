$ErrorActionPreference = 'Stop'
$envFile = Join-Path $PSScriptRoot '.env.production'
if (!(Test-Path $envFile)) { throw '.env.production not found' }

Get-Content $envFile | ForEach-Object {
  $line = $_.Trim()
  if ($line -and -not $line.StartsWith('#') -and $line.Contains('=')) {
    $parts = $line.Split('=',2)
    [System.Environment]::SetEnvironmentVariable($parts[0], $parts[1], 'Process')
  }
}

python node.py
