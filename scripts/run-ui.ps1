$ErrorActionPreference = 'Stop'
$frontendDir = (Resolve-Path (Join-Path $PSScriptRoot '..\frontend')).Path
if (-not (Test-Path -LiteralPath (Join-Path $frontendDir 'node_modules'))) { throw 'Run npm ci in frontend first.' }
Push-Location $frontendDir
try { npm run dev } finally { Pop-Location }
