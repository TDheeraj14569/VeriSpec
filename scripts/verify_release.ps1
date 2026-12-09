$ErrorActionPreference = "Stop"
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
& $py -m unittest discover -s (Join-Path $PSScriptRoot "..\tests") -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m verispec config | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m verispec hardware | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m verispec bench-oracletrust | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Push-Location (Join-Path $PSScriptRoot "..\frontend")
try {
  npx tsc --noEmit
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}
Write-Output "VeriSpec Windows verification passed."
