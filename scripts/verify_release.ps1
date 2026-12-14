$ErrorActionPreference = "Stop"
$env:PYTHON_DOTENV_DISABLED = "1"
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
& $py -m unittest discover -s (Join-Path $PSScriptRoot "..\tests") -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ((Get-Command g++ -ErrorAction SilentlyContinue) -or (Get-Command clang++ -ErrorAction SilentlyContinue)) {
  & $py -m verispec.benchmark_validation | Out-Null
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
& $py -m verispec config | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m verispec hardware | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m verispec bench-oracletrust | Out-Null
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Push-Location (Join-Path $PSScriptRoot "..\frontend")
try {
  npm test
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm run build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  npm audit --omit=dev
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}
Write-Output "VeriSpec Windows verification passed."
