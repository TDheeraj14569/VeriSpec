$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$pythonExe = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) { throw 'Create the project virtual environment before running tests.' }

Push-Location $repoRoot
$env:PYTHON_DOTENV_DISABLED = '1'
try {
  & $pythonExe -m pip check
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & $pythonExe -m py_compile scripts/run-veribench-trial.py
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & $pythonExe -m unittest discover -s tests -v
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  & $pythonExe -m verispec.benchmark_validation
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  Push-Location (Join-Path $repoRoot 'frontend')
  try {
    npm run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    npm audit --omit=dev
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  } finally { Pop-Location }
  & (Join-Path $PSScriptRoot 'build-native.ps1')
  exit $LASTEXITCODE
} finally { Pop-Location }
