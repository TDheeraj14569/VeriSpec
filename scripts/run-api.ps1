param(
  [string]$WslDistribution = 'Ubuntu',
  [switch]$NativeWindows
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ($NativeWindows) {
  $pythonExe = Join-Path $repoRoot '.venv\Scripts\python.exe'
  if (-not (Test-Path -LiteralPath $pythonExe)) { throw 'Create the Windows project virtual environment before starting the native API.' }
  Push-Location $repoRoot
  try { & $pythonExe -m verispec; exit $LASTEXITCODE } finally { Pop-Location }
}

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) { throw 'WSL is required for the supported sandboxed API launcher. Install WSL2 or use -NativeWindows (source execution will be BLOCKED).' }
& $wsl.Source --distribution $WslDistribution --cd $repoRoot --exec bash ./scripts/run-api-wsl.sh
exit $LASTEXITCODE
