param(
  [string]$AuditTimestamp = (Get-Date -Format 'o'),
  [switch]$IncludeWslChecks,
  [string]$WslPython = ''
)
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$includedFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$excludedSegments = @('__pycache__', 'verispec.egg-info', 'node_modules', 'dist', 'build', 'build-mingw', 'build-win', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.cache', '.hypothesis')

foreach ($directory in @('src', 'native', 'tests', 'scripts', 'frontend', 'config', 'benchmarks', '.github')) {
  $dirPath = Join-Path $root $directory
  if (-not (Test-Path -LiteralPath $dirPath)) { continue }
  Get-ChildItem -LiteralPath $dirPath -File -Recurse |
    Where-Object {
      $relative = $_.FullName.Substring($root.Length + 1)
      $segments = $relative.Split('\')
      ($segments | Where-Object { $_ -in $excludedSegments -or $_ -like '*.egg-info' }).Count -eq 0 -and
        $_.Extension -ne '.pyc' -and $_.Name -ne 'tsconfig.tsbuildinfo'
    } |
    ForEach-Object { $includedFiles.Add($_) }
}

foreach ($relativePath in @('CMakeLists.txt', 'CMakePresets.json', 'pyproject.toml', 'requirements.lock', 'requirements-dev.txt', '.env.example')) {
  $path = Join-Path $root $relativePath
  if (Test-Path -LiteralPath $path -PathType Leaf) {
    $includedFiles.Add((Get-Item -LiteralPath $path))
  }
}

$orderedMap = [System.Collections.Generic.SortedDictionary[string, System.IO.FileInfo]]::new([System.StringComparer]::Ordinal)
foreach ($file in $includedFiles) {
  $rel = $file.FullName.Substring($root.Length + 1).Replace('\', '/')
  $orderedMap[$rel] = $file
}

$hasher = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)
foreach ($kv in $orderedMap.GetEnumerator()) {
  $hasher.AppendData([System.Text.Encoding]::UTF8.GetBytes($kv.Key))
  $hasher.AppendData([byte[]]@(0))
  $hasher.AppendData([System.IO.File]::ReadAllBytes($kv.Value.FullName))
}
$sourceHash = [BitConverter]::ToString($hasher.GetHashAndReset()).Replace('-', '').ToLowerInvariant()
$hashScope = 'SHA-256 over sorted POSIX relative paths and raw bytes across src, native, tests, scripts, frontend source/config, config, benchmarks, .github, CMakeLists.txt, CMakePresets.json, pyproject.toml, requirements.lock, requirements-dev.txt, and .env.example.'

Push-Location $root
try {
  $gitSha = (& git rev-parse HEAD 2>$null).Trim()
  $gitDirty = [bool](& git status --porcelain 2>$null)
} finally {
  Pop-Location
}

$winPy = Join-Path $root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $winPy)) {
  $winPy = (Get-Command python -ErrorAction Stop).Source
}

function Invoke-LoggedCheck {
  param([string]$Name, [scriptblock]$Action)
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  $oldDotenv = $env:PYTHON_DOTENV_DISABLED
  $oldPref = $ErrorActionPreference
  $env:PYTHON_DOTENV_DISABLED = '1'
  $ErrorActionPreference = 'Continue'
  $exitCode = 0
  $text = ''
  try {
    $global:LASTEXITCODE = 0
    $rawOut = & $Action 2>&1
    $exitCode = [int]$global:LASTEXITCODE
    $text = (($rawOut | ForEach-Object {
      if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.ToString() } else { [string]$_ }
    }) -join "`n").Trim()
  } catch {
    $exitCode = 1
    $text = ($_ | Out-String).Trim()
  } finally {
    $ErrorActionPreference = $oldPref
    if ($null -eq $oldDotenv) { Remove-Item env:PYTHON_DOTENV_DISABLED -ErrorAction SilentlyContinue } else { $env:PYTHON_DOTENV_DISABLED = $oldDotenv }
    $sw.Stop()
  }
  $lines = @($text -split "`r?`n")
  $wslRoot = '/mnt/' + $root.Substring(0, 1).ToLowerInvariant() + $root.Substring(2).Replace('\', '/')
  $tailRaw = if ($lines.Count -gt 25) { ($lines[-25..-1] -join "`n") } else { $text }
  $tail = $tailRaw.Replace($root, '<WORKSPACE_ROOT>').Replace($root.Replace('\', '/'), '<WORKSPACE_ROOT>').Replace($wslRoot, '<WORKSPACE_ROOT>')
  return [pscustomobject]@{
    check = $Name
    exit_code = $exitCode
    status = if ($exitCode -eq 0) { 'PASSED' } else { 'FAILED' }
    duration_seconds = [math]::Round($sw.Elapsed.TotalSeconds, 3)
    output_tail = $tail
  }
}

$checks = [System.Collections.Generic.List[object]]::new()

# 1. Windows Python unit/API/regression suite
$checks.Add((Invoke-LoggedCheck -Name 'windows_python_unittest' -Action {
  $winIndexer = Join-Path $root 'build-mingw\native\indexer\verispec-indexer.exe'
  if (Test-Path -LiteralPath $winIndexer) {
    $env:VERISPEC_NATIVE_INDEXER = $winIndexer
    $env:VERISPEC_REQUIRE_NATIVE_TESTS = '1'
  }
  & $winPy -m unittest discover -s tests 2>&1
}))

# 2. OracleTrust 7-case + 50-scenario evaluation & CLI smoke checks
$checks.Add((Invoke-LoggedCheck -Name 'oracletrust_eval' -Action {
  & $winPy -m verispec bench-oracletrust
  if ($LASTEXITCODE -ne 0) { return }
  @'
import json
from verispec.oracletrust_eval import run_oracletrust_baseline_comparison
r = run_oracletrust_baseline_comparison()
print(json.dumps({"scenario_count": r["scenario_count"], "baselines": [{k: b[k] for k in ("baseline", "exact_accuracy", "exact_matches", "false_acceptance_rate")} for b in r["baselines"]]}))
'@ | & $winPy -
}))
$checks.Add((Invoke-LoggedCheck -Name 'cli_config_and_hardware' -Action {
  & $winPy -m verispec config | Out-Null
  if ($LASTEXITCODE -ne 0) { return }
  & $winPy -m verispec hardware | Out-Null
}))

# 3. Static security, leak, and palette hygiene checks
$checks.Add((Invoke-LoggedCheck -Name 'static_security_leak_and_palette_audit' -Action {
  @'
import json, pathlib, re, sys
src_py = sorted(pathlib.Path("src/verispec").glob("*.py"))
shell_true = [str(f) for f in src_py if "shell=True" in f.read_text(encoding="utf-8")]
assert not shell_true, f"Forbidden shell=True in: {shell_true}"
leaks = []
for p in sorted(pathlib.Path("benchmarks/tasks").glob("*.json")):
    obj = json.loads(p.read_text(encoding="utf-8"))
    if obj.get("split") == "held_out" and any(k in obj for k in ("reference_code", "fixed_cases", "buggy_variants")):
        leaks.append(p.name)
assert not leaks, f"Held-out leaks in: {leaks}"
ui_bad = []
for scan_root in ("frontend/src", "docs", "tests", "README.md"):
    root_path = pathlib.Path(scan_root)
    files = [root_path] if root_path.is_file() else list(root_path.rglob("*"))
    for f in files:
        if f.is_file() and f.suffix != ".pyc" and "__pycache__" not in f.parts:
            t = f.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"EchoTrace|btn-violet", t, re.IGNORECASE):
                ui_bad.append(str(f))
assert not ui_bad, f"Forbidden stale brand/class tokens in: {ui_bad}"
print(f"Verified {len(src_py)} Python modules, 0 leaks, 0 forbidden UI tokens.")
'@ | & $winPy -
}))

# 4. Frontend Vitest + TypeScript build + production npm audit + offline URL check
$checks.Add((Invoke-LoggedCheck -Name 'frontend_build_and_audit' -Action {
  Push-Location (Join-Path $root 'frontend')
  try {
    npm test
    if ($LASTEXITCODE -ne 0) { return }
    npm run build
    if ($LASTEXITCODE -ne 0) { return }
    npm audit --omit=dev
  } finally {
    Pop-Location
  }
}))
$checks.Add((Invoke-LoggedCheck -Name 'frontend_offline_bundle_check' -Action {
  @'
import pathlib, re
url_pat = re.compile(r"https?://[^\s\"'<>)]+")
bad = []
for f in pathlib.Path("frontend/dist").rglob("*"):
    if f.is_file() and f.suffix in {".html", ".js", ".css"}:
        for m in url_pat.finditer(f.read_text(encoding="utf-8", errors="ignore")):
            u = m.group(0)
            if not any(ok in u for ok in ("w3.org", "apache.org", "reactjs.org", "react.dev", "127.0.0.1", "localhost")):
                bad.append((f.name, u))
assert not bad, f"External URLs found: {bad}"
print("Verified 0 external CDN URLs in frontend/dist.")
'@ | & $winPy -
}))

# 5. Optional Linux / WSL2 full sandbox, CTest, and 40-task VeriBench validation
if ($IncludeWslChecks) {
  $pyPick = if ($WslPython) {
    "PY='$WslPython'"
  } else {
    'PY="${VERISPEC_PYTHON:-}"; if [ -z "$PY" ] && [ -x "$HOME/.venvs/verispec/bin/python" ]; then PY="$HOME/.venvs/verispec/bin/python"; elif [ -z "$PY" ] && [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; elif [ -z "$PY" ]; then PY="$(command -v python3)"; fi'
  }
  function Invoke-WslScript([string]$ScriptText) {
    $lf = $ScriptText.Replace("`r`n", "`n")
    $b64 = [Convert]::ToBase64String([System.Text.UTF8Encoding]::new($false).GetBytes($lf))
    & wsl --distribution Ubuntu --cd $root --exec bash -c "echo $b64 | base64 -d | bash -euo pipefail"
  }
  $checks.Add((Invoke-LoggedCheck -Name 'wsl_cmake_ctest_native' -Action {
    Invoke-WslScript "cmake -S . -B build/linux -DCMAKE_BUILD_TYPE=Release -DVERISPEC_BUILD_AST_LOCK=ON && cmake --build build/linux -j4 && ctest --test-dir build/linux --no-tests=error --output-on-failure`n"
  }))
  $checks.Add((Invoke-LoggedCheck -Name 'wsl_pytest_full_suite' -Action {
    Invoke-WslScript "$pyPick`nPYTHON_DOTENV_DISABLED=1 VERISPEC_REQUIRE_SANDBOX_TESTS=1 VERISPEC_REQUIRE_NATIVE_TESTS=1 VERISPEC_NATIVE_INDEXER=`"`$(pwd)/build/linux/native/indexer/verispec-indexer`" VERISPEC_AST_LOCK_BIN=`"`$(pwd)/build/linux/native/ast_lock/verispec-ast-lock`" `"`$PY`" -m pytest -q -rs tests`n"
  }))
  $checks.Add((Invoke-LoggedCheck -Name 'wsl_veribench_40_task_validation' -Action {
    Invoke-WslScript "$pyPick`nPYTHON_DOTENV_DISABLED=1 `"`$PY`" -m verispec.benchmark_validation`n"
  }))
}

$anyFailed = @($checks | Where-Object { $_.exit_code -ne 0 }).Count -gt 0
$overallStatus = if ($anyFailed) { 'FAILED' } elseif ($IncludeWslChecks) { 'PASSED' } else { 'HOST_PASSED_WSL_NOT_RUN' }

$winUnitOutput = ($checks | Where-Object { $_.check -eq 'windows_python_unittest' }).output_tail
$wslPytestOutput = ($checks | Where-Object { $_.check -eq 'wsl_pytest_full_suite' }).output_tail

function Save-AuditFile([string]$RelativePath, $Payload) {
  $json = $Payload | ConvertTo-Json -Depth 20
  [System.IO.File]::WriteAllText((Join-Path $root $RelativePath), $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

$meta = [pscustomobject]@{
  audit_timestamp = $AuditTimestamp
  git_commit = $gitSha
  git_dirty = $gitDirty
  source_hash = $sourceHash
  source_hash_scope = $hashScope
  file_count_hashed = $orderedMap.Count
  wsl_checks_executed = [bool]$IncludeWslChecks
}

Save-AuditFile 'audit\pass_1_functional.json' ([pscustomobject]@{
  pass = 1
  audit_name = 'functional_and_integration'
  status = $overallStatus
  metadata = $meta
  checks = @($checks | Where-Object { $_.check -in @('windows_python_unittest', 'oracletrust_eval', 'cli_config_and_hardware', 'wsl_pytest_full_suite', 'wsl_veribench_40_task_validation', 'wsl_cmake_ctest_native') })
})

Save-AuditFile 'audit\pass_2_security.json' ([pscustomobject]@{
  pass = 2
  audit_name = 'security_static_and_isolation'
  status = $overallStatus
  metadata = $meta
  checks = @($checks | Where-Object { $_.check -in @('static_security_leak_and_palette_audit', 'frontend_offline_bundle_check', 'wsl_pytest_full_suite') })
})

Save-AuditFile 'audit\pass_3_release.json' ([pscustomobject]@{
  pass = 3
  audit_name = 'release_build_and_packaging'
  status = $overallStatus
  metadata = $meta
  checks = @($checks)
})

Write-Output "Audit records updated cleanly ($overallStatus) at $AuditTimestamp (commit=$gitSha, dirty=$gitDirty, hashed_files=$($orderedMap.Count))."
if ($anyFailed) {
  exit 1
}
