$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$buildDir = Join-Path $repoRoot 'build-mingw'

$cmakeCommand = Get-Command cmake -ErrorAction SilentlyContinue
$cmakeExe = if ($cmakeCommand) { $cmakeCommand.Source } else { $null }
if (-not $cmakeExe) {
  $candidate = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Kitware.CMake*\*\bin\cmake.exe" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if ($candidate) { $cmakeExe = $candidate.FullName }
}
if (-not $cmakeExe) { throw 'CMake was not found on PATH or in the WinGet package directory.' }

$compilerCommand = Get-Command g++ -ErrorAction SilentlyContinue
$compilerExe = if ($compilerCommand) { $compilerCommand.Source } else { 'C:\mingw64\bin\g++.exe' }
$makeCommand = Get-Command mingw32-make -ErrorAction SilentlyContinue
$makeExe = if ($makeCommand) { $makeCommand.Source } else { 'C:\mingw64\bin\mingw32-make.exe' }
if (-not (Test-Path -LiteralPath $compilerExe)) { throw "C++ compiler was not found: $compilerExe" }
if (-not (Test-Path -LiteralPath $makeExe)) { throw "MinGW make was not found: $makeExe" }

& $cmakeExe -S $repoRoot -B $buildDir -G 'MinGW Makefiles' `
  "-DCMAKE_CXX_COMPILER:FILEPATH=$compilerExe" "-DCMAKE_MAKE_PROGRAM:FILEPATH=$makeExe"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmakeExe --build $buildDir --parallel 4
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& (Join-Path (Split-Path $cmakeExe) 'ctest.exe') --test-dir $buildDir --output-on-failure
exit $LASTEXITCODE
