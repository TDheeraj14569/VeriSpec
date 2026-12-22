$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$modelsDir = Join-Path $repoRoot 'models'
$fileName = 'Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf'
$destination = Join-Path $modelsDir $fileName
$tempPart = "$destination.part"
$expectedHash = '1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6'
$revision = '1f629da0c8bed16b9e50cee91c70693650e66c35'
$uri = "https://huggingface.co/bartowski/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/$revision/$fileName?download=true"

if (Test-Path -LiteralPath $destination) {
  $existingHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($existingHash -ne $expectedHash) { throw "Existing model file hash differs from the pinned artifact: $destination" }
  Write-Output "Verified existing model file: $destination"
  exit 0
}
New-Item -ItemType Directory -Force -Path $modelsDir | Out-Null
Remove-Item -LiteralPath $tempPart -Force -ErrorAction SilentlyContinue
try {
  Invoke-WebRequest -Uri $uri -OutFile $tempPart
  $actualHash = (Get-FileHash -LiteralPath $tempPart -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualHash -ne $expectedHash) {
    throw "Downloaded model hash mismatch. Expected $expectedHash; got $actualHash."
  }
  Move-Item -LiteralPath $tempPart -Destination $destination -Force
} catch {
  Remove-Item -LiteralPath $tempPart -Force -ErrorAction SilentlyContinue
  throw
}
Write-Output "Downloaded and verified $destination"
