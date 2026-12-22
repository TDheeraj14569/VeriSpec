#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
models_dir="$repo_root/models"
file_name="Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf"
destination="$models_dir/$file_name"
temp_part="$destination.part"
expected_hash="1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6"
revision="1f629da0c8bed16b9e50cee91c70693650e66c35"
uri="https://huggingface.co/bartowski/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/${revision}/${file_name}?download=true"

if [[ -f "$destination" ]]; then
  existing_hash="$(sha256sum "$destination" | awk '{print tolower($1)}')"
  if [[ "$existing_hash" != "$expected_hash" ]]; then
    echo "Existing model file hash differs from pinned artifact: $destination" >&2
    exit 1
  fi
  echo "Verified existing model file: $destination"
  exit 0
fi

mkdir -p "$models_dir"
rm -f "$temp_part"
cleanup() {
  rm -f "$temp_part"
}
trap cleanup EXIT

if command -v curl >/dev/null 2>&1; then
  curl -fL --retry 3 --output "$temp_part" "$uri"
elif command -v wget >/dev/null 2>&1; then
  wget -O "$temp_part" "$uri"
else
  echo "Neither curl nor wget is available to download the model." >&2
  exit 1
fi

actual_hash="$(sha256sum "$temp_part" | awk '{print tolower($1)}')"
if [[ "$actual_hash" != "$expected_hash" ]]; then
  echo "Downloaded model hash mismatch. Expected $expected_hash; got $actual_hash." >&2
  exit 1
fi

mv -f "$temp_part" "$destination"
trap - EXIT
echo "Downloaded and verified $destination"
