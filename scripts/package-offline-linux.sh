#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
wheelhouse="${1:-${VERISPEC_WHEELHOUSE:-}}"
model_path="${VERISPEC_MODEL_PATH:-$repo_root/models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf}"
llama_server="${VERISPEC_LLAMA_SERVER:-$(command -v llama-server || true)}"
output_root="${2:-${VERISPEC_RELEASE_OUTPUT:-$repo_root/artifacts/release}}"
release_name="verispec-offline-linux-v1"
release_dir="$output_root/$release_name"
archive="$output_root/$release_name.tar.gz"
model_sha_expected="1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6"

if [[ -z "$wheelhouse" || ! -d "$wheelhouse" ]]; then
  echo "Usage: $0 /path/to/staged-linux-wheelhouse [output-directory]" >&2
  exit 2
fi
if [[ ! -s "$model_path" ]]; then
  echo "Pinned model file not found: $model_path" >&2
  exit 2
fi
model_sha_actual="$(sha256sum "$model_path" | awk '{print $1}')"
if [[ "$model_sha_actual" != "$model_sha_expected" ]]; then
  echo "Model SHA-256 mismatch: expected $model_sha_expected, got $model_sha_actual" >&2
  exit 2
fi
if [[ -z "$llama_server" || ! -x "$llama_server" ]]; then
  echo "Set VERISPEC_LLAMA_SERVER to an executable Linux llama-server." >&2
  exit 2
fi
if [[ ! -f "$repo_root/frontend/dist/index.html" ]]; then
  echo "Build frontend/dist before packaging (run npm run build in frontend/)." >&2
  exit 2
fi
if [[ ! -f "$repo_root/licenses/Qwen-Apache-2.0.txt" ]]; then
  echo "Model license text is missing from licenses/Qwen-Apache-2.0.txt." >&2
  exit 2
fi
if [[ -e "$release_dir" || -e "$archive" || -e "$archive.sha256" ]]; then
  echo "Release output already exists; choose a fresh output directory to preserve existing artifacts." >&2
  exit 2
fi
mkdir -p "$output_root"
stage="$(mktemp -d "$output_root/.verispec-stage.XXXXXX")"
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT

mkdir -p "$stage/frontend" "$stage/wheelhouse" "$stage/models" "$stage/runtime" "$stage/licenses" "$stage/artifacts/veribench"
cp -a "$repo_root/src" "$repo_root/native" "$repo_root/tests" "$repo_root/scripts" "$stage/"
cp -a "$repo_root/config" "$repo_root/benchmarks" "$repo_root/third_party" "$stage/"
cp -a "$repo_root/frontend/dist" "$stage/frontend/"
cp -a "$repo_root/docs" "$stage/"
cp -a "$repo_root/CMakeLists.txt" "$repo_root/CMakePresets.json" "$repo_root/LICENSE" \
  "$repo_root/README.md" "$repo_root/pyproject.toml" "$repo_root/requirements.lock" \
  "$repo_root/.env.example" "$stage/"
if [[ -d "$repo_root/artifacts/veribench" ]]; then
  cp -a "$repo_root/artifacts/veribench"/. "$stage/artifacts/veribench/"
fi
cp -a "$wheelhouse"/. "$stage/wheelhouse/"
cp -L "$model_path" "$stage/models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf"
cp -L "$llama_server" "$stage/runtime/llama-server"
chmod 755 "$stage/runtime/llama-server"
cp "$repo_root/licenses/Qwen-Apache-2.0.txt" "$stage/licenses/"
if [[ -f "$repo_root/licenses/rapidcheck-copyright.txt" ]]; then
  cp "$repo_root/licenses/rapidcheck-copyright.txt" "$stage/licenses/"
fi
find "$stage" -type d \( -name __pycache__ -o -name '*.egg-info' -o -name .pytest_cache \) -prune -exec rm -rf {} +
if [[ -f /usr/share/doc/llama.cpp/copyright ]]; then
  cp /usr/share/doc/llama.cpp/copyright "$stage/licenses/llama.cpp-copyright.txt"
elif [[ -f /usr/share/doc/llama.cpp-tools/copyright ]]; then
  cp /usr/share/doc/llama.cpp-tools/copyright "$stage/licenses/llama.cpp-copyright.txt"
else
  echo "llama.cpp copyright notice is unavailable; refusing to package the runtime." >&2
  exit 2
fi

cat > "$stage/OFFLINE-BUNDLE.md" <<'EOF'
# VeriSpec offline Linux bundle

This application bundle contains the VeriSpec source, built React UI, locked Python wheels, local llama.cpp server, and the SHA-256-pinned Qwen2.5-Coder GGUF model. The bundle itself needs no network for installation, operation, inference, or the Linux acceptance suite.

Validated target: x86_64 Ubuntu 26.04 LTS, including Ubuntu on WSL2. The host OS must already provide Python 3.11+, bubblewrap, systemd user scopes, CMake, and a C++17 compiler. These system packages and the WSL/Ubuntu image are platform prerequisites and are not installed by this application bundle. Run as a non-root user. The model load needs about 8 GiB of available RAM; the tested WSL limit was 9.6 GiB.

1. Extract the archive and enter the `verispec-offline-linux-v1` directory.
2. Run `./scripts/install-offline-linux.sh`.
3. Run `./scripts/verify-offline-linux.sh` for the full Linux test suite and corpus checks.
4. Run `./scripts/run-offline-linux.sh`, open `http://127.0.0.1:8000`, and use **Load model**.

`SHA256SUMS` covers every bundled file other than itself. It detects accidental corruption; it is not a digital signature or publisher identity proof. Third-party Python package license metadata remains inside each wheel. See `docs/DEPENDENCIES.md`, `licenses/`, and the bundled model/runtime notices before redistribution.
EOF

cat > "$stage/BUNDLE-INFO.txt" <<EOF
VeriSpec offline application bundle v1
Target: x86_64 Ubuntu 26.04 LTS (native Linux or WSL2)
Model: Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf
Model SHA-256: $model_sha_actual
Model size bytes: $(stat -c '%s' "$model_path")
Runtime: bundled Linux llama-server ($("$llama_server" --version 2>&1 | head -n 1 || true))
Python lock: requirements.lock
Python wheel files: $(find "$wheelhouse" -maxdepth 1 -type f | wc -l)
Frontend: production Vite build, served by the VeriSpec API on port 8000
Host prerequisites: Python >=3.11, bubblewrap, systemd-run --user, CMake, C++17 compiler
EOF

if ldd "$stage/runtime/llama-server" 2>&1 | grep -q 'not found'; then
  echo "Bundled llama-server has unresolved shared-library dependencies." >&2
  exit 2
fi
(
  cd "$stage"
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
  sha256sum --check SHA256SUMS >/dev/null
)
mv "$stage" "$release_dir"
stage=""
trap - EXIT

mkdir -p "$output_root"
tar -C "$output_root" --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 --numeric-owner -cf - "$release_name" \
  | gzip -n -1 > "$archive"
sha256sum "$archive" > "$archive.sha256"
echo "Created application bundle: $release_dir"
echo "Created offline archive: $archive"
echo "Archive checksum: $archive.sha256"
