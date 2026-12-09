# Local Model Setup & Speculative Decoding Measurement (`llama.cpp`)

VeriSpec uses `llama.cpp` (`llama-server`) directly over loopback (`127.0.0.1`) with zero dependency on Ollama or external cloud APIs.

## 1. Verified Local Models (Apache-2.0)

Place GGUF files in `./models/` (excluded from Git via `.gitignore`):

1. **Primary Coding Model**:
   - File: `models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`
   - Disk size: `4,683,074,336` bytes (~4.36 GiB)
   - SHA-256: `1664fccab734674a50763490a8c6931b70e3f2f8ec10031b54806d30e5f956b6`
   - License: `apache-2.0` (`https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct/blob/main/LICENSE`)
   - Trained context length: `32768`; GGUF `v3`, `qwen2` architecture, tokenizer `gpt2 / qwen2`.

2. **Optional Experimental Draft Model**:
   - File: `models/Qwen2.5-Coder-0.5B-Instruct-Q4_K_M.gguf`
   - Disk size: `397,808,288` bytes (~379.3 MiB)
   - SHA-256: `0128e77564e43d40682f82d7ebe8a9abdf0c24c8f55fa85629f8cc156b1b6560`
   - License: `apache-2.0`
   - Tokenizer compatibility: verified (`gpt2` / `qwen2` matches target model exactly via `src/verispec/gguf_meta.py`).

## 2. Startup Validation & Memory Budgeting

Before starting `llama-server`, `LlamaCppAdapter.load_model()` (`src/verispec/inference.py`) verifies:
1. GGUF magic header (`GGUF`), format version (`2` or `3`), architecture, and tokenizer metadata (`gguf_meta.inspect_gguf_file`).
2. Configured context window (`VERISPEC_MODEL_CONTEXT`, default `8192`) does not exceed `trained_context_length` (`32768`).
3. Optional SHA-256 pin (`VERISPEC_MODEL_SHA256`) matches exactly on disk.
4. Available host system RAM via `psutil.virtual_memory().available` is sufficient for KV cache + runtime buffers (GGUF file size on disk is strictly smaller than full runtime RAM footprint!). Never assumes 4 GB APU reported adapter RAM is dedicated VRAM.

## 3. CPU Baseline & Vulkan Hardware Acceleration

- **CPU-only baseline** (`gpu_layers=0`, `threads=6`): runs anywhere on Ryzen 7 8840HS (`~3.5–4.4 tok/s`).
- **Windows Vulkan offload** (`gpu_layers=99` on AMD Radeon 780M Graphics, `14228 MiB` unified pool): measured `10.5–11.9 tok/s` cleanly.
- Run `python -m verispec hardware` to inspect detected CPU ISA flags (AVX2 / AVX-512), Vulkan devices, compiler paths, and model fit dynamically.

## 4. Controlled Speculative Decoding Evaluation (`scripts/benchmark_speculative.py`)

Measured side-by-side on `AMD Ryzen 7 8840HS w/ Radeon 780M` (`context_size=2048`, `gpu_layers=99`, `max_tokens=256`, `temperature=0.0`, 3 canonical C++17 coding prompts, saved in `artifacts/veribench/speculative_benchmark.json`):

| Mode | Load Time | Peak Host RSS | Mean Speed (tok/s) | Median Speed (tok/s) | Total Gen Time |
|---|---:|---:|---:|---:|---:|
| **Ordinary** (`7B Q4_K_M`) | `8.50s` | `3.28 GiB` | `11.9369` | `11.9411` | `64.34s` |
| **Speculative** (`7B` + `0.5B` draft) | `11.51s` | `3.49 GiB` | `12.5035` | `12.5899` | `61.48s` |

- Measured throughput speedup ratio: **`1.0475x`** (< 5% gain, at the cost of +224 MiB RAM and +3.0s model load overhead).
- Policy outcome: **Speculative decoding remains disabled by default** (`speculative_decoding.enabled: false` in `config/model.yaml`), consistent with VeriSpec's engineering discipline against marginal or unverified speedups.
