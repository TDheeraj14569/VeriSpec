# Hardware Compatibility & Memory Budget Report

## Reference Target Hardware Verified
- **Host OS**: Windows 11 (`AMD64`) + Ubuntu 26.04.1 LTS on WSL2
- **CPU**: AMD Ryzen 7 8840HS w/ Radeon 780M Graphics (8 physical / 16 logical cores; dynamically detected AVX2 and AVX-512 support — never assumed)
- **System RAM**: ~19.79 GiB OS-reported (`~24 GB` physical nominal minus iGPU UMA carveout)
- **Integrated Graphics**: AMD Radeon 780M Graphics (`14,228 MiB` unified Vulkan heap reported by `llama-server`; 4 GiB OS AdapterRAM does **not** represent dedicated VRAM)
- **Local Storage**: 1 TB NVMe SSD (`~767 GB` free)

## Empirical Model Memory & Speed Profiles
Never equate GGUF file size on disk with full runtime RAM: KV cache, compute buffers, and runtime allocations increase footprint significantly.
- **CPU-Only Baseline** (`VERISPEC_MODEL_GPU_LAYERS=0`): `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf` (`4.36 GiB` disk) requires ~`6.4 GiB` standalone model + KV RAM (and ~`8 GiB` total free RAM headroom including backend + verification orchestration; tested WSL2 ceiling `9.6 GiB` yielded ~`3.5–4.4 tok/s`).
- **Windows Vulkan APU Offload** (`VERISPEC_MODEL_GPU_LAYERS=99`): Measured ~`3.28 GiB` host Working Set RSS (`10.5–13.5 tok/s`, prompt eval `~200 tok/s`).
- **Concurrency Cap**: VeriSpec enforces `max_parallel_verification=1` (`VERISPEC_MAX_VERIFICATION_JOBS`), `min_available_memory_bytes=1.5 GB`, single-model loading (`ModelConfig.parallel_slots=1`), and excludes `llama-server` PID trees when computing sandboxed verification RSS so compiler peak RAM isn't double-counted.

## Hardware Detection CLI
Run `python -m verispec hardware` (or `GET /api/v1/system-info`) to inspect dynamic CPU ISA flags, host RAM, disk space, Vulkan/llama-server devices, compiler/bwrap/Z3 paths, GGUF v2/v3 metadata, and CPU RAM fit before loading models.
