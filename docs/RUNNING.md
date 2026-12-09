# Running VeriSpec & Reproducing Experiments

## 1. CLI Tools
```powershell
python -m verispec hardware        # Inspect CPU, RAM, Vulkan GPU, compilers, bwrap, Z3, GGUF fit
python -m verispec config          # Print validated YAML + env configuration
python -m verispec bench-oracletrust
python -m verispec proofcraft --requirement "Bounded" --property "x + 1 > x" --vars x
```

Inside WSL2 Ubuntu:
```bash
python -m verispec verify path/to/file.cpp
python -m verispec ast path/to/file.cpp
python -m verispec repograph .
```

## 2. Single-Workspace Web UI & Local API Server
1. Ensure local models sit in `./models/` (see [MODEL_SETUP.md](./MODEL_SETUP.md)).
2. Build the offline frontend if needed (`cd frontend && npm run build`).
3. Launch backend (Windows Vulkan inference + FastAPI static workspace):
```powershell
.\scripts\run-api.ps1
```
Or pure Linux WSL2 sandboxed mode:
```bash
wsl --distribution Ubuntu -- bash -lc './scripts/run-api-wsl.sh'
```
Open `http://127.0.0.1:8000` in your browser. Click **Load LLM** to start `llama-server` cleanly on loopback `127.0.0.1:8081`. Switch Dark/Light mode seamlessly via the sun/moon icon in the topbar.

## 3. Running Reproducible Benchmarks
- **Export VeriBench splits & hidden cases (`40 tasks`)**:
  `python scripts/run-veribench-experiments.py --export-only`
- **Controlled speculative vs ordinary decoding comparison**:
  `python scripts/benchmark_speculative.py`
- **Full VeriBench empirical experiment suite (`A–G`, 5 ablations, OracleTrust 50, StrataRoute)**:
  `python scripts/run-veribench-experiments.py --splits validation,held_out`
  Outputs CSV, JSON, and offline SVG charts to `artifacts/veribench/` and `benchmarks/results/`.
