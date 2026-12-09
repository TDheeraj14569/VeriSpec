"""Controlled ordinary vs speculative decoding benchmark for StrataRoute on local llama.cpp."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import statistics
import sys
import time
from typing import Any

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from verispec.gguf_meta import inspect_gguf_file
from verispec.inference import LlamaCppAdapter, ModelUnavailable


PROMPTS = [
    {
        "id": "SPEC-BM-CLAMP",
        "prompt": (
            "Write a clean C++17 function `int clamp_int(int value, int low, int high)` that returns "
            "`low` if `value < low`, `high` if `value > high`, and `value` otherwise. Return only valid C++17 code."
        ),
    },
    {
        "id": "SPEC-BM-LOWERBOUND",
        "prompt": (
            "Write a clean C++17 function `int first_ge(const std::vector<int>& arr, int target)` returning the "
            "lowest 0-based index `i` with `arr[i] >= target`, or `-1` if no such index exists. Include required headers."
        ),
    },
    {
        "id": "SPEC-BM-GCD",
        "prompt": (
            "Write a clean C++17 function `long long gcd_ll(long long a, long long b)` computing the non-negative "
            "greatest common divisor cleanly without signed overflow on normal inputs. Include required headers."
        ),
    },
]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run_mode(
    *,
    mode_name: str,
    model_path: str,
    server_path: str,
    draft_model_path: str,
    speculative_enabled: bool,
    gpu_layers: int,
    context_size: int,
    port: int,
) -> dict[str, Any]:
    adapter = LlamaCppAdapter(
        model_path=model_path,
        server_path=server_path,
        draft_model_path=draft_model_path,
        speculative_enabled=speculative_enabled,
        gpu_layers=gpu_layers,
        context_size=context_size,
        port=port,
        default_temperature=0.0,
    )
    started = time.perf_counter()
    try:
        loaded = adapter.load_model()
        runs = []
        tps_values = []
        elapsed_values = []
        for idx, item in enumerate(PROMPTS):
            out = adapter.generate(
                item["prompt"],
                max_tokens=256,
                temperature=0.0,
                seed=42 + idx,
                timeout_seconds=180,
                request_id=f"{mode_name}-{item['id']}",
            )
            runs.append({
                "prompt_id": item["id"],
                "prompt_tokens": out.get("prompt_tokens"),
                "generated_tokens": out.get("generated_tokens"),
                "elapsed_seconds": out.get("elapsed_seconds"),
                "time_to_first_token_seconds": out.get("time_to_first_token_seconds"),
                "tokens_per_second": out.get("tokens_per_second"),
            })
            if isinstance(out.get("tokens_per_second"), (int, float)):
                tps_values.append(float(out["tokens_per_second"]))
            if isinstance(out.get("elapsed_seconds"), (int, float)):
                elapsed_values.append(float(out["elapsed_seconds"]))
        final_status = adapter.status()
        return {
            "status": "COMPLETED",
            "mode": mode_name,
            "speculative_enabled": speculative_enabled,
            "load_seconds": loaded.get("load_seconds"),
            "peak_rss_bytes": final_status.get("peak_rss_bytes"),
            "mean_tokens_per_second": round(statistics.mean(tps_values), 4) if tps_values else None,
            "median_tokens_per_second": round(statistics.median(tps_values), 4) if tps_values else None,
            "total_generation_seconds": round(sum(elapsed_values), 4),
            "runs": runs,
            "wall_seconds": round(time.perf_counter() - started, 4),
        }
    except ModelUnavailable as exc:
        return {
            "status": "BLOCKED",
            "mode": mode_name,
            "speculative_enabled": speculative_enabled,
            "reason": str(exc),
        }
    finally:
        adapter.unload_model()


def main() -> int:
    load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)
    model_path = Path(os.getenv("VERISPEC_MODEL_PATH", "./models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf"))
    if not model_path.is_absolute():
        model_path = (PROJECT_ROOT / model_path).resolve()
    draft_path = Path(os.getenv("VERISPEC_DRAFT_MODEL_PATH", "./models/Qwen2.5-Coder-0.5B-Instruct-Q4_K_M.gguf"))
    if not draft_path.is_absolute():
        draft_path = (PROJECT_ROOT / draft_path).resolve()
    server_path = Path(os.getenv("VERISPEC_LLAMA_SERVER", ""))
    gpu_layers = int(os.getenv("VERISPEC_MODEL_GPU_LAYERS", "0"))
    context_size = min(int(os.getenv("VERISPEC_MODEL_CONTEXT", "2048")), 2048)

    target_gguf = inspect_gguf_file(model_path)
    draft_gguf = inspect_gguf_file(draft_path)
    report: dict[str, Any] = {
        "benchmark": "VeriSpec StrataRoute Speculative vs Ordinary Decoding",
        "target_model": {
            "path": str(model_path.name),
            "size_bytes": model_path.stat().st_size if model_path.is_file() else None,
            "sha256": _sha256(model_path) if model_path.is_file() else None,
            "gguf": target_gguf,
        },
        "draft_model": {
            "path": str(draft_path.name),
            "size_bytes": draft_path.stat().st_size if draft_path.is_file() else None,
            "sha256": _sha256(draft_path) if draft_path.is_file() else None,
            "gguf": draft_gguf,
        },
        "tokenizer_compatible": (
            target_gguf.get("tokenizer_model") == draft_gguf.get("tokenizer_model")
            and target_gguf.get("tokenizer_pre") == draft_gguf.get("tokenizer_pre")
        ),
        "context_size": context_size,
        "gpu_layers": gpu_layers,
    }

    ordinary = _run_mode(
        mode_name="ordinary",
        model_path=str(model_path),
        server_path=str(server_path),
        draft_model_path="",
        speculative_enabled=False,
        gpu_layers=gpu_layers,
        context_size=context_size,
        port=18081,
    )
    speculative = _run_mode(
        mode_name="speculative",
        model_path=str(model_path),
        server_path=str(server_path),
        draft_model_path=str(draft_path),
        speculative_enabled=True,
        gpu_layers=gpu_layers,
        context_size=context_size,
        port=18082,
    )
    report["ordinary"] = ordinary
    report["speculative"] = speculative

    ord_tps = ordinary.get("mean_tokens_per_second")
    spec_tps = speculative.get("mean_tokens_per_second")
    if isinstance(ord_tps, (int, float)) and isinstance(spec_tps, (int, float)) and ord_tps > 0:
        speedup = round(spec_tps / ord_tps, 4)
        report["speedup_ratio"] = speedup
        report["recommend_enable_by_default"] = speedup > 1.05
        report["conclusion"] = (
            f"Speculative decoding achieved {speedup}x mean tok/s ({spec_tps} vs {ord_tps} tok/s); "
            + ("measurable speedup observed." if speedup > 1.05 else "not faster than ordinary decoding on this hardware; keep disabled by default.")
        )
    else:
        report["speedup_ratio"] = None
        report["recommend_enable_by_default"] = False
        report["conclusion"] = "One or both decoding runs were blocked or failed; keep speculative decoding disabled by default."

    out_dir = PROJECT_ROOT / "artifacts" / "veribench"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "speculative_benchmark.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
