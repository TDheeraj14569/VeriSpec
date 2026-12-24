"""Run complete VeriBench empirical evaluation (A-G baselines, 5 ablations, OracleTrust 50, StrataRoute) with real local Qwen + WSL2 sandbox."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from verispec.inference import LlamaCppAdapter
from verispec.veribench_experiments import export_benchmarks_directory, run_veribench_experiment_suite


def main() -> int:
    parser = argparse.ArgumentParser(description="Execute VeriBench real-model and sandbox evaluation suite.")
    parser.add_argument("--splits", default="validation,held_out", help="Comma-separated splits (development,validation,held_out)")
    parser.add_argument("--max-tasks", type=int, default=None)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--export-only", action="store_true")
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow running VeriBench on a dirty git working tree (marked git_dirty=true in report).",
    )
    args = parser.parse_args()

    splits = tuple(s.strip() for s in args.splits.split(",") if s.strip())
    valid_splits = {"development", "validation", "held_out"}
    if not splits or any(s not in valid_splits for s in splits):
        parser.error(f"--splits must be a non-empty comma-separated subset of {sorted(valid_splits)}; got {args.splits!r}.")
    if args.max_tasks is not None and args.max_tasks < 1:
        parser.error(f"--max-tasks must be >= 1; got {args.max_tasks}.")
    load_dotenv(dotenv_path=PROJECT_ROOT / ".env", override=False)
    if args.export_only:
        print(json.dumps(export_benchmarks_directory(), indent=2))
        return 0

    model_path = Path(os.getenv("VERISPEC_MODEL_PATH", "./models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf"))
    if not model_path.is_absolute():
        model_path = (PROJECT_ROOT / model_path).resolve()
    server_path = os.getenv("VERISPEC_LLAMA_SERVER", "")
    adapter = LlamaCppAdapter(
        model_path=str(model_path),
        server_path=server_path,
        context_size=min(int(os.getenv("VERISPEC_MODEL_CONTEXT", "4096")), 4096),
        threads=int(os.getenv("VERISPEC_MODEL_THREADS", "8")),
        gpu_layers=int(os.getenv("VERISPEC_MODEL_GPU_LAYERS", "0")),
        port=int(os.getenv("VERISPEC_MODEL_PORT", "18085")),
        default_temperature=0.0,
    )
    adapter.load_model()
    try:
        report = run_veribench_experiment_suite(
            adapter,
            splits=splits,
            max_tasks=args.max_tasks,
            seed=args.seed,
            allow_dirty=args.allow_dirty,
        )
        print(json.dumps({
            "task_count": report["task_count"],
            "splits": report["splits"],
            "git_commit": report.get("git_commit"),
            "git_dirty": report.get("git_dirty"),
            "source_hash": report.get("source_hash"),
            "configurations": report["configurations"],
            "oracletrust_baselines": report["oracletrust_evaluation"]["baselines"],
            "strataroute_strategies": [
                {
                    k: row.get(k)
                    for k in ("strategy", "defects_detected", "detection_rate", "actual_wall_seconds", "estimated_total_seconds")
                }
                for row in report["strataroute_evaluation"]["strategies"]
            ],
        }, indent=2))
    finally:
        adapter.unload_model()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
