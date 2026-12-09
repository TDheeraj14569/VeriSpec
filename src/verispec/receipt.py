"""Structured ProofReceipt builder recording all required Section 13 verification evidence."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import platform
import shutil
from typing import Any
from uuid import uuid4

from .sandbox import find_cpp_compiler


def _check_status_label(raw: str | None) -> str:
    if not raw:
        return "NOT_RUN"
    upper = raw.upper()
    if upper in {"PASS", "STATIC_PASS", "COMPLETED", "REPAIRED", "VERIFIED_FOR_SPECIFIED_PROPERTY", "VERIFIED_FOR_PROPERTY"}:
        return "PASSED"
    if upper in {"COMPILE_ONLY"}:
        return "INCONCLUSIVE"
    if upper in {"TIMEOUT"}:
        return "TIMEOUT"
    if upper in {"UNSUPPORTED"}:
        return "UNSUPPORTED"
    if upper in {"INCONCLUSIVE", "BLOCKED", "NOT_RUN"}:
        return "INCONCLUSIVE" if upper == "INCONCLUSIVE" else "NOT_RUN" if upper == "NOT_RUN" else "INCONCLUSIVE"
    return "FAILED"


def build_proof_receipt(
    *,
    job_id: str,
    status: str,
    scope: str,
    specification_hash: str | None = None,
    model_status: dict[str, Any] | None = None,
    generation_metrics: dict[str, Any] | None = None,
    prompt_version: str = "verispec-gen-v2",
    initial_source: str | None = None,
    final_source: str | None = None,
    repair_history: dict[str, Any] | None = None,
    compile_and_run: dict[str, Any] | None = None,
    static_analysis: dict[str, Any] | None = None,
    ast_lock_result: dict[str, Any] | None = None,
    sanitizer_results: dict[str, Any] | None = None,
    test_results: dict[str, Any] | None = None,
    formal_properties: list[dict[str, Any]] | None = None,
    verification_plan: dict[str, Any] | None = None,
    executed_checks: list[str] | None = None,
    skipped_checks: list[str] | None = None,
    generation_attempts: list[dict[str, Any]] | None = None,
    known_limitations: list[str] | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    model_info = model_status or {}
    gen = generation_metrics or {}
    comp = compile_and_run or {}
    static = static_analysis or {}
    sans = sanitizer_results or {}
    tests = test_results or {}

    initial_hash = hashlib.sha256(initial_source.encode("utf-8")).hexdigest() if isinstance(initial_source, str) else None
    final_hash = hashlib.sha256(final_source.encode("utf-8")).hexdigest() if isinstance(final_source, str) else None

    timeouts: list[str] = []
    if comp.get("status") == "TIMEOUT":
        timeouts.append("compile_and_run")
    if static.get("status") == "TIMEOUT":
        timeouts.append("static_analysis")
    for s_name, s_res in sans.items():
        if isinstance(s_res, dict) and s_res.get("status") == "TIMEOUT":
            timeouts.append(f"sanitizer_{s_name}")

    exec_time = 0.0
    peak_mem: int | None = None
    for block in (comp, static, *sans.values()):
        if isinstance(block, dict):
            if isinstance(block.get("elapsed_seconds"), (int, float)):
                exec_time += float(block["elapsed_seconds"])
            rm = block.get("resource_measurements") or {}
            if isinstance(rm.get("peak_process_tree_rss_bytes"), int):
                peak_mem = max(peak_mem or 0, int(rm["peak_process_tree_rss_bytes"]))

    compiler_ver = comp.get("compiler") or static.get("compiler") or find_cpp_compiler()
    compiler_flags = comp.get("compile_flags") or static.get("compile_flags") or []
    warnings_and_errors = "\n".join(
        part for part in (comp.get("stderr", ""), static.get("stderr", "")) if part
    )[:20_000]

    fuzz_res = tests.get("fuzz") if isinstance(tests.get("fuzz"), dict) else None
    mut_res = tests.get("mutation") if isinstance(tests.get("mutation"), dict) else None

    receipt: dict[str, Any] = {
        "receipt_id": str(uuid4()),
        "request_id": job_id,
        "task_id": job_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "scope": scope,
        "specification_hash": specification_hash,
        "model_identity": model_info.get("model_identity") or gen.get("model_identity") or gen.get("model"),
        "model_version": model_info.get("model_sha256") or gen.get("model_sha256"),
        "model_sha256": model_info.get("model_sha256") or gen.get("model_sha256"),
        "model_configuration": {
            key: model_info.get(key)
            for key in ("runtime", "context_size", "threads", "gpu_layers", "parallel_slots",
                        "batch_size", "default_temperature", "speculative_enabled")
        },
        "prompt_version": prompt_version,
        "generation_attempts": generation_attempts or gen.get("schema_attempts") or [],
        "generation_metrics": {
            key: gen.get(key)
            for key in ("elapsed_seconds", "time_to_first_token_seconds", "prompt_tokens",
                        "generated_tokens", "tokens_per_second", "temperature", "speculative_decoding",
                        "context_estimate", "request_id", "streaming", "model_identity", "model_sha256")
        },
        "token_count": {
            "prompt_tokens": gen.get("prompt_tokens"),
            "generated_tokens": gen.get("generated_tokens"),
        },
        "inference_latency": {
            "time_to_first_token_seconds": gen.get("time_to_first_token_seconds"),
            "total_elapsed_seconds": gen.get("elapsed_seconds"),
            "tokens_per_second": gen.get("tokens_per_second"),
        },
        "initial_code_hash": initial_hash,
        "final_code_hash": final_hash,
        "repair_history": repair_history,
        "compiler_version": compiler_ver,
        "compiler_flags": compiler_flags,
        "compilation_status": _check_status_label(comp.get("status")),
        "warnings_and_errors": warnings_and_errors,
        "compile_and_run": comp or None,
        "ast_lock_result": ast_lock_result,
        "static_analysis_results": static or None,
        "sanitizer_results": sans,
        "test_results": tests,
        "test_provenance": (
            tests.get("unit", {}).get("test_provenance")
            if isinstance(tests.get("unit"), dict)
            else "No independent unit test suite supplied; process exit alone does not establish contract correctness."
        ),
        "fuzzing_duration": fuzz_res.get("duration_seconds") if fuzz_res else None,
        "fuzzing_seed_corpus_sha256": fuzz_res.get("seed_corpus_sha256") if fuzz_res else None,
        "mutation_statistics": (
            {
                "total_generated": mut_res.get("total_generated"),
                "killed": mut_res.get("killed"),
                "survived": mut_res.get("survived"),
                "invalid": mut_res.get("invalid"),
                "suspected_equivalent": mut_res.get("suspected_equivalent"),
                "mutation_score": mut_res.get("mutation_score"),
            }
            if mut_res else None
        ),
        "formal_properties_checked": formal_properties or [],
        "verification_plan": verification_plan,
        "executed_checks": executed_checks or [],
        "skipped_checks": skipped_checks or [],
        "timeouts": timeouts,
        "execution_time": round(exec_time, 6),
        "peak_memory_bytes": peak_mem,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "compiler": compiler_ver,
            "bubblewrap": shutil.which("bwrap"),
        },
        "known_limitations": known_limitations or [
            "Zero observed defects in bounded checks is not proof of universal correctness."
        ],
    }
    if reason:
        receipt["reason"] = reason
    return receipt
