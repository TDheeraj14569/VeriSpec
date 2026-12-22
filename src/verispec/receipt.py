"""ProofReceipt verification report builder with honest status labels, compiler metadata, stage timings, and integrity digest."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .sandbox import find_cpp_compiler


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _check_status_label(raw: str | None) -> str:
    mapping = {
        "PASS": "PASSED",
        "PASSED": "PASSED",
        "STATIC_PASS": "PASSED",
        "VERIFIED_FOR_SPECIFIED_PROPERTY": "PASSED",
        "COMPLETED": "COMPLETED",
        "PARTIAL": "PARTIAL",
        "REDUCED": "REDUCED",
        "NO_REDUCTION": "NO_REDUCTION",
        "NOT_NEEDED": "NOT_RUN",
        "REPAIRED": "PASSED",
        "BASELINE_NOT_PASSING": "FAILED",
        "FAIL": "FAILED",
        "FAILED": "FAILED",
        "FAILED_RUNTIME": "FAILED",
        "COMPILE_FAILED": "FAILED",
        "RUN_FAILED": "FAILED",
        "STATIC_FAIL": "FAILED",
        "CRASH_FOUND": "FAILED",
        "COUNTEREXAMPLE_FOUND": "FAILED",
        "SANITIZER_FINDING": "FAILED",
        "SIGNATURE_MISMATCH": "FAILED",
        "PARSE_FAILED": "FAILED",
        "TIMEOUT": "TIMEOUT",
        "NOT_RUN": "NOT_RUN",
        "SKIPPED": "NOT_RUN",
        "UNSUPPORTED": "UNSUPPORTED",
        "BLOCKED": "INCONCLUSIVE",
        "UNKNOWN": "INCONCLUSIVE",
        "INVALID_SPECIFICATION": "INCONCLUSIVE",
        "INCONCLUSIVE": "INCONCLUSIVE",
        "COMPILE_ONLY": "INCONCLUSIVE",
        "WEAK_ORACLE": "WEAK_ORACLE",
    }
    return mapping.get((raw or "").upper(), "INCONCLUSIVE")


_COMPILER_VERSION_CACHE: dict[str, str] = {}


def _inspect_compiler_version(compiler_bin: str | None) -> str | None:
    if not compiler_bin:
        return None
    try:
        st = Path(compiler_bin).stat()
        cache_key = f"{compiler_bin}:{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        cache_key = compiler_bin
    if cache_key in _COMPILER_VERSION_CACHE:
        return _COMPILER_VERSION_CACHE[cache_key]
    try:
        completed = subprocess.run(
            [compiler_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=3.0,
            shell=False,
            check=False,
        )
        text = (completed.stdout or completed.stderr or "").strip()
        ver = text.splitlines()[0].strip() if text else compiler_bin
    except (OSError, subprocess.TimeoutExpired):
        ver = compiler_bin
    if len(_COMPILER_VERSION_CACHE) > 32:
        _COMPILER_VERSION_CACHE.clear()
    _COMPILER_VERSION_CACHE[cache_key] = ver
    return ver


def _safe_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        fval = float(value)
        return round(fval, 6) if math.isfinite(fval) else None
    return None


def _sanitize_json_numbers(obj: Any) -> Any:
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: _sanitize_json_numbers(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_json_numbers(v) for v in obj]
    return obj


def _collect_warnings_and_errors(
    comp: dict[str, Any],
    static: dict[str, Any],
    ast_lock: dict[str, Any],
    sanitizers: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    errors: list[str] = []
    for line in (static.get("warnings") or []):
        warnings.append(str(line))
    if isinstance(comp.get("stderr"), str) and comp["stderr"].strip():
        for line in comp["stderr"].splitlines():
            if "warning:" in line.lower():
                warnings.append(line.strip())
            elif "error:" in line.lower() or comp.get("status") in {"COMPILE_FAILED", "RUN_FAILED"}:
                errors.append(line.strip())
    if ast_lock.get("status") in {"SIGNATURE_MISMATCH", "PARSE_FAILED"} and ast_lock.get("diagnostics"):
        errors.append(str(ast_lock["diagnostics"])[:400])
    for name, san in sanitizers.items():
        if san.get("status") in {"SANITIZER_FINDING", "FAILED", "RUN_FAILED", "COMPILE_FAILED"}:
            errors.append(f"{name}: {san.get('reason') or san.get('stderr', '')[:300]}")
    return warnings[:30], errors[:30]


def _collect_timeouts(
    comp: dict[str, Any],
    static: dict[str, Any],
    ast_lock: dict[str, Any],
    sanitizers: dict[str, dict[str, Any]],
    tests: dict[str, Any],
    repair: dict[str, Any],
    formal: list[dict[str, Any]],
) -> list[str]:
    timeouts: list[str] = []
    if comp.get("status") == "TIMEOUT":
        timeouts.append("compile_and_run")
    if static.get("status") == "TIMEOUT":
        timeouts.append("static_analysis")
    if ast_lock.get("status") == "TIMEOUT":
        timeouts.append("ast_lock")
    for k, v in sanitizers.items():
        if isinstance(v, dict) and v.get("status") == "TIMEOUT":
            timeouts.append(f"sanitizer:{k}")
    for k, v in tests.items():
        if isinstance(v, dict) and (v.get("status") == "TIMEOUT" or (v.get("execution") or {}).get("status") == "TIMEOUT"):
            timeouts.append(f"test:{k}")
    for idx, att in enumerate(repair.get("attempts") or [], start=1):
        if isinstance(att, dict) and att.get("status") in {"TIMEOUT", "BUDGET_EXHAUSTED"}:
            timeouts.append(f"repair_attempt:{idx}:{att.get('status')}")
    for prop in formal:
        if isinstance(prop, dict) and prop.get("status") == "TIMEOUT":
            timeouts.append(f"proofcraft:{prop.get('requirement') or 'property'}")
    return timeouts


def _validate_revision_bindings(
    *,
    final_code_hash: str | None,
    specification_hash: str,
    check_records: dict[str, dict[str, Any]] | None,
    comp: dict[str, Any],
    static: dict[str, Any],
    ast_lock: dict[str, Any],
    sanitizers: dict[str, dict[str, Any]],
    tests: dict[str, Any],
    formal: list[dict[str, Any]],
) -> dict[str, Any]:
    """Ensure every executed check on a candidate source agrees with final_code_hash and specification_hash."""
    mismatches: list[dict[str, Any]] = []

    def _inspect(label: str, payload: dict[str, Any] | None, *, require_source_hash: bool = True) -> None:
        if not isinstance(payload, dict) or not payload:
            return
        st = str(payload.get("status") or "").upper()
        if not st or st in {"NOT_RUN", "UNAVAILABLE", "SKIPPED", "NOT_NEEDED"}:
            return
        src_sha = payload.get("source_sha256")
        spec_sha = payload.get("specification_sha256")
        if src_sha and final_code_hash and src_sha != final_code_hash:
            mismatches.append({
                "check": label,
                "reason": "source_sha256_mismatch",
                "recorded_source_sha256": src_sha,
                "expected_source_sha256": final_code_hash,
            })
        elif require_source_hash and check_records is not None and not src_sha and label not in {"proofcraft", "z3"}:
            mismatches.append({
                "check": label,
                "reason": "missing_source_sha256",
                "expected_source_sha256": final_code_hash,
            })
        if spec_sha and specification_hash and spec_sha != specification_hash:
            mismatches.append({
                "check": label,
                "reason": "specification_sha256_mismatch",
                "recorded_specification_sha256": spec_sha,
                "expected_specification_sha256": specification_hash,
            })
        elif require_source_hash and check_records is not None and specification_hash and not spec_sha and label not in {"proofcraft", "z3"}:
            mismatches.append({
                "check": label,
                "reason": "missing_specification_sha256",
                "expected_specification_sha256": specification_hash,
            })

    if isinstance(check_records, dict):
        for k, rec in check_records.items():
            _inspect(k, rec)
    else:
        _inspect("compile_and_run", comp, require_source_hash=False)
        _inspect("static_analysis", static, require_source_hash=False)
        _inspect("ast_lock", ast_lock, require_source_hash=False)
        for k, v in sanitizers.items():
            _inspect(f"sanitizer:{k}", v, require_source_hash=False)
        for k, v in tests.items():
            _inspect(f"test:{k}", v, require_source_hash=False)
        for idx, v in enumerate(formal):
            _inspect(f"proofcraft:{idx}", v, require_source_hash=False)

    return {
        "consistent": len(mismatches) == 0,
        "expected_source_sha256": final_code_hash,
        "expected_specification_sha256": specification_hash,
        "mismatched_checks": mismatches,
    }


def build_proof_receipt(
    *,
    job_id: str,
    status: str,
    scope: str,
    specification_hash: str,
    model_status: dict[str, Any] | None = None,
    generation_metrics: dict[str, Any] | None = None,
    prompt_version: str = "verispec-cpp17-v1",
    initial_source: str = "",
    final_source: str = "",
    repair_history: dict[str, Any] | None = None,
    compile_and_run: dict[str, Any] | None = None,
    static_analysis: dict[str, Any] | None = None,
    ast_lock_result: dict[str, Any] | None = None,
    sanitizer_results: dict[str, dict[str, Any]] | None = None,
    test_results: dict[str, Any] | None = None,
    formal_properties: list[dict[str, Any]] | None = None,
    verification_plan: dict[str, Any] | None = None,
    executed_checks: list[str] | None = None,
    skipped_checks: list[str] | None = None,
    generation_attempts: int | list[dict[str, Any]] = 1,
    known_limitations: list[str] | None = None,
    request_id: str | None = None,
    check_records: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Assemble a complete, honest, hash-verified ProofReceipt from actually executed verification stages."""
    comp: dict[str, Any] = compile_and_run or {}
    static: dict[str, Any] = static_analysis or {}
    ast_lock: dict[str, Any] = ast_lock_result or {}
    sanitizers: dict[str, dict[str, Any]] = sanitizer_results or {}
    tests: dict[str, Any] = test_results or {}
    repair: dict[str, Any] = repair_history or {}
    model: dict[str, Any] = model_status or {}
    gen: dict[str, Any] = generation_metrics or {}
    plan: dict[str, Any] = verification_plan or {}
    formal: list[dict[str, Any]] = list(formal_properties or [])

    warnings, errors = _collect_warnings_and_errors(comp, static, ast_lock, sanitizers)

    comp_status = _check_status_label(comp.get("status")) if comp else "NOT_RUN"
    san_statuses = {k: _check_status_label(v.get("status")) for k, v in sanitizers.items() if isinstance(v, dict)}
    test_statuses = {k: _check_status_label(v.get("status")) for k, v in tests.items() if isinstance(v, dict)}

    raw_fuzz = tests.get("fuzz")
    fuzz_info: dict[str, Any] = raw_fuzz if isinstance(raw_fuzz, dict) else {}
    raw_mut = tests.get("mutation")
    mut_info: dict[str, Any] = raw_mut if isinstance(raw_mut, dict) else {}

    provenance: dict[str, str] = {}
    for k, v in tests.items():
        if isinstance(v, dict) and v.get("test_provenance"):
            provenance[k] = str(v["test_provenance"])

    compiler_path = comp.get("compiler") or static.get("compiler") or find_cpp_compiler()
    compiler_version = _inspect_compiler_version(compiler_path)
    compiler_flags = list(comp.get("compile_flags") or static.get("compile_flags") or [])
    cpp_std = next((f.split("=", 1)[1].upper() for f in compiler_flags if isinstance(f, str) and f.startswith("-std=")), "C++17")

    timeouts = _collect_timeouts(comp, static, ast_lock, sanitizers, tests, repair, formal)

    # Aggregate genuine elapsed timings across stages without double-counting or fabricating missing data.
    gen_elapsed = _safe_float(gen.get("elapsed_seconds"))
    repair_gen_s = sum(
        float((att.get("model_metrics") or {}).get("elapsed_seconds") or 0.0)
        for att in (repair.get("attempts") or [])
        if isinstance(att, dict) and isinstance((att.get("model_metrics") or {}).get("elapsed_seconds"), (int, float))
    )
    total_gen_s = round((gen_elapsed or 0.0) + repair_gen_s, 6) if (gen_elapsed is not None or repair_gen_s > 0) else None

    sandbox_s = _safe_float(comp.get("elapsed_seconds"))
    static_s = _safe_float(static.get("elapsed_seconds"))
    ast_s = _safe_float(ast_lock.get("elapsed_seconds"))
    san_s_list = [float(v["elapsed_seconds"]) for v in sanitizers.values() if isinstance(v, dict) and isinstance(v.get("elapsed_seconds"), (int, float))]
    san_s = round(sum(san_s_list), 6) if san_s_list else None

    fuzz_s = _safe_float(fuzz_info.get("elapsed_seconds"))
    mut_s = _safe_float(mut_info.get("elapsed_seconds"))
    test_s_vals = [
        float(v.get("elapsed_seconds") or (v.get("execution") or {}).get("elapsed_seconds") or 0.0)
        for k, v in tests.items()
        if isinstance(v, dict) and k not in {"fuzz", "mutation"}
        and isinstance(v.get("elapsed_seconds") or (v.get("execution") or {}).get("elapsed_seconds"), (int, float))
    ]
    test_s = round(sum(test_s_vals), 6) if test_s_vals else None
    proof_s_vals = [float(p["elapsed_seconds"]) for p in formal if isinstance(p, dict) and isinstance(p.get("elapsed_seconds"), (int, float))]
    proof_s = round(sum(proof_s_vals), 6) if proof_s_vals else None
    repair_s = _safe_float(repair.get("elapsed_seconds"))

    verif_components = [x for x in (sandbox_s, static_s, ast_s, san_s, test_s, fuzz_s, mut_s, proof_s) if x is not None]
    total_verif_s = round(sum(verif_components), 6) if verif_components else 0.0
    if repair_s is not None and repair_s > total_verif_s:
        end_to_end_s = round((total_gen_s or 0.0) + total_verif_s + max(0.0, repair_s - (total_gen_s or 0.0)), 6)
    else:
        end_to_end_s = round((total_gen_s or 0.0) + total_verif_s, 6)

    model_rss = gen.get("peak_rss_bytes") if isinstance(gen.get("peak_rss_bytes"), int) else None
    sandbox_rss_candidates: list[int] = []
    for rec in (comp, static, *sanitizers.values(), *tests.values()):
        if not isinstance(rec, dict):
            continue
        direct_rss = rec.get("peak_rss_bytes")
        if isinstance(direct_rss, int) and direct_rss > 0:
            sandbox_rss_candidates.append(direct_rss)
        meas = rec.get("resource_measurements")
        if isinstance(meas, dict):
            for rss_k in ("peak_child_rss_bytes", "peak_process_tree_rss_bytes"):
                r_val = meas.get(rss_k)
                if isinstance(r_val, int) and r_val > 0:
                    sandbox_rss_candidates.append(r_val)
    sandbox_rss = max(sandbox_rss_candidates) if sandbox_rss_candidates else None
    rss_candidates = [x for x in (model_rss, sandbox_rss) if isinstance(x, int)]
    peak_mem = max(rss_candidates) if rss_candidates else None

    init_hash = _sha256_text(initial_source) if initial_source else None
    final_hash = _sha256_text(final_source) if final_source else init_hash

    binding = _validate_revision_bindings(
        final_code_hash=final_hash,
        specification_hash=specification_hash,
        check_records=check_records,
        comp=comp,
        static=static,
        ast_lock=ast_lock,
        sanitizers=sanitizers,
        tests=tests,
        formal=formal,
    )
    effective_status = status
    limitations = list(known_limitations or [])
    if not binding["consistent"] and status in {
        "VERIFIED_WITHIN_DECLARED_SCOPE",
        "PARTIALLY_VERIFIED",
        "PASS",
        "PASSED",
    }:
        effective_status = "INCONCLUSIVE"
        limitations.append(
            "Verification checks referenced mismatched or missing source/specification digests relative to final_code_hash; downgraded to INCONCLUSIVE."
        )
    mut_killed = int(mut_info.get("mutants_killed", mut_info.get("killed", 0)) or 0)
    mut_survived = int(mut_info.get("mutants_survived", mut_info.get("survived", 0)) or 0)
    mut_invalid = int(mut_info.get("invalid_mutants", mut_info.get("invalid", 0)) or 0)
    mut_generated = int(mut_info.get("mutants_generated", mut_info.get("total_mutants", mut_killed + mut_survived + mut_invalid)) or 0)
    mut_valid = int(mut_info.get("valid_mutants", mut_killed + mut_survived) or 0)
    mut_raw_score = mut_info.get("mutation_score")
    mut_effective_score = None if mut_valid <= 0 else mut_raw_score

    if mut_info and str(mut_info.get("status") or "").upper() not in {"NOT_RUN", "UNSUPPORTED", "BASELINE_NOT_PASSING"} and mut_valid <= 0:
        limitations.append("Mutation analysis evaluated zero valid mutants; mutation score is undefined and does not demonstrate strong oracle coverage.")
    if str(ast_lock.get("status") or "").upper() == "UNAVAILABLE":
        limitations.append("Semantic Clang LibTooling AST-Lock validation was unavailable; semantic signature equivalence was not checked.")
    limitations.append("Zero observed defects demonstrates only that executed bounded checks passed; it does not prove universal program correctness.")

    receipt: dict[str, Any] = {
        "receipt_schema_version": "verispec-receipt-v2",
        "receipt_id": str(uuid4()),
        "task_id": job_id,
        "request_id": request_id or job_id,
        "job_id": job_id,
        "created_at": datetime.now(UTC).isoformat(),
        "status": effective_status,
        "scope": scope,
        "specification_hash": specification_hash,
        "model_identity": model.get("model_identity") or gen.get("model_identity"),
        "model_sha256": model.get("model_sha256") or gen.get("model_sha256"),
        "model_version": model.get("model_sha256") or model.get("model_identity"),
        "model_configuration": {
            "backend": model.get("backend") or model.get("runtime"),
            "context_size": model.get("context_size") or model.get("context_length"),
            "threads": model.get("threads"),
            "gpu_layers": model.get("gpu_layers"),
            "parallel_slots": model.get("parallel_slots"),
            "temperature": gen.get("temperature"),
            "speculative_decoding_enabled": bool(model.get("speculative_decoding_enabled", model.get("speculative_enabled", False))),
        },
        "prompt_version": prompt_version,
        "initial_code_hash": init_hash,
        "final_code_hash": final_hash,
        "artifact_hashes": {
            "specification_sha256": specification_hash,
            "initial_source_sha256": init_hash,
            "final_source_sha256": final_hash,
            "fuzzing_seed_corpus_sha256": fuzz_info.get("seed_corpus_sha256"),
        },
        "source_revision_binding": binding,
        "check_records": check_records or {},
        "repair_history": {
            "status": _check_status_label(repair.get("status")) if repair else "NOT_RUN",
            "attempt_count": len(repair.get("attempts") or []),
            "final_revision": repair.get("final_revision", 0),
            "attempts": repair.get("attempts") or [],
        },
        "compiler_version": compiler_version,
        "compiler_path": compiler_path,
        "compiler_flags": compiler_flags,
        "cpp_standard": cpp_std,
        "target_platform": platform.platform(),
        "compile_and_run": comp,
        "static_analysis": static,
        "compilation_status": comp_status,
        "warnings": warnings,
        "errors": errors,
        "warnings_and_errors": "\n".join(errors + warnings) if (errors or warnings) else "",
        "test_results": test_statuses,
        "test_provenance": provenance,
        "fuzzing_duration_seconds": fuzz_info.get("duration_seconds"),
        "fuzzing_seed": fuzz_info.get("seed"),
        "fuzzing_seed_corpus_sha256": fuzz_info.get("seed_corpus_sha256"),
        "mutation_statistics": (
            {
                "status": str(mut_info.get("status") or "UNKNOWN"),
                "mutants_generated": mut_generated,
                "valid_mutants": mut_valid,
                "mutants_killed": mut_killed,
                "mutants_survived": mut_survived,
                "invalid_mutants": mut_invalid,
                "mutation_score": mut_effective_score,
                "coverage_strength": "INSUFFICIENT_NO_VALID_MUTANTS" if mut_valid <= 0 else "EVALUATED",
                "coverage_warning": (
                    "Zero valid/compilable mutants evaluated; mutation analysis does not establish oracle strength."
                    if mut_valid <= 0
                    else None
                ),
            }
            if mut_info
            else None
        ),
        "sanitizer_results": san_statuses,
        "static_analysis_results": {
            "status": _check_status_label(static.get("status")) if static else "NOT_RUN",
            "warning_count": len(static.get("warnings") or []),
        },
        "ast_lock_summary": {
            "status": _check_status_label(ast_lock.get("status")) if ast_lock else "NOT_RUN",
            "raw_status": str(ast_lock.get("status") or "NOT_RUN") if ast_lock else "NOT_RUN",
            "semantic_ast": bool(ast_lock.get("semantic_ast")),
            "omitted_semantic_validation": str(ast_lock.get("status") or "NOT_RUN").upper() in {"UNAVAILABLE", "NOT_RUN"} or not bool(ast_lock.get("semantic_ast")),
            "signature_mismatches": ast_lock.get("signature_mismatches") or [],
        },
        "formal_properties_checked": [
            {
                "requirement": item.get("requirement"),
                "property_expression": item.get("property_expression") or item.get("formal_property"),
                "status": _check_status_label(item.get("status")),
                "solver_version": item.get("solver_version"),
                "source_sha256": item.get("source_sha256"),
            }
            for item in formal
        ],
        "verification_plan_summary": {
            "algorithm": plan.get("algorithm"),
            "plan_status": plan.get("plan_status"),
            "risks_detected": plan.get("risks_detected") or [],
            "estimated_selected_seconds": plan.get("estimated_selected_seconds"),
            "within_budget": plan.get("within_budget"),
        } if plan else None,
        "executed_checks": executed_checks or [],
        "skipped_checks": skipped_checks or [],
        "skipped_verification": skipped_checks or [],
        "timeouts": timeouts,
        "execution_time": round(total_verif_s, 6),
        "stage_timings_seconds": {
            "generation": total_gen_s,
            "sandbox_compile_run": sandbox_s,
            "static_analysis": static_s,
            "ast_lock": ast_s,
            "sanitizers": san_s,
            "tests": test_s,
            "fuzzing": fuzz_s,
            "mutation": mut_s,
            "proofcraft": proof_s,
            "repair": repair_s,
            "total_verification": total_verif_s,
            "end_to_end": end_to_end_s,
        },
        "token_count": {
            "prompt_tokens": gen.get("prompt_tokens"),
            "generated_tokens": gen.get("generated_tokens"),
        },
        "inference_latency_seconds": gen_elapsed,
        "tokens_per_second": gen.get("tokens_per_second"),
        "model_peak_rss_bytes": model_rss,
        "sandbox_peak_rss_bytes": sandbox_rss,
        "peak_memory_bytes": peak_mem,
        "peak_memory_scope": "Maximum observed RSS across recorded model or sandbox stages; child process peaks are not summed.",
        "generation_attempts": generation_attempts,
        "known_limitations": limitations,
    }
    return finalize_receipt_digest(receipt)


def finalize_receipt_digest(receipt: dict[str, Any]) -> dict[str, Any]:
    """Recompute deterministic SHA-256 digest over the complete canonical ProofReceipt dictionary."""
    sanitized = _sanitize_json_numbers(receipt)
    if isinstance(sanitized, dict):
        receipt.clear()
        receipt.update(sanitized)
    canonical = {k: v for k, v in receipt.items() if k not in {"receipt_sha256", "integrity_note"}}
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, default=str, allow_nan=False).encode("utf-8")
    ).hexdigest()
    receipt["integrity_note"] = (
        "SHA-256 tamper-evidence digest computed deterministically over canonical receipt JSON; "
        "not a cryptographic signature."
    )
    return receipt


def verify_receipt_digest(receipt: dict[str, Any]) -> bool:
    """Verify that receipt['receipt_sha256'] matches the canonical digest of its contents."""
    recorded = str(receipt.get("receipt_sha256") or "")
    if len(recorded) != 64:
        return False
    canonical = _sanitize_json_numbers(
        {k: v for k, v in receipt.items() if k not in {"receipt_sha256", "integrity_note"}}
    )
    expected = hashlib.sha256(
        json.dumps(canonical, sort_keys=True, default=str, allow_nan=False).encode("utf-8")
    ).hexdigest()
    return hmac.compare_digest(recorded, expected)
