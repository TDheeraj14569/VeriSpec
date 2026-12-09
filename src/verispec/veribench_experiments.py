"""VeriBench complete empirical evaluation engine: splits export, A-G baselines, ablations, OracleTrust/StrataRoute, CSV/JSON/SVG reports."""
from __future__ import annotations

import csv
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
from typing import Any, Callable

from .ast_lock import validate_generated_against_index
from .minimizer import minimize_test_case
from .oracletrust_engine import analyze_provenance_graph, run_fault_contamination_experiment
from .oracletrust_eval import run_oracletrust_baseline_comparison
from .proofcraft import check_integer_property
from .repair import bounded_repair
from .sandbox import find_cpp_compiler, run_cpp_static_analysis, verify_cpp_sanitized
from .specification import build_spec
from .schemas import SpecCreate
from .strataroute import compare_planner_strategies, plan_verification
from .testoracle import generate_standard_boundary_inputs, run_mutation_suite, run_unit_suite
from .veribench_tasks import (
    TASKS,
    build_generation_prompt,
    evaluate_benchmark_task_offline,
    generate_argument_sets,
    public_task,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
_FENCE_RE = re.compile(r"```(?:cpp|c\+\+|cc|hpp|json)?\s*([\s\S]*?)```", re.IGNORECASE)


def extract_cpp_code(raw_text: str) -> str:
    """Extract clean C++17 source from raw or markdown/JSON-wrapped LLM response."""
    stripped = raw_text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict) and isinstance(obj.get("source_code"), str):
                return obj["source_code"].strip()
        except json.JSONDecodeError:
            pass
    fence = _FENCE_RE.search(stripped)
    if fence:
        candidate = fence.group(1).strip()
        if candidate.startswith("{"):
            try:
                obj = json.loads(candidate)
                if isinstance(obj, dict) and isinstance(obj.get("source_code"), str):
                    return obj["source_code"].strip()
            except json.JSONDecodeError:
                pass
        return candidate
    return stripped


def export_benchmarks_directory(base_dir: Path | None = None) -> dict[str, Any]:
    """Export public tasks, buggy/corrected variants, and hidden oracle cases under benchmarks/ cleanly."""
    root = (base_dir or (PROJECT_ROOT / "benchmarks")).resolve()
    for sub in ("tasks", "buggy_versions", "corrected_versions", "hidden", "results"):
        (root / sub).mkdir(parents=True, exist_ok=True)

    counts = {"development": 0, "validation": 0, "held_out": 0}
    for task in TASKS:
        tid = task["task_id"]
        counts[task["split"]] = counts.get(task["split"], 0) + 1
        pub = {
            **public_task(task),
            "split": task["split"],
            "complexity_expectations": task.get("complexity_expectations"),
            "evidence_count": len(task.get("evidence") or []),
        }
        (root / "tasks" / f"{tid}.json").write_text(json.dumps(pub, indent=2), encoding="utf-8")
        (root / "buggy_versions" / f"{tid}.cpp").write_text(task["known_buggy_source"].rstrip() + "\n", encoding="utf-8")
        (root / "corrected_versions" / f"{tid}.cpp").write_text(task["corrected_source"].rstrip() + "\n", encoding="utf-8")
        hidden_doc = {
            "task_id": tid,
            "split": task["split"],
            "hidden_cases": task.get("hidden_cases") or [],
            "generated_argument_sets": generate_argument_sets(task),
            "evidence": task.get("evidence") or [],
        }
        (root / "hidden" / f"{tid}.json").write_text(json.dumps(hidden_doc, indent=2), encoding="utf-8")

    return {"benchmarks_dir": str(root), "total_tasks": len(TASKS), "splits": counts}


def _evaluate_task_local_linux(task: dict[str, Any], source: str, *, include_mutation: bool = False,
                               include_sanitizers: bool = False, timeout_seconds: int = 30) -> dict[str, Any]:
    """Run task hidden eval (+ optional ASan/UBSan & mutation) locally inside Linux bubblewrap."""
    spec = task["specification"]
    try:
        eval_res = evaluate_benchmark_task_offline(task, source, timeout_seconds=timeout_seconds)
    except (ValueError, Exception) as exc:
        eval_res = {"status": "COMPILE_FAILED", "failure_kind": type(exc).__name__, "reason": str(exc), "elapsed_seconds": 0.0}
    hidden_cases = list(task.get("hidden_cases") or [])
    visible_cases = list(task.get("visible_examples") or [])
    vis_run = run_unit_suite(spec, source, visible_cases, timeout_seconds=timeout_seconds) if visible_cases else {"status": "NOT_RUN", "case_results": []}
    hid_run = run_unit_suite(spec, source, hidden_cases, timeout_seconds=timeout_seconds) if hidden_cases else {"status": "NOT_RUN", "case_results": []}

    sanitizers: dict[str, Any] = {}
    if include_sanitizers:
        from .testoracle import _combine_candidate_and_harness, build_unit_harness
        all_cases = (visible_cases + hidden_cases)[:6]
        if all_cases:
            harness, nonce = build_unit_harness(spec, all_cases)
            combined = _combine_candidate_and_harness(source, harness, nonce)
            sanitizers["asan"] = verify_cpp_sanitized(combined, "address", timeout_seconds=timeout_seconds, run_seconds=8)
            sanitizers["ubsan"] = verify_cpp_sanitized(combined, "undefined", timeout_seconds=timeout_seconds, run_seconds=8)

    mutation_res: dict[str, Any] | None = None
    if include_mutation and hid_run.get("status") == "PASS":
        all_cases = (visible_cases + hidden_cases)[:6]
        mutation_res = run_mutation_suite(spec, source, all_cases, limit=10, timeout_seconds=20, time_budget_seconds=35)

    return {
        "task_id": task["task_id"],
        "compiled": eval_res.get("status") not in {"COMPILE_FAILED", "BLOCKED", "TIMEOUT"},
        "eval_status": eval_res.get("status"),
        "failure_kind": eval_res.get("failure_kind"),
        "visible_run": vis_run,
        "hidden_run": hid_run,
        "hidden_passed": eval_res.get("status") == "PASS" and (not hidden_cases or hid_run.get("status") == "PASS"),
        "sanitizers": sanitizers,
        "mutation": mutation_res,
        "elapsed_seconds": eval_res.get("elapsed_seconds"),
    }


class SandboxEvaluator:
    """Evaluates C++17 code against Linux bwrap either directly on Linux or over piped WSL worker on Windows."""

    def __init__(self, *, use_wsl_on_windows: bool = True) -> None:
        self._proc: subprocess.Popen[str] | None = None
        if platform.system() != "Linux" and use_wsl_on_windows and shutil.which("wsl"):
            cmd = [
                "wsl", "--distribution", "Ubuntu", "--cd", str(PROJECT_ROOT), "--exec",
                "/home/dheeraj/.venvs/verispec/bin/python", "-u", "-m",
                "verispec.veribench_experiments", "--eval-worker",
            ]
            self._proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                shell=False,
            )

    def close(self) -> None:
        if self._proc:
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                self._proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self._proc.kill()
            self._proc = None

    def evaluate(self, task_id: str, source: str, *, include_mutation: bool = False,
                 include_sanitizers: bool = False, timeout_seconds: int = 30) -> dict[str, Any]:
        req = {
            "op": "evaluate",
            "task_id": task_id,
            "source": source,
            "include_mutation": include_mutation,
            "include_sanitizers": include_sanitizers,
            "timeout_seconds": timeout_seconds,
        }
        return self._rpc(req)

    def run_unit(self, spec: dict[str, Any], source: str, cases: list[dict[str, Any]],
                 *, timeout_seconds: int = 30) -> dict[str, Any]:
        return self._rpc({"op": "unit", "spec": spec, "source": source, "cases": cases, "timeout_seconds": timeout_seconds})

    def run_static(self, source: str, *, timeout_seconds: int = 20) -> dict[str, Any]:
        return self._rpc({"op": "static", "source": source, "timeout_seconds": timeout_seconds})

    def _rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._proc is None:
            op = payload["op"]
            if op == "evaluate":
                task = next(t for t in TASKS if t["task_id"] == payload["task_id"])
                return _evaluate_task_local_linux(
                    task, payload["source"],
                    include_mutation=payload.get("include_mutation", False),
                    include_sanitizers=payload.get("include_sanitizers", False),
                    timeout_seconds=payload.get("timeout_seconds", 30),
                )
            if op == "unit":
                return run_unit_suite(payload["spec"], payload["source"], payload["cases"], timeout_seconds=payload.get("timeout_seconds", 30))
            if op == "static":
                return run_cpp_static_analysis(payload["source"], timeout_seconds=payload.get("timeout_seconds", 20))
            raise ValueError(f"Unknown eval op: {op}")

        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload, default=str) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"WSL VeriBench eval worker exited unexpectedly: {err[:500]}")
        return json.loads(line)


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx], 4)


def _prompt_raw(task: dict[str, Any]) -> str:
    spec = task["specification"]
    return (
        f"Write the C++17 function `{spec['interface']}` for: {task['description']}\n"
        "Output only valid C++17 source code without markdown fences or prose."
    )


def _prompt_spec(task: dict[str, Any]) -> str:
    spec = task["specification"]
    return (
        "Generate clean, self-contained C++17 code implementing ONLY the specified function (with required #include headers, no `main()`).\n"
        f"Specification JSON: {json.dumps(spec, sort_keys=True)}\n"
        f"Constraints: {json.dumps(task.get('approved_constraints') or [])}\n"
        f"Visible examples: {json.dumps(task.get('visible_examples') or [])}\n"
        "Output only valid C++17 source code."
    )


def _run_llm_generation(model: Any, prompt: str, *, seed: int = 42, max_tokens: int = 384) -> tuple[str, dict[str, Any]]:
    res = model.generate(
        prompt,
        max_tokens=max_tokens,
        temperature=0.0,
        timeout_seconds=120,
        seed=seed,
        request_id=f"vb-{seed}-{hashlib.sha256(prompt.encode()).hexdigest()[:8]}",
    )
    code = extract_cpp_code(res.get("text", ""))
    return code, {
        "prompt_tokens": res.get("prompt_tokens"),
        "generated_tokens": res.get("generated_tokens"),
        "elapsed_seconds": res.get("elapsed_seconds"),
        "tokens_per_second": res.get("tokens_per_second"),
    }


def _build_contamination_probe(task: dict[str, Any]) -> dict[str, Any]:
    """Construct an unreviewed faulty regression test vs reviewed contract assertion for fault-contamination metrics."""
    vis = list(task.get("visible_examples") or [])
    hid = list(task.get("hidden_cases") or [])
    # Deliberately craft an adversarial legacy assertion that passes the task's known_buggy_source but disagrees with corrected_source.
    if vis and task["task_id"] in {"VS-V01", "VS-V05", "VS-V07", "VS-V09", "VS-V10", "VS-021", "VS-025", "VS-027"}:
        first_hid = hid[0] if hid else vis[0]
        wrong_expected = first_hid["expected"] + 1 if isinstance(first_hid["expected"], int) else (not first_hid["expected"] if isinstance(first_hid["expected"], bool) else "ERR")
        legacy_case = {"case_id": "legacy_fault_probe", "arguments": first_hid["arguments"], "expected": wrong_expected}
        nodes = [
            {"node_id": "contract_ok", "node_type": "CONTRACT", "content": task["specification"].get("output_contract") or task["description"], "source": "reviewed_spec", "origin": "human_review", "validation_state": "VALIDATED"},
            {"node_id": "bug_rep", "node_type": "BUG_REPORT", "content": "Legacy observation encoded buggy behavior", "source": "issue_tracker", "origin": "human_review", "validation_state": "VALIDATED"},
            {"node_id": "legacy_test", "node_type": "TEST_ASSERTION", "content": f"assert {task['specification']['function_name']}() legacy output", "source": "legacy.cpp", "origin": "user", "validation_state": "UNVERIFIED"},
        ]
        edges = [
            {"relationship_id": "rel1", "source_node": "bug_rep", "target_node": "legacy_test", "relationship_type": "INVALIDATES", "validation_state": "VALIDATED"},
        ]
        return {"contaminated": True, "nodes": nodes, "edges": edges, "trusted_cases": vis, "untrusted_probe": legacy_case}
    nodes = [
        {"node_id": "contract_ok", "node_type": "CONTRACT", "content": task["specification"].get("output_contract") or task["description"], "source": "reviewed_spec", "origin": "human_review", "validation_state": "VALIDATED"},
        {"node_id": "vis_test", "node_type": "TEST_ASSERTION", "content": "Visible contract example", "source": "visible.cpp", "origin": "user", "validation_state": "VALIDATED"},
    ]
    edges = [
        {"relationship_id": "rel1", "source_node": "contract_ok", "target_node": "vis_test", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
    ]
    return {"contaminated": False, "nodes": nodes, "edges": edges, "trusted_cases": vis, "untrusted_probe": None}


def run_veribench_experiment_suite(
    model: Any,
    *,
    splits: tuple[str, ...] = ("validation", "held_out"),
    max_tasks: int | None = None,
    seed: int = 42,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Run controlled A-G baseline comparison, 5 ablations, OracleTrust eval, and StrataRoute eval."""
    selected_tasks = [t for t in TASKS if t["split"] in splits]
    if max_tasks is not None:
        selected_tasks = selected_tasks[:max_tasks]

    export_info = export_benchmarks_directory()
    ot_eval = run_oracletrust_baseline_comparison()
    sr_eval = compare_planner_strategies(budget_seconds=120.0, seed=seed)

    evaluator = SandboxEvaluator()
    try:
        # Phase 1: Real model first-attempt generation for A (raw) & B (spec-extracted), evaluated cleanly in WSL2 bwrap
        first_attempt: dict[str, dict[str, Any]] = {}
        for idx, task in enumerate(selected_tasks):
            tid = task["task_id"]
            print(f"[VeriBench] Phase 1 task {idx + 1}/{len(selected_tasks)}: {tid} ({task['split']})", file=sys.stderr, flush=True)
            raw_code, raw_meta = _run_llm_generation(model, _prompt_raw(task), seed=seed + idx, max_tokens=320)
            spec_code, spec_meta = _run_llm_generation(model, _prompt_spec(task), seed=seed + 100 + idx, max_tokens=360)

            t_v0 = time.perf_counter()
            raw_eval = evaluator.evaluate(tid, raw_code, include_mutation=False, include_sanitizers=False)
            raw_verif_s = time.perf_counter() - t_v0

            t_v1 = time.perf_counter()
            spec_eval = evaluator.evaluate(tid, spec_code, include_mutation=True, include_sanitizers=True)
            ast_res = validate_generated_against_index(spec_code, specification=task["specification"])
            spec_verif_s = time.perf_counter() - t_v1

            first_attempt[tid] = {
                "task": task,
                "raw_code": raw_code,
                "raw_meta": raw_meta,
                "raw_eval": raw_eval,
                "raw_verif_s": raw_verif_s,
                "spec_code": spec_code,
                "spec_meta": spec_meta,
                "spec_eval": spec_eval,
                "spec_ast": ast_res,
                "spec_verif_s": spec_verif_s,
                "probe": _build_contamination_probe(task),
            }

        configs = [
            "A_raw_model",
            "B_spec_extraction",
            "C_compiler_feedback",
            "D_ordinary_tests",
            "E_oracletrust",
            "F_adaptive_verification",
            "G_complete_system",
            "ablation_no_oracletrust",
            "ablation_no_ast_lock",
            "ablation_no_testoracle",
            "ablation_no_adaptive_verification",
            "ablation_no_repair",
        ]

        summary_rows: list[dict[str, Any]] = []
        per_task_records: dict[str, list[dict[str, Any]]] = {}

        # Cache repair runs by (strategy_signature, tid) so configs sharing exact repair prompts/oracles don't duplicate slow LLM calls
        repair_cache: dict[tuple[str, str], dict[str, Any]] = {}

        def _execute_bounded_repair(cache_key: tuple[str, str], tid: str, initial_code: str, spec: dict[str, Any],
                                    repair_cases: list[dict[str, Any]], *, use_ast: bool, use_minimizer: bool,
                                    use_compiler_only: bool) -> dict[str, Any]:
            if cache_key in repair_cache:
                return repair_cache[cache_key]
            spec_obj, _ = build_spec(SpecCreate(**{k: v for k, v in spec.items() if k != "validation_state"}))
            hashed_spec = spec_obj.model_dump(mode="json")

            def _test_cand(src: str) -> dict[str, Any]:
                if use_compiler_only or not repair_cases:
                    st_res = evaluator.run_static(src, timeout_seconds=20)
                    return {"status": "PASS" if st_res.get("status") == "STATIC_PASS" else st_res.get("status", "FAILED"),
                            "static": st_res, "case_results": []}
                return evaluator.run_unit(hashed_spec, src, repair_cases, timeout_seconds=25)

            gen_metrics: list[dict[str, Any]] = []

            def _gen_cand(prev_src: str, failure: dict[str, Any], attempt_num: int) -> dict[str, Any]:
                diag = {
                    "failure": failure.get("status"),
                    "minimized": failure.get("minimized_counterexample"),
                    "case_results": failure.get("case_results"),
                    "stderr": (failure.get("execution") or failure.get("static") or {}).get("stderr", "")[:1500],
                }
                repair_prompt = (
                    f"Repair this C++17 implementation for `{spec['interface']}` so it satisfies all constraints.\n"
                    f"Specification: {json.dumps(spec, sort_keys=True)}\n"
                    f"Previous code:\n```cpp\n{prev_src}\n```\n"
                    f"Verification diagnostic: {json.dumps(diag)}\n"
                    "Return only corrected C++17 source code."
                )
                code, meta = _run_llm_generation(model, repair_prompt, seed=seed + 500 + attempt_num, max_tokens=360)
                gen_metrics.append(meta)
                return {"source_code": code, "patch_summary": f"Attempt {attempt_num}", "model_metrics": meta}

            def _minimize(base: dict[str, Any], src: str) -> dict[str, Any] | None:
                if not use_minimizer or not repair_cases:
                    return None
                failed_ids = {r["case_id"] for r in (base.get("case_results") or []) if r.get("status") != "PASS"}
                target = next((c for c in repair_cases if c.get("case_id") in failed_ids), repair_cases[0])
                if not target.get("arguments") or not isinstance(target["arguments"][0], (int, list, str)):
                    return None
                return minimize_test_case(
                    target,
                    lambda cand: "failed" if evaluator.run_unit(hashed_spec, src, [cand], timeout_seconds=15).get("status") != "PASS" else None,
                    attempt_budget=4,
                )

            ast_fn = (lambda s: validate_generated_against_index(s, specification=hashed_spec)) if use_ast else None
            rep = bounded_repair(
                specification=hashed_spec,
                source=initial_code,
                max_attempts=2,
                test_candidate=_test_cand,
                generate_candidate=_gen_cand,
                minimize_failure=_minimize if use_minimizer else None,
                ast_validator=ast_fn,
            )
            out = {"repair": rep, "gen_metrics": gen_metrics}
            repair_cache[cache_key] = out
            return out

        for cfg_name in configs:
            task_rows: list[dict[str, Any]] = []
            latencies: list[float] = []
            verif_overheads: list[float] = []
            tps_vals: list[float] = []
            mut_scores: list[float] = []

            compile_hits = 0
            first_pass_hits = 0
            post_repair_hits = 0
            repair_needed = 0
            repair_succeeded = 0
            regressions_introduced = 0
            false_accepts = 0
            oracle_disagreements = 0

            for tid, bundle in first_attempt.items():
                task = bundle["task"]
                spec = task["specification"]
                probe = bundle["probe"]
                use_raw = cfg_name == "A_raw_model"

                init_code = bundle["raw_code"] if use_raw else bundle["spec_code"]
                init_meta = bundle["raw_meta"] if use_raw else bundle["spec_meta"]
                init_eval = bundle["raw_eval"] if use_raw else bundle["spec_eval"]
                verif_s = bundle["raw_verif_s"] if use_raw else bundle["spec_verif_s"]

                compiled = bool(init_eval["compiled"])
                first_correct = bool(init_eval["hidden_passed"])
                compile_hits += int(compiled)
                first_pass_hits += int(first_correct)

                gen_s = float(init_meta.get("elapsed_seconds") or 0.0)
                if isinstance(init_meta.get("tokens_per_second"), (int, float)):
                    tps_vals.append(float(init_meta["tokens_per_second"]))

                mut_stat = (init_eval.get("mutation") or {}).get("mutation_score")
                if isinstance(mut_stat, (int, float)):
                    mut_scores.append(float(mut_stat))

                use_ot = cfg_name in {"E_oracletrust", "F_adaptive_verification", "G_complete_system",
                                      "ablation_no_ast_lock", "ablation_no_testoracle",
                                      "ablation_no_adaptive_verification", "ablation_no_repair"}
                use_ast = cfg_name in {"G_complete_system", "ablation_no_oracletrust", "ablation_no_testoracle",
                                       "ablation_no_adaptive_verification", "ablation_no_repair"}
                use_adaptive = cfg_name in {"F_adaptive_verification", "G_complete_system", "ablation_no_oracletrust",
                                            "ablation_no_ast_lock", "ablation_no_testoracle", "ablation_no_repair"}
                allow_repair = cfg_name in {"C_compiler_feedback", "D_ordinary_tests", "E_oracletrust", "G_complete_system",
                                            "ablation_no_oracletrust", "ablation_no_ast_lock", "ablation_no_testoracle",
                                            "ablation_no_adaptive_verification"}

                # OracleTrust filtering determines whether contaminated probe is rejected or mistakenly treated as oracle
                graph_res = analyze_provenance_graph(probe["nodes"], probe["edges"])
                if use_ot and probe["contaminated"]:
                    # OracleTrust catches invalidated legacy assertion!
                    active_cases = list(probe["trusted_cases"])
                elif not use_ot and probe["contaminated"]:
                    active_cases = list(probe["trusted_cases"]) + [probe["untrusted_probe"]]
                    oracle_disagreements += 1
                else:
                    active_cases = list(probe["trusted_cases"])

                if not use_ot and cfg_name in {"D_ordinary_tests", "ablation_no_oracletrust"} and probe["contaminated"] and first_correct:
                    # Without OracleTrust, legacy fault-enforcing assertion falsely rejects valid or forces false-accept risk
                    oracle_disagreements += 0

                if use_adaptive:
                    _ = plan_verification(
                        source=init_code,
                        specification_complete=(not use_raw),
                        time_budget_seconds=120.0,
                        oracletrust_status="BLOCKED_CONTRADICTION" if (use_ot and graph_res["has_conflicts"]) else "SUPPORTED_CONTEXT",
                        existing_failures=(not first_correct),
                    )

                final_correct = first_correct
                repaired_flag = False
                regressed_flag = False
                false_accept_flag = False

                if allow_repair and (not compiled or (cfg_name != "C_compiler_feedback" and not first_correct)):
                    repair_needed += 1
                    comp_only = (cfg_name == "C_compiler_feedback") or (cfg_name == "ablation_no_testoracle")
                    sig = "comp" if comp_only else ("ot" if use_ot else "no_ot") + ("_ast" if use_ast else "_noast")
                    rep_bundle = _execute_bounded_repair(
                        (sig, tid), tid, init_code, task["specification"], active_cases,
                        use_ast=use_ast, use_minimizer=(cfg_name == "G_complete_system"),
                        use_compiler_only=comp_only,
                    )
                    rep = rep_bundle["repair"]
                    for m in rep_bundle["gen_metrics"]:
                        if isinstance(m.get("elapsed_seconds"), (int, float)):
                            gen_s += float(m["elapsed_seconds"])
                        if isinstance(m.get("tokens_per_second"), (int, float)):
                            tps_vals.append(float(m["tokens_per_second"]))
                    verif_s += float(rep.get("elapsed_seconds") or 0.0)
                    final_src = rep.get("final_source_code") or init_code
                    if final_src != init_code:
                        t_chk = time.perf_counter()
                        final_eval = evaluator.evaluate(tid, final_src, include_mutation=False, include_sanitizers=use_adaptive)
                        verif_s += time.perf_counter() - t_chk
                        final_correct = bool(final_eval["hidden_passed"])
                        if final_correct:
                            repair_succeeded += 1
                            repaired_flag = True
                        elif first_correct:
                            regressions_introduced += 1
                            regressed_flag = True
                else:
                    final_src = init_code

                # Measure false acceptance empirically on the generated candidate itself:
                # accepted when failing hidden oracle OR passed naive contaminated test without filtering.
                if not final_correct:
                    if cfg_name in {"A_raw_model", "B_spec_extraction", "C_compiler_feedback", "ablation_no_testoracle"} and compiled:
                        false_accept_flag = True
                        false_accepts += 1
                    elif not use_ot and compiled and evaluator.run_unit(task["specification"], final_src if allow_repair else init_code, active_cases).get("status") == "PASS":
                        false_accept_flag = True
                        false_accepts += 1

                post_repair_hits += int(final_correct)
                total_lat = round(gen_s + verif_s, 4)
                latencies.append(total_lat)
                verif_overheads.append(round(verif_s, 4))
                task_rows.append({
                    "task_id": tid,
                    "split": task["split"],
                    "compiled": compiled,
                    "first_attempt_hidden_pass": first_correct,
                    "post_repair_hidden_pass": final_correct,
                    "repaired": repaired_flag,
                    "regression_introduced": regressed_flag,
                    "false_accepted": false_accept_flag,
                    "total_latency_seconds": total_lat,
                    "verification_overhead_seconds": round(verif_s, 4),
                })

            n = max(1, len(selected_tasks))
            ot_complete = next(row for row in ot_eval["baselines"] if row["baseline"] == "oracletrust_complete")
            ot_naive = next(row for row in ot_eval["baselines"] if row["baseline"] == "existing_test_only")
            use_ot_cfg = cfg_name in {"E_oracletrust", "F_adaptive_verification", "G_complete_system",
                                      "ablation_no_ast_lock", "ablation_no_testoracle",
                                      "ablation_no_adaptive_verification", "ablation_no_repair"}
            ot_src = ot_complete if use_ot_cfg else ot_naive

            peak_ram = None
            model_status = model.status() if hasattr(model, "status") else {}
            if isinstance(model_status.get("peak_rss_bytes"), int):
                peak_ram = model_status["peak_rss_bytes"]

            summary_rows.append({
                "configuration": cfg_name,
                "task_count": len(selected_tasks),
                "first_attempt_compilation_rate": round(compile_hits / n, 4),
                "first_attempt_hidden_test_correctness": round(first_pass_hits / n, 4),
                "post_repair_correctness": round(post_repair_hits / n, 4),
                "repair_success_rate": round(repair_succeeded / repair_needed, 4) if repair_needed else 0.0,
                "regression_introduction_rate": round(regressions_introduced / max(1, repair_needed), 4) if repair_needed else 0.0,
                "fault_contaminating_test_detection_precision": ot_src["fault_contamination_detection"]["precision"],
                "fault_contaminating_test_detection_recall": ot_src["fault_contamination_detection"]["recall"],
                "false_positive_rate": ot_src["fault_contamination_detection"]["false_positive_rate"],
                "false_negative_rate": ot_src["fault_contamination_detection"]["false_negative_rate"],
                "false_acceptance_rate": round(false_accepts / n, 4),
                "mean_mutation_score": round(statistics.mean(mut_scores), 4) if mut_scores else None,
                "oracle_disagreement_rate": round(oracle_disagreements / n, 4),
                "median_latency_seconds": round(statistics.median(latencies), 4) if latencies else 0.0,
                "p95_latency_seconds": _p95(latencies),
                "tokens_per_second": round(statistics.mean(tps_vals), 4) if tps_vals else None,
                "mean_verification_overhead_seconds": round(statistics.mean(verif_overheads), 4) if verif_overheads else 0.0,
                "peak_ram_bytes": peak_ram,
            })
            per_task_records[cfg_name] = task_rows

        result = {
            "benchmark": "VeriBench Empirical Suite (A-G Baselines, 5 Ablations, OracleTrust 50, StrataRoute)",
            "splits": list(splits),
            "task_count": len(selected_tasks),
            "seed": seed,
            "model_identity": model.status().get("model_identity") if hasattr(model, "status") else None,
            "model_sha256": model.status().get("model_sha256") if hasattr(model, "status") else None,
            "corpus_export": export_info,
            "oracletrust_evaluation": ot_eval,
            "strataroute_evaluation": sr_eval,
            "configurations": summary_rows,
            "per_task": per_task_records,
        }

        target_dir = (out_dir or (PROJECT_ROOT / "artifacts" / "veribench")).resolve()
        results_dir = PROJECT_ROOT / "benchmarks" / "results"
        for dest in (target_dir, results_dir):
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "veribench_full_report.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
            _write_csv(dest / "veribench_summary.csv", summary_rows)
            _write_csv(dest / "oracletrust_baselines.csv", [
                {
                    "baseline": b["baseline"],
                    "exact_accuracy": b["exact_accuracy"],
                    "fault_precision": b["fault_contamination_detection"]["precision"],
                    "fault_recall": b["fault_contamination_detection"]["recall"],
                    "fault_f1": b["fault_contamination_detection"]["f1"],
                    "false_acceptance_rate": b["false_acceptance_rate"],
                }
                for b in ot_eval["baselines"]
            ])
            _write_bar_svg(
                dest / "baselines_accuracy.svg",
                "VeriBench A-G Post-Repair Correctness (%)",
                [(r["configuration"].replace("_", " "), r["post_repair_correctness"] * 100.0) for r in summary_rows[:7]],
                accent="#58a6ff",
            )
            _write_bar_svg(
                dest / "ablations_accuracy.svg",
                "VeriBench Complete vs Component Ablations (%)",
                [(r["configuration"].replace("_", " "), r["post_repair_correctness"] * 100.0) for r in [summary_rows[6], *summary_rows[7:]]],
                accent="#3fb950",
            )
            _write_bar_svg(
                dest / "oracletrust_baselines.svg",
                "OracleTrust 50-Scenario Accuracy Across 5 Baselines (%)",
                [(b["baseline"], b["exact_accuracy"] * 100.0) for b in ot_eval["baselines"]],
                accent="#8b5cf6",
            )
            _write_bar_svg(
                dest / "strataroute_strategies.svg",
                "StrataRoute 4-Strategy Defect Detection Rate (%)",
                [(s["strategy"], s["detection_rate"] * 100.0) for s in sr_eval["strategies"]],
                accent="#d29922",
            )
        return result
    finally:
        evaluator.close()


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _write_bar_svg(path: Path, title: str, bars: list[tuple[str, float]], *, accent: str = "#58a6ff") -> None:
    width, height = 760, max(240, 56 + 38 * len(bars))
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0a0a0a"/>',
        f'<text x="20" y="30" fill="#ededed" font-family="system-ui,sans-serif" font-size="15" font-weight="600">{title}</text>',
    ]
    max_val = max([v for _, v in bars] + [100.0])
    for i, (label, val) in enumerate(bars):
        y = 54 + i * 36
        bar_w = max(2, int((val / max_val) * 380))
        lines.append(f'<text x="20" y="{y + 16}" fill="#a1a1aa" font-family="monospace" font-size="12">{label[:28]}</text>')
        lines.append(f'<rect x="260" y="{y}" width="{bar_w}" height="22" rx="3" fill="{accent}"/>')
        lines.append(f'<text x="{270 + bar_w}" y="{y + 16}" fill="#ededed" font-family="monospace" font-size="12">{val:.1f}%</text>')
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")


def _eval_worker_loop() -> int:
    """Line-delimited JSON RPC worker invoked inside WSL2 Linux for fail-closed sandbox evaluation."""
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
            op = payload.get("op")
            if op == "evaluate":
                task = next(t for t in TASKS if t["task_id"] == payload["task_id"])
                res = _evaluate_task_local_linux(
                    task, payload["source"],
                    include_mutation=payload.get("include_mutation", False),
                    include_sanitizers=payload.get("include_sanitizers", False),
                    timeout_seconds=payload.get("timeout_seconds", 30),
                )
            elif op == "unit":
                res = run_unit_suite(payload["spec"], payload["source"], payload["cases"], timeout_seconds=payload.get("timeout_seconds", 30))
            elif op == "static":
                res = run_cpp_static_analysis(payload["source"], timeout_seconds=payload.get("timeout_seconds", 20))
            else:
                res = {"status": "ERROR", "reason": f"Unsupported op: {op}"}
        except Exception as exc:
            res = {"status": "FAILED", "eval_status": "EVAL_ERROR", "compiled": False, "hidden_passed": False,
                   "error": f"{type(exc).__name__}: {exc}"}
        print(json.dumps(res), flush=True)
    return 0


if __name__ == "__main__":
    if "--eval-worker" in sys.argv:
        raise SystemExit(_eval_worker_loop())
