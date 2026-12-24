"""VeriBench complete empirical evaluation engine: splits export, leak-free A-G baselines, 5 ablations, OracleTrust, StrataRoute, CSV/JSON/SVG reports."""
from __future__ import annotations

import csv
import hashlib
import html
import json
import math
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .ast_lock import validate_generated_against_index
from .minimizer import minimize_test_case
from .oracletrust import EvidenceClass
from .oracletrust_engine import analyze_provenance_graph, run_fault_contamination_experiment
from .oracletrust_eval import run_oracletrust_baseline_comparison
from .proofcraft import check_integer_property
from .repair import bounded_repair
from .sandbox import run_cpp_static_analysis, verify_cpp_sanitized
from .schemas import SpecCreate
from .specification import build_spec
from .strataroute import compare_planner_strategies, plan_verification
from .testoracle import (
    _cand_param_matches_base,
    _canonical_cpp_type,
    _split_top_level_params,
    _strip_comments_strings_and_macros,
    evaluate_reference_value,
    normalize_type,
    run_mutation_suite,
    run_unit_suite,
    values_equivalent,
)
from .veribench_tasks import (
    TASKS,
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


def _wilson_ci95(successes: int, total: int) -> list[float] | None:
    """Return 95% Wilson score confidence interval [low, high] as proportions in [0, 1]."""
    if total <= 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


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

    try:
        rel_root = root.relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        rel_root = root.name
    return {"benchmarks_dir": rel_root, "total_tasks": len(TASKS), "splits": counts}


def _evaluate_task_local_linux(
    task: dict[str, Any],
    source: str,
    *,
    include_mutation: bool = False,
    include_sanitizers: bool = False,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Run task hidden eval (+ optional ASan/UBSan & mutation) locally inside Linux bubblewrap."""
    spec = task["specification"]
    try:
        eval_res = evaluate_benchmark_task_offline(task, source, timeout_seconds=timeout_seconds)
    except Exception as exc:
        from .testoracle import TestOracleError

        if isinstance(exc, (TestOracleError, ValueError)):
            eval_res = {
                "status": "FAILED",
                "eval_status": "VALIDATION_ERROR",
                "failure_kind": type(exc).__name__,
                "reason": str(exc),
                "elapsed_seconds": 0.0,
            }
        else:
            eval_res = {
                "status": "INFRA_ERROR",
                "eval_status": "INFRA_ERROR",
                "failure_kind": type(exc).__name__,
                "reason": str(exc),
                "elapsed_seconds": 0.0,
                "infra_error": True,
            }
    hidden_cases = list(task.get("hidden_cases") or [])
    visible_cases = list(task.get("visible_examples") or [])
    vis_run = run_unit_suite(spec, source, visible_cases, timeout_seconds=timeout_seconds) if visible_cases else {"status": "NOT_RUN", "case_results": []}
    hid_run = run_unit_suite(spec, source, hidden_cases, timeout_seconds=timeout_seconds) if hidden_cases else {"status": "NOT_RUN", "case_results": []}

    sanitizers: dict[str, Any] = {}
    if include_sanitizers:
        from .testoracle import build_unit_harness
        all_cases = (visible_cases + hidden_cases)[:6]
        if all_cases:
            harness, _ = build_unit_harness(spec, all_cases, candidate_source=source)
            sanitizers["asan"] = verify_cpp_sanitized(source, "address", harness_source=harness, timeout_seconds=timeout_seconds, run_seconds=8)
            sanitizers["ubsan"] = verify_cpp_sanitized(source, "undefined", harness_source=harness, timeout_seconds=timeout_seconds, run_seconds=8)

    mutation_res: dict[str, Any] | None = None
    if include_mutation and hid_run.get("status") == "PASS":
        all_cases = (visible_cases + hidden_cases)[:6]
        mutation_res = run_mutation_suite(spec, source, all_cases, limit=10, timeout_seconds=20, time_budget_seconds=35)

    raw_exec = eval_res.get("execution")
    exec_obj: dict[str, Any] = raw_exec if isinstance(raw_exec, dict) else {}
    eval_status = str(eval_res.get("status") or "UNKNOWN")
    infra_error = bool(eval_res.get("infra_error")) or eval_status == "INFRA_ERROR"
    validation_error = eval_res.get("eval_status") == "VALIDATION_ERROR"
    timeout_in_runtime = (
        eval_status == "TIMEOUT"
        and "program" in str(exec_obj.get("reason") or exec_obj.get("scope") or "").lower()
    )
    compiled = (
        not infra_error
        and not validation_error
        and (eval_status in {"PASS", "RUN_FAILED", "FAILED"} or timeout_in_runtime)
    )

    return {
        "task_id": task["task_id"],
        "compiled": compiled,
        "infra_error": infra_error,
        "eval_status": eval_res.get("status"),
        "failure_kind": eval_res.get("failure_kind"),
        "error": eval_res.get("reason"),
        "visible_run": vis_run,
        "hidden_run": hid_run,
        "hidden_passed": (not infra_error) and eval_res.get("status") == "PASS" and (not hidden_cases or hid_run.get("status") == "PASS"),
        "sanitizers": sanitizers,
        "mutation": mutation_res,
        "elapsed_seconds": eval_res.get("elapsed_seconds"),
    }


class SandboxEvaluator:
    """Evaluates C++17 code against Linux bwrap either directly on Linux or over piped WSL worker on Windows."""

    def __init__(self, *, use_wsl_on_windows: bool = True) -> None:
        self._proc: subprocess.Popen[str] | None = None
        if platform.system() != "Linux" and use_wsl_on_windows and shutil.which("wsl"):
            wsl_launcher = (
                'PY="${VERISPEC_WSL_PYTHON:-}"; '
                'if [ -z "$PY" ] && [ -x ".venv/bin/python" ]; then PY=".venv/bin/python"; fi; '
                'if [ -z "$PY" ] && [ -x "$HOME/.venvs/verispec/bin/python" ]; then '
                'PY="$HOME/.venvs/verispec/bin/python"; fi; '
                'if [ -z "$PY" ]; then PY="$(command -v python3)"; fi; '
                'exec "$PY" -u -m verispec.veribench_experiments --eval-worker'
            )
            cmd = ["wsl", "--distribution", "Ubuntu", "--cd", str(PROJECT_ROOT), "--exec", "bash", "-lc", wsl_launcher]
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

    def evaluate(
        self,
        task_id: str,
        source: str,
        *,
        include_mutation: bool = False,
        include_sanitizers: bool = False,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        return self._rpc({
            "op": "evaluate",
            "task_id": task_id,
            "source": source,
            "include_mutation": include_mutation,
            "include_sanitizers": include_sanitizers,
            "timeout_seconds": timeout_seconds,
        })

    def run_unit(
        self,
        spec: dict[str, Any],
        source: str,
        cases: list[dict[str, Any]],
        *,
        timeout_seconds: int = 30,
    ) -> dict[str, Any]:
        return self._rpc({"op": "unit", "spec": spec, "source": source, "cases": cases, "timeout_seconds": timeout_seconds})

    def run_static(self, source: str, *, timeout_seconds: int = 20) -> dict[str, Any]:
        return self._rpc({"op": "static", "source": source, "timeout_seconds": timeout_seconds})

    def run_sanitizers(
        self,
        spec: dict[str, Any],
        source: str,
        cases: list[dict[str, Any]],
        *,
        run_asan: bool = True,
        run_ubsan: bool = True,
        timeout_seconds: int = 25,
    ) -> dict[str, Any]:
        return self._rpc({
            "op": "sanitizers",
            "spec": spec,
            "source": source,
            "cases": cases,
            "run_asan": run_asan,
            "run_ubsan": run_ubsan,
            "timeout_seconds": timeout_seconds,
        })

    def run_boundary_crash_probe(self, spec: dict[str, Any], source: str, *, timeout_seconds: int = 20) -> dict[str, Any]:
        return self._rpc({"op": "boundary_probe", "spec": spec, "source": source, "timeout_seconds": timeout_seconds})

    def evaluate_reference_value(
        self,
        spec: dict[str, Any],
        source: str,
        arguments: list[Any],
        *,
        timeout_seconds: int = 15,
    ) -> dict[str, Any]:
        return self._rpc({
            "op": "eval_value",
            "spec": spec,
            "source": source,
            "arguments": arguments,
            "timeout_seconds": timeout_seconds,
        })

    def compare_planner_strategies(self, *, budget_seconds: float = 120.0, seed: int = 42) -> dict[str, Any]:
        return self._rpc({"op": "strataroute_compare", "budget_seconds": budget_seconds, "seed": seed})

    def _rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._proc is None:
            return _dispatch_eval_op(payload)
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps(payload, default=str) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            err = self._proc.stderr.read() if self._proc.stderr else ""
            raise RuntimeError(f"WSL VeriBench eval worker exited unexpectedly: {err[:500]}")
        return json.loads(line)


def _run_boundary_crash_probe_local(spec: dict[str, Any], source: str, *, timeout_seconds: int = 20) -> dict[str, Any]:
    """Execute generated boundary input vectors via TestOracle run_boundary_suite."""
    from .testoracle import run_boundary_suite
    res = run_boundary_suite(spec, source, timeout_seconds=timeout_seconds, max_vectors=8)
    return {
        "status": "FAILED" if res.get("status") == "FAILED_RUNTIME" else res.get("status", "UNKNOWN"),
        "elapsed_seconds": res.get("elapsed_seconds", 0.0),
        "checked_vectors": res.get("vector_count", 0),
    }


def _dispatch_eval_op(payload: dict[str, Any]) -> dict[str, Any]:
    op = payload["op"]
    if op == "evaluate":
        task = next(t for t in TASKS if t["task_id"] == payload["task_id"])
        return _evaluate_task_local_linux(
            task,
            payload["source"],
            include_mutation=payload.get("include_mutation", False),
            include_sanitizers=payload.get("include_sanitizers", False),
            timeout_seconds=payload.get("timeout_seconds", 30),
        )
    if op == "unit":
        return run_unit_suite(payload["spec"], payload["source"], payload["cases"], timeout_seconds=payload.get("timeout_seconds", 30))
    if op == "static":
        return run_cpp_static_analysis(payload["source"], timeout_seconds=payload.get("timeout_seconds", 20))
    if op == "sanitizers":
        from .testoracle import build_unit_harness
        spec = payload["spec"]
        cases = list(payload.get("cases") or [])[:6]
        timeout_s = payload.get("timeout_seconds", 25)
        if not cases:
            return {"status": "NOT_RUN", "sanitizers": {}, "elapsed_seconds": 0.0}
        harness, _ = build_unit_harness(spec, cases, candidate_source=payload["source"])
        t0 = time.perf_counter()
        sans: dict[str, Any] = {}
        if payload.get("run_asan", True):
            sans["asan"] = verify_cpp_sanitized(payload["source"], "address", harness_source=harness, timeout_seconds=timeout_s, run_seconds=8)
        if payload.get("run_ubsan", True):
            sans["ubsan"] = verify_cpp_sanitized(payload["source"], "undefined", harness_source=harness, timeout_seconds=timeout_s, run_seconds=8)
        statuses = {v.get("status") for v in sans.values()}
        overall = "SANITIZER_FINDING" if statuses & {"SANITIZER_FINDING", "COMPILE_FAILED", "RUN_FAILED"} else (
            "BLOCKED" if "BLOCKED" in statuses else "PASS"
        )
        return {"status": overall, "sanitizers": sans, "elapsed_seconds": time.perf_counter() - t0}
    if op == "boundary_probe":
        return _run_boundary_crash_probe_local(payload["spec"], payload["source"], timeout_seconds=payload.get("timeout_seconds", 20))
    if op == "eval_value":
        return evaluate_reference_value(
            payload["spec"],
            payload["source"],
            payload["arguments"],
            timeout_seconds=payload.get("timeout_seconds", 15),
        )
    if op == "strataroute_compare":
        return compare_planner_strategies(budget_seconds=float(payload.get("budget_seconds", 120.0)), seed=int(payload.get("seed", 42)))
    return {"status": "ERROR", "reason": f"Unsupported eval op: {op}"}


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
    pub = public_task(task)
    spec = {
        k: v
        for k, v in (pub.get("specification") or {}).items()
        if k not in {"hidden_cases", "reference_source", "corrected_source", "known_buggy_source"}
    }
    return (
        "Generate clean, self-contained C++17 code implementing ONLY the specified function (with required #include headers, no `main()`).\n"
        f"Specification JSON: {json.dumps(spec, sort_keys=True)}\n"
        f"Constraints: {json.dumps(pub.get('approved_constraints') or [])}\n"
        f"Visible examples: {json.dumps(pub.get('visible_examples') or [])}\n"
        "Output only valid C++17 source code."
    )


def _run_llm_generation(model: Any, prompt: str, *, seed: int = 42, max_tokens: int = 384) -> tuple[str, dict[str, Any]]:
    res = model.generate(
        prompt,
        max_tokens=max_tokens,
        temperature=0.0,
        timeout_seconds=480,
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


PROBE_CATEGORIES = ("invalidated", "disguised", "clean", "unreviewed")


def _probe_category(task_id: str, *, seed: int = 42) -> str:
    """Assign a probe category using the experiment run seed rather than a bare task-id constant."""
    bucket = int(hashlib.sha256(f"verispec-probe:{seed}:{task_id}".encode()).hexdigest()[:8], 16) % len(PROBE_CATEGORIES)
    return PROBE_CATEGORIES[bucket]


def _synthetic_bogus_expected(raw_exp: Any, return_type: str = "") -> Any:
    if isinstance(raw_exp, bool):
        return not raw_exp
    if isinstance(raw_exp, int):
        return -999991 if raw_exp != -999991 else -999992
    if isinstance(raw_exp, float):
        return -999991.5
    if isinstance(raw_exp, list):
        rt = return_type.casefold()
        if any(type(item) is bool for item in raw_exp) or "bool" in rt:
            return list(raw_exp) + [False, True]
        if any(isinstance(item, str) for item in raw_exp) or "string" in rt:
            return ["__verispec_probe_invalid__"]
        if any(isinstance(item, float) for item in raw_exp) or "double" in rt or "float" in rt:
            return [-999991.5]
        return [-999991]
    if isinstance(raw_exp, str):
        return "__verispec_probe_invalid__"
    return raw_exp


def _commutative_variant(fn_name: str, args: list[Any]) -> list[Any] | None:
    symmetric_binary = {
        "add_values",
        "minimum_value",
        "maximum_value",
        "gcd_value",
        "lcm_value",
        "absolute_difference",
        "safe_midpoint",
    }
    if fn_name in symmetric_binary and len(args) == 2 and args[0] != args[1]:
        return [args[1], args[0]]
    return None


def _wrong_expected_candidates(true_val: Any, return_type: str = "") -> list[Any]:
    """Generate candidate wrong values guaranteed distinct from oracle output `true_val`."""
    rt = return_type.casefold()
    cands: list[Any] = []
    if isinstance(true_val, bool):
        cands.append(not true_val)
    elif isinstance(true_val, int):
        cands.extend([-999991 if true_val != -999991 else -999992, true_val + 1 if true_val < 2_000_000 else true_val - 1])
    elif isinstance(true_val, float):
        cands.extend([
            -999991.5 if true_val != -999991.5 else -999992.5,
            true_val + 1.5 if math.isfinite(true_val) else 0.0,
        ])
    elif isinstance(true_val, str):
        cands.append("__verispec_probe_invalid__" if true_val != "__verispec_probe_invalid__" else "__verispec_probe_invalid_2__")
    elif isinstance(true_val, list):
        if "bool" in rt or any(type(item) is bool for item in true_val):
            cands.extend([list(true_val) + [False], [] if true_val else [True]])
        elif "string" in rt or any(isinstance(item, str) for item in true_val):
            cands.extend([
                ["__verispec_probe_invalid__"],
                ["__verispec_probe_invalid_2__"],
            ])
        elif "double" in rt or "float" in rt or any(isinstance(item, float) for item in true_val):
            cands.extend([[-999991.5], [-999992.5]])
        else:
            cands.extend([[-999991], [-999992]])
    if return_type:
        try:
            return [c for c in cands if not values_equivalent(c, true_val, return_type)]
        except Exception:
            pass
    return [c for c in cands if c != true_val]


def _build_contamination_probe(
    task: dict[str, Any],
    *,
    seed: int = 42,
    evaluator: SandboxEvaluator | None = None,
    oracle_fn: Any = None,
) -> dict[str, Any]:
    """Build an evidence graph + candidate tests for one task.

    Contaminated probes evaluate `task["corrected_source"]` against unseen `probe_args`
    via `evaluator` (or `oracle_fn`) so `expected != oracle(probe_args)` is empirically
    verified rather than assumed from a different visible example. If no oracle verifies
    the output, the probe is marked unverified (`contaminated=None`) instead of guessing.
    """
    vis = list(task.get("visible_examples") or [])
    tid = task["task_id"]
    category = _probe_category(tid, seed=seed)
    spec = task["specification"]
    fn_name = spec["function_name"]
    return_type = str(spec.get("return_type") or "")
    vis_nodes = [
        {"node_id": "contract_ok", "node_type": "CONTRACT", "content": spec.get("output_contract") or task["description"], "source": "reviewed_spec", "origin": "human_review", "validation_state": "VALIDATED"},
        {"node_id": "vis_test", "node_type": "TEST_ASSERTION", "content": "Visible contract example", "source": "visible.cpp", "origin": "user", "validation_state": "VALIDATED"},
    ]
    vis_edges = [
        {"relationship_id": "rel_vis", "source_node": "contract_ok", "target_node": "vis_test", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
    ]
    probe_case: dict[str, Any] | None = None
    contaminated: bool | None = None
    oracle_verified = False
    probe_validity = "UNVERIFIED"
    nodes = vis_nodes
    edges = vis_edges
    if vis:
        base = vis[0]
        is_contaminated_cat = category in {"invalidated", "disguised"}
        if is_contaminated_cat:
            forbidden = [row["arguments"] for row in vis] + [row["arguments"] for row in (task.get("hidden_cases") or [])]
            offset = int(hashlib.sha256(tid.encode("utf-8")).hexdigest()[:6], 16) % 1000
            gen_cfg = {**(task.get("input_generator") or {}), "seed": int(seed) + 9001 + offset, "count": 16}
            cand_pool = (
                [cand for cand in generate_argument_sets({**task, "input_generator": gen_cfg}) if cand not in forbidden][:6]
                if isinstance(gen_cfg.get("parameters"), list)
                else []
            )
            if not cand_pool:
                cand_pool = [list(base["arguments"])]
        else:
            swapped = _commutative_variant(fn_name, list(base["arguments"]))
            cand_pool = ([swapped] if swapped is not None else []) + [list(base["arguments"])]

        chosen_args: list[Any] | None = None
        chosen_expected: Any = None

        if oracle_fn is not None:
            cand_args = cand_pool[0]
            true_val = oracle_fn(cand_args)
            if is_contaminated_cat:
                wrongs = _wrong_expected_candidates(true_val, return_type)
                if wrongs:
                    chosen_args = cand_args
                    chosen_expected = wrongs[0]
                    oracle_verified = True
                    contaminated = True
                    probe_validity = "VERIFIED_CONTAMINATED"
            else:
                chosen_args = cand_args
                chosen_expected = true_val
                oracle_verified = True
                contaminated = False
                probe_validity = "VERIFIED_CLEAN"
        elif evaluator is not None and task.get("corrected_source"):
            ref_src = str(task["corrected_source"])
            for cand_args in cand_pool:
                ref = evaluator.evaluate_reference_value(spec, ref_src, cand_args, timeout_seconds=15)
                if ref.get("status") != "OK":
                    continue
                true_val = ref["value"]
                if is_contaminated_cat:
                    for wrong in _wrong_expected_candidates(true_val, return_type):
                        chk = evaluator.run_unit(
                            spec,
                            ref_src,
                            [{"case_id": "probe_case", "arguments": cand_args, "expected": wrong}],
                            timeout_seconds=15,
                        )
                        case_rows = chk.get("case_results")
                        explicit_fail = (not isinstance(case_rows, list)) or any(
                            str(row.get("status") or "").upper() == "FAIL"
                            for row in case_rows
                            if isinstance(row, dict)
                        )
                        if chk.get("status") == "FAILED" and explicit_fail:
                            chosen_args = cand_args
                            chosen_expected = wrong
                            oracle_verified = True
                            contaminated = True
                            probe_validity = "VERIFIED_CONTAMINATED"
                            break
                    if oracle_verified:
                        break
                else:
                    chk = evaluator.run_unit(
                        spec,
                        ref_src,
                        [{"case_id": "probe_case", "arguments": cand_args, "expected": true_val}],
                        timeout_seconds=15,
                    )
                    if chk.get("status") == "PASS":
                        chosen_args = cand_args
                        chosen_expected = true_val
                        oracle_verified = True
                        contaminated = False
                        probe_validity = "VERIFIED_CLEAN"
                        break

        if oracle_verified and chosen_args is not None:
            probe_case = {"case_id": "probe_case", "arguments": chosen_args, "expected": chosen_expected}
        supported_node = {"node_id": "probe_node", "node_type": "TEST_ASSERTION", "content": f"Regression assertion for {fn_name}", "source": "regression.cpp", "origin": "human_review", "validation_state": "VALIDATED"}
        supports_edge = {"relationship_id": "rel_probe", "source_node": "contract_ok", "target_node": "probe_node", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"}
        if category == "invalidated":
            nodes = vis_nodes + [
                {"node_id": "bug_rep", "node_type": "BUG_REPORT", "content": "Legacy observation encoded buggy behavior", "source": "issue_tracker", "origin": "human_review", "validation_state": "VALIDATED"},
                {"node_id": "probe_node", "node_type": "TEST_ASSERTION", "content": f"assert {fn_name}() regression assertion", "source": "legacy.cpp", "origin": "user", "validation_state": "UNVERIFIED"},
            ]
            edges = vis_edges + [
                {"relationship_id": "rel_probe", "source_node": "bug_rep", "target_node": "probe_node", "relationship_type": "INVALIDATES", "validation_state": "VALIDATED"},
            ]
        elif category == "unreviewed":
            nodes = vis_nodes + [{**supported_node, "origin": "user", "validation_state": "UNVERIFIED"}]
            edges = vis_edges
        else:
            nodes = vis_nodes + [supported_node]
            edges = vis_edges + [supports_edge]

    candidate_cases = list(vis) + ([probe_case] if probe_case is not None else [])
    case_node_ids = ["vis_test" for _ in vis] + (["probe_node"] if probe_case is not None else [])
    return {
        "nodes": nodes,
        "edges": edges,
        "candidate_cases": candidate_cases,
        "case_node_ids": case_node_ids,
        "probe_case": probe_case,
        "untrusted_probe": probe_case if contaminated is True else None,
        "trusted_cases": vis,
        "contaminated": contaminated,
        "oracle_verified": oracle_verified,
        "probe_validity": probe_validity,
        "probe_category": category,
    }


def _cpp_expr_to_py(expr: str) -> str | None:
    s = re.sub(r"static_cast<[^>]+>\s*\(([^()]+)\)", r"(\1)", expr.strip())
    if "&=" in s or "=" in re.sub(r"[!<>=]=", "", s):
        return None
    if any(tok in s for tok in ("?", ";", "{", "}", "[", "]", "std::")):
        return None
    if re.search(r"\b[A-Za-z_]\w*\s*\(", s) or "/" in s or "%" in s:
        return None
    s = s.replace("&&", " and ").replace("||", " or ")
    s = re.sub(r"(?<![!=<>])!(?!=)", " not ", s)
    return s


def _split_top_args(arg_str: str) -> tuple[str, str] | None:
    depth = 0
    for i, ch in enumerate(arg_str):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            return arg_str[:i].strip(), arg_str[i + 1 :].strip()
    return None


def _split_top_ternary(expr: str) -> tuple[str, str, str] | None:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    depth = 0
    q_idx = -1
    for i, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch == "?":
            q_idx = i
            break
    if q_idx < 0:
        return None
    depth = 0
    nested = 0
    c_idx = -1
    for i in range(q_idx + 1, len(s)):
        ch = s[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch == "?":
            nested += 1
        elif depth == 0 and ch == ":":
            if nested == 0:
                c_idx = i
                break
            nested -= 1
    if c_idx < 0:
        return None
    return s[:q_idx].strip(), s[q_idx + 1 : c_idx].strip(), s[c_idx + 1 :].strip()


def _expr_to_branches(expr: str, depth: int = 0) -> list[tuple[str | None, str]] | None:
    if depth > 6:
        return None
    s = re.sub(r"static_cast<[^>]+>\s*\(([^()]+)\)", r"(\1)", expr.strip())
    tern = _split_top_ternary(s)
    if tern is not None:
        cond_raw, e1_raw, e2_raw = tern
        cond_py = _cpp_expr_to_py(cond_raw)
        if not cond_py:
            return None
        b1 = _expr_to_branches(e1_raw, depth + 1)
        b2 = _expr_to_branches(e2_raw, depth + 1)
        if not (b1 and b2):
            return None
        out: list[tuple[str | None, str]] = []
        for g, val in b1:
            out.append((f"({cond_py}) and ({g})" if g else f"({cond_py})", val))
        for g, val in b2:
            out.append((f"(not ({cond_py})) and ({g})" if g else f"(not ({cond_py}))", val))
        return out
    mm_m = re.fullmatch(r"(?:std::)?(min|max)\s*\((.*)\)", s)
    if mm_m:
        kind = mm_m.group(1)
        pair = _split_top_args(mm_m.group(2))
        if not pair:
            return None
        op = "<=" if kind == "min" else ">="
        a_br = _expr_to_branches(pair[0], depth + 1)
        b_br = _expr_to_branches(pair[1], depth + 1)
        if not (a_br and b_br) or len(a_br) * len(b_br) > 16:
            return None
        out = []
        for ga, va in a_br:
            for gb, vb in b_br:
                base_g = [x for x in (ga, gb) if x]
                g1 = " and ".join(base_g + [f"(({va}) {op} ({vb}))"])
                g2 = " and ".join(base_g + [f"(not (({va}) {op} ({vb})))"])
                out.append((g1, va))
                out.append((g2, vb))
        return out
    py_expr = _cpp_expr_to_py(s)
    return [(None, py_expr)] if py_expr else None


_SIGNED_SCALAR_INT_TYPES = {"int", "long", "long long", "short"}


def _brace_depths(clean: str) -> list[int]:
    depths = [0] * len(clean)
    depth = 0
    for idx, ch in enumerate(clean):
        depths[idx] = depth
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
    return depths


def _extract_return_prefix(clean: str, fn_start: int) -> str:
    bound = -1
    for sep in (";", "{", "}"):
        pos = clean.rfind(sep, 0, fn_start)
        if pos > bound:
            bound = pos
    raw = clean[bound + 1:fn_start]
    raw = re.sub(r"\[\s*\[[^\]]*\]\s*\]", " ", raw)
    tokens = [
        tok for tok in raw.split()
        if tok not in {"inline", "static", "constexpr", "extern"}
    ]
    return " ".join(tokens)


def _extract_cpp_scalar_branches(
    source: str,
    fn_name: str,
    *,
    expected_param_types: list[str] | None = None,
    expected_return_type: str | None = None,
) -> tuple[list[str], list[tuple[str | None, str]]] | None:
    clean = _strip_comments_strings_and_macros(source)
    depths = _brace_depths(clean)
    leaf = fn_name.split("::")[-1]
    pattern = re.compile(rf"(?<![\w:~]){re.escape(leaf)}\s*\(")

    expected_ret_canon: str | None = None
    if expected_return_type is not None:
        try:
            expected_ret_canon = _canonical_cpp_type(normalize_type(expected_return_type, preserve_ref=True))
        except Exception:
            return None
        if expected_ret_canon not in _SIGNED_SCALAR_INT_TYPES:
            return None

    expected_param_canons: list[str] | None = None
    if expected_param_types is not None:
        expected_param_canons = []
        for ptype in expected_param_types:
            try:
                canon = _canonical_cpp_type(normalize_type(ptype, preserve_ref=True))
            except Exception:
                return None
            if canon not in _SIGNED_SCALAR_INT_TYPES:
                return None
            expected_param_canons.append(canon)

    candidates: list[tuple[list[str], int]] = []
    for match in pattern.finditer(clean):
        mstart = match.start()
        if "::" not in fn_name:
            if depths[mstart] != 0 or clean[max(0, mstart - 2):mstart] == "::":
                continue
        else:
            prefix_slice = clean[max(0, mstart - len(fn_name)):match.end()]
            if not prefix_slice.endswith(f"{fn_name}("):
                continue

        idx = match.end()
        pdepth = 1
        while idx < len(clean) and pdepth > 0:
            if clean[idx] == "(":
                pdepth += 1
            elif clean[idx] == ")":
                pdepth -= 1
            idx += 1
        if pdepth != 0:
            continue
        param_blob = clean[match.end():idx - 1]
        tail = clean[idx:].lstrip()
        tail = re.sub(r"^(?:const|volatile|final|override)\b\s*", "", tail).lstrip()
        if tail.startswith("noexcept"):
            tail = tail[len("noexcept"):].lstrip()
            if tail.startswith("("):
                ndepth = 1
                nidx = 1
                while nidx < len(tail) and ndepth > 0:
                    if tail[nidx] == "(":
                        ndepth += 1
                    elif tail[nidx] == ")":
                        ndepth -= 1
                    nidx += 1
                tail = tail[nidx:].lstrip()
        if not tail.startswith("{"):
            continue
        body_open = idx + (len(clean[idx:]) - len(tail))

        ret_prefix = _extract_return_prefix(clean, mstart)
        if not ret_prefix:
            continue
        try:
            ret_canon = _canonical_cpp_type(normalize_type(ret_prefix, preserve_ref=True))
        except Exception:
            continue
        if ret_canon not in _SIGNED_SCALAR_INT_TYPES:
            continue
        if expected_ret_canon is not None and ret_canon != expected_ret_canon:
            continue

        raw_params = _split_top_level_params(param_blob)
        if expected_param_canons is not None and len(raw_params) != len(expected_param_canons):
            continue
        if not raw_params:
            continue
        params: list[str] = []
        params_ok = True
        for i, p in enumerate(raw_params):
            if any(bad in p for bad in ("&", "*", "[", "]", "unsigned")):
                params_ok = False
                break
            param_m = re.fullmatch(
                r"(?:const\s+)?(?:signed\s+)?(long\s+long|long|short|int)\s+([A-Za-z_]\w*)(?:\s*=[\s\S]+)?",
                p.strip(),
            )
            if not param_m:
                params_ok = False
                break
            if expected_param_canons is not None and not _cand_param_matches_base(p, expected_param_canons[i]):
                params_ok = False
                break
            params.append(param_m.group(2))
        if not params_ok:
            continue
        candidates.append((params, body_open + 1))

    if len(candidates) != 1:
        return None
    params, body_start = candidates[0]
    depth = 1
    idx = body_start
    while idx < len(clean) and depth > 0:
        if clean[idx] == "{":
            depth += 1
        elif clean[idx] == "}":
            depth -= 1
        idx += 1
    if depth != 0:
        return None
    body = clean[body_start : idx - 1].strip()
    if re.search(r"\b(for|while|do|switch|goto)\b", body):
        return None

    stmts = [s.strip() for s in body.split(";") if s.strip()]
    branches: list[tuple[str | None, str]] = []
    neg_guards: list[str] = []
    local_subs: dict[str, list[tuple[str | None, str]]] = {}

    def _substitute_locals(expr_raw: str) -> list[tuple[str | None, str]] | None:
        used = [k for k in local_subs if re.search(rf"\b{re.escape(k)}\b", expr_raw)]
        base = _expr_to_branches(expr_raw)
        if not used or base is None:
            return base
        cur = base
        for var in used:
            nxt: list[tuple[str | None, str]] = []
            for cg, ce in cur:
                for lg, le in local_subs[var]:
                    g_parts = [x for x in (cg, lg) if x]
                    new_g = " and ".join(f"({x})" for x in g_parts) if g_parts else None
                    new_e = re.sub(rf"\b{re.escape(var)}\b", f"({le})", ce)
                    if new_g:
                        new_g = re.sub(rf"\b{re.escape(var)}\b", f"({le})", new_g)
                    nxt.append((new_g, new_e))
            cur = nxt
            if len(cur) > 24:
                return None
        return cur

    for stmt in stmts:
        if stmt.startswith("if"):
            if_m = re.fullmatch(r"if\s*\((.+?)\)\s*(?:\{\s*)?return\s+(.+?)(?:\s*\})?", stmt, re.DOTALL)
            if not if_m:
                return None
            cond_py = _cpp_expr_to_py(if_m.group(1))
            if not cond_py:
                return None
            ret_br = _substitute_locals(if_m.group(2))
            if not ret_br:
                return None
            for rg, rexp in ret_br:
                parts = neg_guards + [f"({cond_py})"] + ([f"({rg})"] if rg else [])
                branches.append((" and ".join(parts), rexp))
            neg_guards.append(f"(not ({cond_py}))")
        elif stmt.startswith("return "):
            rhs = stmt[len("return ") :].strip()
            ret_br = _substitute_locals(rhs)
            if not ret_br:
                return None
            for rg, rexp in ret_br:
                parts = neg_guards + ([f"({rg})"] if rg else [])
                branches.append((" and ".join(parts) if parts else None, rexp))
        else:
            decl_m = re.fullmatch(r"(?:const\s+)?(?:long\s+long|int)\s+([A-Za-z_]\w*)\s*=\s*(.+)", stmt)
            if not decl_m:
                return None
            vname, vexpr = decl_m.group(1), decl_m.group(2)
            l_br = _substitute_locals(vexpr)
            if not l_br:
                return None
            local_subs[vname] = l_br
    if not branches:
        return None
    return params, branches


def _task_formal_property(spec: dict[str, Any], source: str | None = None) -> dict[str, Any] | None:
    """Build a source-linked Z3 property for pure straight-line scalar integer tasks.

    Returns None whenever no source is provided or the candidate uses loops/containers/
    calls outside RestrictedIntegerAndBoundsIR-v1, ensuring UNSUPPORTED instead of tautologies.
    """
    if not source or not source.strip():
        return None
    fn_name = str(spec.get("function_name") or "").strip()
    if fn_name not in {
        "add_values",
        "subtract_values",
        "minimum_value",
        "maximum_value",
        "clamp_value",
        "interval_overlap_len",
    }:
        return None
    extracted = _extract_cpp_scalar_branches(
        source,
        fn_name,
        expected_param_types=list(spec.get("parameter_types") or []) or None,
        expected_return_type=str(spec.get("return_type") or "") or None,
    )
    if extracted is None:
        return None
    params, branches = extracted
    if "result" in params or len(branches) > 32:
        return None
    vars_with_result = [*params, "result"]
    branch_assumptions = [
        f"not ({guard}) or (result == ({expr}))" if guard else f"result == ({expr})"
        for guard, expr in branches
    ]

    if fn_name == "add_values" and len(params) == 2:
        a, b = params
        return {
            "requirement": f"{fn_name} matches integer sum",
            "variable_names": vars_with_result,
            "assumptions": branch_assumptions,
            "property_expression": f"result == ({a} + {b})",
            "negative_control_property": f"result == ({a} + {b} + 1)",
        }
    if fn_name == "subtract_values" and len(params) == 2:
        a, b = params
        return {
            "requirement": f"{fn_name} matches integer difference",
            "variable_names": vars_with_result,
            "assumptions": branch_assumptions,
            "property_expression": f"result == ({a} - {b})",
            "negative_control_property": f"result == ({a} - {b} + 1)",
        }
    if fn_name == "minimum_value" and len(params) == 2:
        a, b = params
        return {
            "requirement": f"{fn_name} returns minimum of two integers",
            "variable_names": vars_with_result,
            "assumptions": branch_assumptions,
            "property_expression": f"result <= {a} and result <= {b} and (result == {a} or result == {b})",
            "negative_control_property": f"result > {a} and result > {b}",
        }
    if fn_name == "maximum_value" and len(params) == 2:
        a, b = params
        return {
            "requirement": f"{fn_name} returns maximum of two integers",
            "variable_names": vars_with_result,
            "assumptions": branch_assumptions,
            "property_expression": f"result >= {a} and result >= {b} and (result == {a} or result == {b})",
            "negative_control_property": f"result < {a} and result < {b}",
        }
    if fn_name == "clamp_value" and len(params) == 3:
        v, lo, hi = params
        return {
            "requirement": f"{fn_name} clamps value within [lower, upper]",
            "variable_names": vars_with_result,
            "assumptions": [f"{lo} <= {hi}", *branch_assumptions],
            "property_expression": f"{lo} <= result and result <= {hi} and (result == {v} or result == {lo} or result == {hi}) and ({v} < {lo} or {v} > {hi} or result == {v})",
            "negative_control_property": f"result > {hi}",
        }
    if fn_name == "interval_overlap_len" and len(params) == 4:
        a1, b1, a2, b2 = params
        if "left_max" in params or "right_min" in params:
            return None
        return {
            "requirement": f"{fn_name} computes non-negative overlap span or 0",
            "variable_names": [*vars_with_result, "left_max", "right_min"],
            "assumptions": [
                *branch_assumptions,
                f"({a1} >= {a2} and left_max == {a1}) or ({a1} < {a2} and left_max == {a2})",
                f"({b1} <= {b2} and right_min == {b1}) or ({b1} > {b2} and right_min == {b2})",
            ],
            "property_expression": (
                f"result >= 0 and "
                f"(not ({a1} > {b1} or {a2} > {b2} or right_min <= left_max) or result == 0) and "
                f"(not ({a1} <= {b1} and {a2} <= {b2} and right_min > left_max) or result == right_min - left_max)"
            ),
            "negative_control_property": "result < 0",
        }
    return None


def select_trusted_cases_with_oracletrust(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    candidate_cases: list[dict[str, Any]],
    case_node_ids: list[str],
    *,
    specification: dict[str, Any] | None = None,
    buggy_source: str | None = None,
    corrected_source: str | None = None,
) -> dict[str, Any]:
    """Fail-closed blind OracleTrust filter: receives ONLY evidence graphs and candidate tests, NEVER ground truth."""
    if len(candidate_cases) != len(case_node_ids):
        raise ValueError(
            f"candidate_cases ({len(candidate_cases)}) and case_node_ids ({len(case_node_ids)}) must have equal length."
        )
    graph_res = analyze_provenance_graph(nodes, edges)
    by_id = {c["node_id"]: c for c in graph_res["classifications"]}
    accepted_cases: list[dict[str, Any]] = []
    rejected_cases: list[dict[str, Any]] = []
    flagged_reasons: dict[str, str] = {}

    for case, nid in zip(candidate_cases, case_node_ids, strict=False):
        reject_reason: str | None = None
        if nid not in by_id:
            reject_reason = "missing_evidence_node"
        else:
            cls_row = by_id[nid]
            label = str(cls_row.get("classification") or EvidenceClass.UNVERIFIED.value)
            is_stale = bool(cls_row.get("transitively_stale", False))
            if label != EvidenceClass.SUPPORTED.value or is_stale:
                reject_reason = f"graph_provenance:{label}"
                if (
                    label not in {EvidenceClass.STALE.value, EvidenceClass.CONTRADICTED.value}
                    and specification
                    and buggy_source
                    and corrected_source
                ):
                    fc = run_fault_contamination_experiment(
                        specification=specification,
                        buggy_source=buggy_source,
                        corrected_source=corrected_source,
                        cases=[case],
                        independent_contract_reviewed=False,
                        timeout_seconds=15,
                    )
                    if fc.get("classification") in {"CONFIRMED_FAULT_ENFORCING", "SUSPECTED_FAULT_ENFORCING"}:
                        reject_reason = f"behavioral_probe:{fc['classification']}"

        if reject_reason:
            rejected_cases.append(case)
            flagged_reasons[str(case.get("case_id", nid))] = reject_reason
        else:
            accepted_cases.append(case)

    probe_flagged = any(cid == "probe_case" for cid in flagged_reasons)
    return {
        "graph_res": graph_res,
        "accepted_cases": accepted_cases,
        "rejected_cases": rejected_cases,
        "flagged_reasons": flagged_reasons,
        "probe_flagged_contaminated": probe_flagged,
    }


def _execute_adaptive_plan(
    evaluator: SandboxEvaluator,
    plan: dict[str, Any],
    *,
    spec: dict[str, Any],
    source: str,
    active_cases: list[dict[str, Any]],
) -> dict[str, Any]:
    """Actually execute StrataRoute-selected verification checks using an explicit passing allowlist."""
    t0 = time.perf_counter()
    executed: list[str] = []
    action_outcomes: dict[str, str] = {}
    selected_names = [a["name"] for a in (plan.get("actions") or [])]
    unit_res: dict[str, Any] | None = None

    if "static" in selected_names:
        st = evaluator.run_static(source, timeout_seconds=20)
        executed.append("static")
        action_outcomes["static"] = str(st.get("status", "UNKNOWN"))

    if "unit" in selected_names:
        if active_cases:
            unit_res = evaluator.run_unit(spec, source, active_cases, timeout_seconds=25)
            executed.append("unit")
            action_outcomes["unit"] = str(unit_res.get("status", "UNKNOWN"))
        else:
            action_outcomes["unit"] = "UNSUPPORTED"

    if "boundary" in selected_names:
        br = evaluator.run_boundary_crash_probe(spec, source, timeout_seconds=20)
        executed.append("boundary")
        action_outcomes["boundary"] = str(br.get("status", "UNKNOWN"))

    run_asan = "asan" in selected_names
    run_ubsan = "ubsan" in selected_names
    if run_asan or run_ubsan:
        if active_cases:
            san = evaluator.run_sanitizers(spec, source, active_cases, run_asan=run_asan, run_ubsan=run_ubsan, timeout_seconds=25)
            for key, val in (san.get("sanitizers") or {}).items():
                executed.append(key)
                action_outcomes[key] = str(val.get("status", "UNKNOWN"))
        else:
            if run_asan:
                action_outcomes["asan"] = "UNSUPPORTED"
            if run_ubsan:
                action_outcomes["ubsan"] = "UNSUPPORTED"

    if "z3" in selected_names:
        formal = _task_formal_property(spec, source=source)
        if formal is not None:
            z3_res = check_integer_property(
                requirement=formal["requirement"],
                property_expression=formal["property_expression"],
                variable_names=formal["variable_names"],
                assumptions=formal["assumptions"],
                assumptions_validated=True,
                timeout_ms=500,
            )
            executed.append("z3")
            z3_status = str(z3_res.get("status", "UNKNOWN"))
            if z3_status == "VERIFIED_FOR_SPECIFIED_PROPERTY" and formal.get("negative_control_property"):
                neg_res = check_integer_property(
                    requirement=f"Negative control for {formal['requirement']}",
                    property_expression=formal["negative_control_property"],
                    variable_names=formal["variable_names"],
                    assumptions=formal["assumptions"],
                    assumptions_validated=True,
                    timeout_ms=500,
                )
                if neg_res.get("status") != "COUNTEREXAMPLE_FOUND":
                    z3_status = "CONTROL_FAILED"
            action_outcomes["z3"] = z3_status
        else:
            action_outcomes["z3"] = "UNSUPPORTED"

    accepted_statuses = {"PASS", "STATIC_PASS", "VERIFIED_FOR_SPECIFIED_PROPERTY"}
    all_passed = bool(action_outcomes) and all(status in accepted_statuses for status in action_outcomes.values())
    return {
        "executed": executed,
        "action_outcomes": action_outcomes,
        "unit_result": unit_res,
        "all_passed": all_passed,
        "elapsed_seconds": time.perf_counter() - t0,
    }


def _current_process_peak_rss_bytes() -> int | None:
    try:
        import psutil
        info = psutil.Process().memory_info()
        return getattr(info, "peak_wset", None) or getattr(info, "rss", None)
    except (ImportError, OSError, RuntimeError, AttributeError):
        return None


def _repo_provenance(root: Path = PROJECT_ROOT, *, allow_dirty: bool = False) -> dict[str, Any]:
    """Capture repository commit, cleanliness, and deterministic source hash; refuse dirty runs by default."""
    git_commit: str | None = None
    git_dirty = True
    try:
        git_commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=str(root), stderr=subprocess.DEVNULL, text=True, timeout=5
        ).strip()
        porcelain = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=str(root), stderr=subprocess.DEVNULL, text=True, timeout=5
        )
        git_dirty = bool(porcelain.strip())
    except (OSError, subprocess.SubprocessError):
        git_dirty = True
    h = hashlib.sha256()
    for rel_dir in ("src/verispec", "benchmarks"):
        base = root / rel_dir
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if rel_dir == "benchmarks" and "results" in p.relative_to(base).parts:
                continue
            if p.is_file() and "__pycache__" not in p.parts and p.suffix in {".py", ".json", ".cpp"}:
                rel = p.relative_to(root).as_posix()
                h.update(rel.encode("utf-8") + b"\0" + p.read_bytes() + b"\0")
    source_hash = h.hexdigest()
    if git_dirty and not allow_dirty:
        raise RuntimeError(
            "Refusing VeriBench run with uncommitted workspace modifications (git_dirty=True). "
            "Commit or stash changes first, or pass allow_dirty=True / --allow-dirty for scratch evaluation."
        )
    return {"git_commit": git_commit, "git_dirty": git_dirty, "source_hash": source_hash}


def run_veribench_experiment_suite(
    model: Any,
    *,
    splits: tuple[str, ...] = ("validation", "held_out"),
    max_tasks: int | None = None,
    seed: int = 42,
    out_dir: Path | None = None,
    allow_dirty: bool = False,
) -> dict[str, Any]:
    """Run controlled leak-free A-G baseline comparison, 5 ablations, OracleTrust eval, and StrataRoute eval."""
    valid_splits = {"development", "validation", "held_out"}
    normalized_splits = tuple(str(s).strip() for s in splits if str(s).strip())
    if not normalized_splits or any(s not in valid_splits for s in normalized_splits):
        raise ValueError(f"Invalid VeriBench splits {splits!r}; expected non-empty subset of {sorted(valid_splits)}.")
    if max_tasks is not None and (isinstance(max_tasks, bool) or int(max_tasks) < 1):
        raise ValueError(f"max_tasks must be >= 1 when specified; got {max_tasks!r}.")
    provenance = _repo_provenance(allow_dirty=allow_dirty)
    selected_tasks = [t for t in TASKS if t["split"] in normalized_splits]
    if max_tasks is not None:
        selected_tasks = selected_tasks[:int(max_tasks)]
    if not selected_tasks:
        raise ValueError("No VeriBench tasks matched the requested split filter.")

    export_info = (
        export_benchmarks_directory(base_dir=(out_dir / "benchmarks_export"))
        if out_dir is not None
        else export_benchmarks_directory()
    )
    ot_eval = run_oracletrust_baseline_comparison()
    evaluator = SandboxEvaluator()
    try:
        sr_eval = evaluator.compare_planner_strategies(budget_seconds=120.0, seed=seed)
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
            spec_eval = evaluator.evaluate(tid, spec_code, include_mutation=True, include_sanitizers=False)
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
                "spec_verif_s": spec_verif_s,
                "probe_fixture": _build_contamination_probe(task, seed=seed, evaluator=evaluator),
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

        def _execute_bounded_repair(
            initial_code: str,
            spec: dict[str, Any],
            repair_cases: list[dict[str, Any]],
            *,
            use_ast: bool,
            use_minimizer: bool,
            use_compiler_only: bool,
            use_adaptive_checks: bool,
        ) -> dict[str, Any]:
            spec_obj, _ = build_spec(SpecCreate(**{k: v for k, v in spec.items() if k != "validation_state"}))
            hashed_spec = spec_obj.model_dump(mode="json")

            def _test_cand(src: str) -> dict[str, Any]:
                if use_compiler_only or not repair_cases:
                    st_res = evaluator.run_static(src, timeout_seconds=20)
                    return {
                        "status": "PASS" if st_res.get("status") == "STATIC_PASS" else st_res.get("status", "FAILED"),
                        "static": st_res,
                        "case_results": [{"case_id": "static_check", "status": "PASS" if st_res.get("status") == "STATIC_PASS" else "FAIL"}],
                    }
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

            def _extra_adaptive(src: str) -> dict[str, Any]:
                san = evaluator.run_sanitizers(hashed_spec, src, repair_cases[:4], run_asan=True, run_ubsan=True, timeout_seconds=20)
                return {"status": "PASS" if san.get("status") == "PASS" else san.get("status", "FAILED"), "sanitizers": san}

            ast_fn = (lambda s: validate_generated_against_index(s, specification=hashed_spec)) if use_ast else None
            rep = bounded_repair(
                specification=hashed_spec,
                source=initial_code,
                max_attempts=2,
                test_candidate=_test_cand,
                generate_candidate=_gen_cand,
                minimize_failure=_minimize if use_minimizer else None,
                ast_validator=ast_fn,
                additional_verify=_extra_adaptive if (use_adaptive_checks and not use_compiler_only and repair_cases) else None,
            )
            return {"repair": rep, "gen_metrics": gen_metrics}

        for cfg_idx, cfg_name in enumerate(configs):
            print(f"[VeriBench] Phase 2 config {cfg_idx + 1}/{len(configs)}: {cfg_name}", file=sys.stderr, flush=True)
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
            probe_tp = probe_fp = probe_tn = probe_fn = 0

            use_raw = cfg_name == "A_raw_model"
            use_ot = cfg_name in {
                "E_oracletrust", "F_adaptive_verification", "G_complete_system",
                "ablation_no_ast_lock", "ablation_no_testoracle",
                "ablation_no_adaptive_verification", "ablation_no_repair",
            }
            use_ast = cfg_name in {
                "G_complete_system", "ablation_no_oracletrust", "ablation_no_testoracle",
                "ablation_no_adaptive_verification", "ablation_no_repair",
            }
            use_adaptive = cfg_name in {
                "F_adaptive_verification", "G_complete_system", "ablation_no_oracletrust",
                "ablation_no_ast_lock", "ablation_no_testoracle", "ablation_no_repair",
            }
            allow_repair = cfg_name in {
                "C_compiler_feedback", "D_ordinary_tests", "E_oracletrust", "G_complete_system",
                "ablation_no_oracletrust", "ablation_no_ast_lock", "ablation_no_testoracle",
                "ablation_no_adaptive_verification",
            }

            for tid, bundle in first_attempt.items():
                task = bundle["task"]
                spec = task["specification"]
                fixture = bundle["probe_fixture"]
                # Ground truth kept completely out of OracleTrust's inputs: evaluated strictly post-hoc.
                truth_has_probe = fixture["probe_case"] is not None and bool(fixture.get("oracle_verified", True))
                truth_contaminated = bool(fixture["contaminated"])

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

                ast_res = None
                if use_ast:
                    t_ast = time.perf_counter()
                    ast_res = validate_generated_against_index(init_code, specification=spec)
                    verif_s += time.perf_counter() - t_ast

                if use_ot:
                    ot_decision = select_trusted_cases_with_oracletrust(
                        fixture["nodes"],
                        fixture["edges"],
                        fixture["candidate_cases"],
                        fixture["case_node_ids"],
                    )
                    active_cases = ot_decision["accepted_cases"]
                    predicted_contaminated = ot_decision["probe_flagged_contaminated"]
                    ot_status = "BLOCKED_CONTRADICTION" if ot_decision["graph_res"]["has_conflicts"] else "SUPPORTED_CONTEXT"
                    oracle_disagreements += int(bool(ot_decision["graph_res"].get("has_any_disagreements")))
                else:
                    # Baseline configs accept all candidate assertions without OracleTrust filtering.
                    active_cases = list(fixture["candidate_cases"])
                    predicted_contaminated = False
                    ot_status = "NO_EVIDENCE"

                if truth_has_probe:
                    if predicted_contaminated and truth_contaminated:
                        probe_tp += 1
                    elif predicted_contaminated and not truth_contaminated:
                        probe_fp += 1
                    elif (not predicted_contaminated) and truth_contaminated:
                        probe_fn += 1
                    else:
                        probe_tn += 1

                plan_exec = {"all_passed": True, "action_outcomes": {}, "unit_result": None, "elapsed_seconds": 0.0}
                plan = None
                visible_status = str((init_eval.get("visible_run") or {}).get("status") or "NOT_RUN")
                ast_mismatch = bool(ast_res and ast_res.get("status") in {"SIGNATURE_MISMATCH", "PARSE_FAILED"})
                observable_failure = (not compiled) or (visible_status not in {"PASS", "NOT_RUN"}) or ast_mismatch
                if use_adaptive:
                    task_tools = {"compile", "static", "unit", "boundary", "asan", "ubsan"}
                    if _task_formal_property(spec, source=init_code) is not None:
                        task_tools.add("z3")
                    plan = plan_verification(
                        source=init_code,
                        specification_complete=(not use_raw),
                        time_budget_seconds=120.0,
                        available_tools=task_tools,
                        oracletrust_status=ot_status,
                        existing_failures=observable_failure,
                        ast_summary=ast_res,
                    )
                    plan_exec = _execute_adaptive_plan(
                        evaluator,
                        plan,
                        spec=spec,
                        source=init_code,
                        active_cases=active_cases,
                    )
                    verif_s += plan_exec["elapsed_seconds"]

                final_correct = first_correct
                final_src = init_code
                repaired_flag = False
                regressed_flag = False
                repair_status: str | None = None

                # Determine whether initial gate saw failure -> repair trigger (using config's own gate, never hidden oracle!).
                gate_needs_repair = not compiled
                raw_unit_cached = plan_exec.get("unit_result") if use_adaptive else None
                unit_gate_cached: dict[str, Any] | None = raw_unit_cached if isinstance(raw_unit_cached, dict) else None
                if compiled and cfg_name != "C_compiler_feedback":
                    if use_adaptive and not plan_exec["all_passed"]:
                        gate_needs_repair = True
                    elif active_cases:
                        if unit_gate_cached is None:
                            unit_gate_cached = evaluator.run_unit(spec, init_code, active_cases, timeout_seconds=20)
                            verif_s += float((unit_gate_cached.get("execution") or {}).get("elapsed_seconds") or 0.0)
                        if unit_gate_cached.get("status") != "PASS":
                            gate_needs_repair = True

                if allow_repair and gate_needs_repair:
                    repair_needed += 1
                    comp_only = cfg_name in {"C_compiler_feedback", "ablation_no_testoracle"}
                    rep_bundle = _execute_bounded_repair(
                        init_code,
                        spec,
                        active_cases,
                        use_ast=use_ast,
                        use_minimizer=(cfg_name in {"G_complete_system", "ablation_no_oracletrust", "ablation_no_adaptive_verification"}),
                        use_compiler_only=comp_only,
                        use_adaptive_checks=use_adaptive,
                    )
                    rep = rep_bundle["repair"]
                    repair_status = rep.get("status")
                    repair_gen_s = 0.0
                    for m in rep_bundle["gen_metrics"]:
                        if isinstance(m.get("elapsed_seconds"), (int, float)):
                            gen_el = float(m["elapsed_seconds"])
                            gen_s += gen_el
                            repair_gen_s += gen_el
                        if isinstance(m.get("tokens_per_second"), (int, float)):
                            tps_vals.append(float(m["tokens_per_second"]))
                    verif_s += max(0.0, float(rep.get("elapsed_seconds") or 0.0) - repair_gen_s)
                    cand_src = rep.get("final_source_code") or init_code
                    if cand_src != init_code:
                        final_src = cand_src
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

                # Consistent uniform false-acceptance rule: config's gate accepts final_src while hidden oracle fails!
                config_accepted = compiled
                if config_accepted and repair_status is not None:
                    config_accepted = repair_status in {"REPAIRED", "ALREADY_PASSING", "PASS"}
                elif config_accepted:
                    if use_ast and ast_res and ast_res.get("status") in {"SIGNATURE_MISMATCH", "PARSE_FAILED"}:
                        config_accepted = False
                    if use_adaptive and not plan_exec["all_passed"]:
                        config_accepted = False
                    if cfg_name not in {"A_raw_model", "B_spec_extraction", "C_compiler_feedback"} and active_cases:
                        chk = unit_gate_cached if (final_src == init_code and unit_gate_cached is not None) else evaluator.run_unit(spec, final_src, active_cases, timeout_seconds=20)
                        if chk.get("status") != "PASS":
                            config_accepted = False

                false_accept_flag = bool(config_accepted and not final_correct)
                false_accepts += int(false_accept_flag)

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
                    "config_accepted": config_accepted,
                    "repaired": repaired_flag,
                    "regression_introduced": regressed_flag,
                    "false_accepted": false_accept_flag,
                    "probe_flagged_contaminated": predicted_contaminated if truth_has_probe else None,
                    "total_latency_seconds": total_lat,
                    "verification_overhead_seconds": round(verif_s, 4),
                })

            n = max(1, len(selected_tasks))
            precision = round(probe_tp / (probe_tp + probe_fp), 4) if (probe_tp + probe_fp) else None
            recall = round(probe_tp / (probe_tp + probe_fn), 4) if (probe_tp + probe_fn) else None
            fpr = round(probe_fp / (probe_fp + probe_tn), 4) if (probe_fp + probe_tn) else None
            fnr = round(probe_fn / (probe_fn + probe_tp), 4) if (probe_fn + probe_tp) else None

            model_status = model.status() if hasattr(model, "status") else {}
            rss_vals = [x for x in (model_status.get("peak_rss_bytes"), _current_process_peak_rss_bytes()) if isinstance(x, int)]
            peak_ram = max(rss_vals) if rss_vals else None

            summary_rows.append({
                "configuration": cfg_name,
                "task_count": len(selected_tasks),
                "compile_passed": compile_hits,
                "first_attempt_passed": first_pass_hits,
                "post_repair_passed": post_repair_hits,
                "repair_needed_count": repair_needed,
                "repair_succeeded_count": repair_succeeded,
                "regressions_introduced_count": regressions_introduced,
                "false_accepts_count": false_accepts,
                "first_attempt_compilation_rate": round(compile_hits / n, 4),
                "first_attempt_hidden_test_correctness": round(first_pass_hits / n, 4),
                "post_repair_correctness": round(post_repair_hits / n, 4),
                "post_repair_wilson_95ci": _wilson_ci95(post_repair_hits, len(selected_tasks)),
                "repair_success_rate": round(repair_succeeded / repair_needed, 4) if repair_needed else None,
                "regression_introduction_rate": round(regressions_introduced / repair_needed, 4) if repair_needed else None,
                "fault_probe_tp": probe_tp,
                "fault_probe_fp": probe_fp,
                "fault_probe_tn": probe_tn,
                "fault_probe_fn": probe_fn,
                "fault_contaminating_test_detection_precision": precision,
                "fault_contaminating_test_detection_recall": recall,
                "false_positive_rate": fpr,
                "false_negative_rate": fnr,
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
            "benchmark": "VeriBench Leak-Free Empirical Suite (A-G Baselines, 5 Ablations, Blind OracleTrust, Real StrataRoute)",
            "generated_at": datetime.now(UTC).isoformat(),
            "git_commit": provenance["git_commit"],
            "git_dirty": provenance["git_dirty"],
            "source_hash": provenance["source_hash"],
            "probe_design_version": "v2_independent_seed",
            "methodology": {
                "leakage_free": True,
                "shared_repair_cache": False,
                "adaptive_plan_executed": True,
                "sample_size": len(selected_tasks),
                "ci_method": "Wilson 95% score interval",
            },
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
        destinations = [target_dir] if out_dir is not None else [target_dir, PROJECT_ROOT / "benchmarks" / "results"]
        for dest in destinations:
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "veribench_full_report.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
            _write_csv(dest / "veribench_summary.csv", summary_rows)
            _write_csv(dest / "oracletrust_baselines.csv", [
                {
                    "baseline": b["baseline"],
                    "exact_accuracy": b["exact_accuracy"],
                    "exact_matches": f"{b['exact_matches']}/{b['scenario_count']}",
                    "fault_precision": b["fault_contamination_detection"]["precision"] if b["fault_contamination_detection"]["precision"] is not None else "n/a",
                    "fault_recall": b["fault_contamination_detection"]["recall"] if b["fault_contamination_detection"]["recall"] is not None else "n/a",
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
                accent="#8b5cf6",
            )
            _write_bar_svg(
                dest / "oracletrust_baselines.svg",
                "OracleTrust 50-Scenario Accuracy Across 5 Baselines (%)",
                [(b["baseline"], b["exact_accuracy"] * 100.0) for b in ot_eval["baselines"]],
                accent="#58a6ff",
            )
            _write_bar_svg(
                dest / "strataroute_strategies.svg",
                "StrataRoute Real-Execution Defect Detection Rate (%)",
                [(s["strategy"], s["detection_rate"] * 100.0) for s in sr_eval["strategies"]],
                accent="#3fb950",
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
    """Render VeriBench SVG bar charts using VeriSpec dark obsidian & sky-blue/violet styling with XML escaping."""
    width, height = 860, max(240, 56 + 38 * len(bars))
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0a0a0a"/>',
        f'<text x="20" y="30" fill="#ededed" font-family="system-ui,sans-serif" font-size="15" font-weight="600">{html.escape(title)}</text>',
    ]
    max_val = max([v for _, v in bars] + [100.0])
    for i, (label, val) in enumerate(bars):
        y = 54 + i * 36
        bar_w = max(2, int((val / max_val) * 430))
        safe_label = html.escape(str(label)[:38])
        lines.append(f'<text x="20" y="{y + 16}" fill="#a1a1aa" font-family="monospace" font-size="12">{safe_label}</text>')
        lines.append(f'<rect x="300" y="{y}" width="{bar_w}" height="22" rx="3" fill="{accent}"/>')
        lines.append(f'<text x="{310 + bar_w}" y="{y + 16}" fill="#ededed" font-family="monospace" font-size="12">{val:.1f}%</text>')
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")


def regenerate_veribench_svgs(
    report_path: Path | None = None,
    *,
    output_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    """Re-render all VeriBench SVG charts directly from an existing benchmark report JSON without fabricating metrics."""
    src_report = report_path or (PROJECT_ROOT / "benchmarks" / "results" / "veribench_full_report.json")
    data = json.loads(src_report.read_text(encoding="utf-8"))
    summary_rows = data.get("configurations") or data.get("summary") or []
    ot_eval = data.get("oracletrust_evaluation") or data.get("oracletrust_50_scenarios") or {}
    sr_eval = data.get("strataroute_evaluation") or data.get("strataroute_strategies") or {}
    targets = output_dirs or [
        PROJECT_ROOT / "benchmarks" / "results",
        PROJECT_ROOT / "artifacts" / "veribench",
    ]
    written: list[str] = []
    for dest in targets:
        dest.mkdir(parents=True, exist_ok=True)
        if len(summary_rows) >= 7:
            p1 = dest / "baselines_accuracy.svg"
            _write_bar_svg(
                p1,
                "VeriBench A-G Post-Repair Correctness (%)",
                [(r["configuration"].replace("_", " "), r["post_repair_correctness"] * 100.0) for r in summary_rows[:7]],
                accent="#58a6ff",
            )
            p2 = dest / "ablations_accuracy.svg"
            _write_bar_svg(
                p2,
                "VeriBench Complete vs Component Ablations (%)",
                [(r["configuration"].replace("_", " "), r["post_repair_correctness"] * 100.0) for r in [summary_rows[6], *summary_rows[7:]]],
                accent="#8b5cf6",
            )
            written.extend([str(p1), str(p2)])
        if ot_eval.get("baselines"):
            p3 = dest / "oracletrust_baselines.svg"
            _write_bar_svg(
                p3,
                "OracleTrust 50-Scenario Accuracy Across 5 Baselines (%)",
                [(b["baseline"], b["exact_accuracy"] * 100.0) for b in ot_eval["baselines"]],
                accent="#58a6ff",
            )
            written.append(str(p3))
        if sr_eval.get("strategies"):
            p4 = dest / "strataroute_strategies.svg"
            _write_bar_svg(
                p4,
                "StrataRoute Real-Execution Defect Detection Rate (%)",
                [(s["strategy"], s["detection_rate"] * 100.0) for s in sr_eval["strategies"]],
                accent="#3fb950",
            )
            written.append(str(p4))
    return {"source_report": str(src_report), "written_svgs": written}


def _eval_worker_loop() -> int:
    """Line-delimited JSON RPC worker invoked inside WSL2 Linux for fail-closed sandbox evaluation."""
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
            res = _dispatch_eval_op(payload)
        except Exception as exc:
            res = {
                "status": "FAILED",
                "eval_status": "EVAL_ERROR",
                "compiled": False,
                "hidden_passed": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
        print(json.dumps(res), flush=True)
    return 0


if __name__ == "__main__":
    if "--eval-worker" in sys.argv:
        raise SystemExit(_eval_worker_loop())
