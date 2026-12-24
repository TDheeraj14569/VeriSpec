"""StrataRoute deterministic resource-aware adaptive verification planner."""
from __future__ import annotations

import math
import random
import re
import time
from dataclasses import asdict, dataclass
from typing import Any

from .proofcraft import check_integer_property
from .sandbox import (
    _preflight_sandbox,
    run_cpp_static_analysis,
    run_libfuzzer,
    verify_cpp,
    verify_cpp_sanitized,
)
from .testoracle import run_generated_property_suite, run_unit_suite


@dataclass(frozen=True)
class ActionSpec:
    name: str
    estimated_seconds: float
    mandatory: bool
    risk_tags: tuple[str, ...]
    utility: float
    description: str


ACTIONS: tuple[ActionSpec, ...] = (
    ActionSpec("compile", 10.0, True, ("all",), 1.0, "Sandboxed C++17 compilation with -std=c++17 -Wall -Wextra -Wpedantic -O0."),
    ActionSpec("static", 8.0, True, ("all",), 0.9, "Clang/compiler static diagnostics (-Wconversion -Wshadow)."),
    ActionSpec("unit", 15.0, True, ("all",), 1.0, "Independent deterministic unit assertions."),
    ActionSpec("boundary", 12.0, True, ("all",), 0.95, "Boundary and empty-input test execution."),
    ActionSpec("asan", 18.0, False, ("memory", "pointer", "array", "parsing", "failure"), 0.92, "AddressSanitizer memory error check."),
    ActionSpec("ubsan", 14.0, False, ("arithmetic", "pointer", "array", "failure"), 0.90, "UndefinedBehaviorSanitizer check."),
    ActionSpec("property", 20.0, False, ("array", "arithmetic", "algorithmic", "uncertain_spec"), 0.85, "RapidCheck property-based testing."),
    ActionSpec("differential", 18.0, False, ("uncertain_spec", "oracle_conflict", "algorithmic"), 0.84, "Differential execution against trusted reference."),
    ActionSpec("z3", 6.0, False, ("arithmetic", "array", "uncertain_spec", "oracle_conflict"), 0.88, "ProofCraft Z3 integer and bounds constraint check."),
    ActionSpec("fuzz", 35.0, False, ("parsing", "memory", "array", "failure"), 0.78, "Bounded libFuzzer coverage-guided fuzzing."),
    ActionSpec("tsan", 28.0, False, ("concurrency",), 0.95, "ThreadSanitizer data-race detection."),
    ActionSpec("mutation", 40.0, False, ("algorithmic", "oracle_conflict"), 0.65, "Controlled mutation testing of test suite adequacy."),
    ActionSpec("minimizer", 8.0, False, ("failure",), 0.72, "Shrink failing unit counterexamples via delta debugging."),
)

# Canonical risk-blind ordering for the baseline all-available strategy.
ALL_TOOLS_ORDER: tuple[str, ...] = (
    "compile",
    "static",
    "unit",
    "boundary",
    "property",
    "differential",
    "mutation",
    "asan",
    "ubsan",
    "fuzz",
    "tsan",
    "z3",
)

_COMMENT_OR_STRING_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/"
    r"|\"(?:\\.|[^\"\\\n])*\"|(?<![A-Za-z0-9_])'(?:\\.|[^'\\\n])*'",
    re.DOTALL,
)
_CPP_LITERAL_OR_TRIVIA_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/"
    r"|(?<![A-Za-z0-9_])'(?:\\.|[^'\\\n])*'"
    r"|\"(?:\\.|[^\"\\\n])*\""
    r"|(?:0[xXbB][0-9A-Fa-f']+|(?:\d[\d']*(?:\.[\d']*)?|\.\d[\d']*)(?:[eEpP][+-]?\d[\d']*)?[uUlLfF]*)",
    re.DOTALL,
)
_POINTER_DECL_OR_ALLOC_RE = re.compile(
    r"\b(?:new|delete|malloc|calloc|realloc|free|unique_ptr|shared_ptr)\b|->"
    r"|(?:^|[(\s,;])(?:int|char|double|float|void|size_t|uint\d+_t|int\d+_t|auto)\s*\*",
    re.MULTILINE,
)
_DEREF_RE = re.compile(
    r"(?:^|[(=,;?:!~+\-*/%&|^<>{\[}]|\b(?:return|case|throw))\s*\*\s*(?:[A-Za-z_]\w*|\()",
    re.MULTILINE,
)
_ARRAY_SUBSCRIPT_RE = re.compile(r"\b[A-Za-z_]\w*\s*\[[^\]]+\]")
_ARRAY_METHOD_RE = re.compile(r"\b(?:vector|array|span)\s*<|\.(?:at|data|push_back|resize|size)\s*\(")
_DIV_MOD_SHIFT_RE = re.compile(r"(?<![/])/(?![/*])|%|<<|>>")
_OVERFLOW_ARITH_RE = re.compile(
    r"\b(?:INT_MAX|INT_MIN|INT64_MAX|INT64_MIN|LLONG_MAX|numeric_limits)\b"
    r"|\b[A-Za-z_]\w*\s*[+\-]\s*[A-Za-z_0-9]+\s*[<>=]"
    r"|\b[A-Za-z_]\w*\s*\*\s*[A-Za-z_0-9]+"
    r"|\b[A-Za-z_]\w*\s*(?:\+=|-=|\*=|<<=)",
)
_LOOP_RE = re.compile(r"\b(?:for|while)\s*\(")
_PARSING_RE = re.compile(
    r"\b(?:stoi|stoll|stoul|stod|strtol|sscanf|atoi|getline|istringstream|substr|find_first_of)\b"
)
_CONCURRENCY_RE = re.compile(
    r"\b(?:std::thread|std::mutex|std::shared_mutex|std::atomic|std::async|std::future|lock_guard|unique_lock|pthread_create)\b"
)


def _strip_comments_and_strings(source: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith(("//", "/*", '"', "'")):
            return " "
        return tok
    return _CPP_LITERAL_OR_TRIVIA_RE.sub(_repl, source or "")


def analyze_risk_signals(
    source: str,
    *,
    specification_complete: bool,
    oracletrust_status: str = "NO_EVIDENCE",
    existing_failures: bool = False,
    ast_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Identify code and specification risk categories using AST features when present plus structural C++ signals."""
    stripped = _strip_comments_and_strings(source)
    risks: set[str] = set()
    signals: dict[str, list[str]] = {}
    used_ast = bool(
        ast_summary
        and isinstance(ast_summary, dict)
        and (ast_summary.get("semantic_ast") or ast_summary.get("functions") or ast_summary.get("calls") or ast_summary.get("references"))
    )

    def _add(risk: str, reason: str) -> None:
        risks.add(risk)
        signals.setdefault(risk, []).append(reason)

    if used_ast and ast_summary:
        for fn in (ast_summary.get("functions") or []) + (ast_summary.get("methods") or []):
            param_types_txt = " ".join(str(p.get("type") or "") for p in (fn.get("parameters") or []) if isinstance(p, dict))
            sig = " ".join(part for part in (
                str(fn.get("qualified_type") or ""),
                str(fn.get("signature") or ""),
                str(fn.get("return_type") or ""),
                param_types_txt,
            ) if part)
            if "*" in sig:
                _add("pointer", f"ast_pointer_signature:{fn.get('name', '?')}")
            if any(tok in sig for tok in ("vector", "array", "span", "string")):
                _add("array", f"ast_container_signature:{fn.get('name', '?')}")
        for call in ast_summary.get("calls") or []:
            cname = str(call.get("name") or "")
            if cname in {"malloc", "calloc", "realloc", "free", "memcpy", "memmove", "strcpy"}:
                _add("memory", f"ast_memory_call:{cname}")
                _add("pointer", f"ast_pointer_call:{cname}")
            elif cname in {"stoi", "stoll", "sscanf", "atoi", "getline", "substr"}:
                _add("parsing", f"ast_parsing_call:{cname}")
            elif cname in {"thread", "async", "lock", "pthread_create"}:
                _add("concurrency", f"ast_concurrency_call:{cname}")

    if _POINTER_DECL_OR_ALLOC_RE.search(stripped) or _DEREF_RE.search(stripped):
        _add("pointer", "pointer_or_dynamic_allocation_syntax")
        _add("memory", "pointer_or_dynamic_allocation_syntax")

    if _ARRAY_SUBSCRIPT_RE.search(stripped) or _ARRAY_METHOD_RE.search(stripped):
        _add("array", "array_or_container_indexing")
        _add("memory", "array_or_container_indexing")

    if _DIV_MOD_SHIFT_RE.search(stripped) or _OVERFLOW_ARITH_RE.search(stripped):
        _add("arithmetic", "integer_division_shift_or_overflow_risk")

    if _LOOP_RE.search(stripped) and ("array" in risks or "arithmetic" in risks):
        _add("algorithmic", "iterative_bounds_or_loop_algorithm")

    if _PARSING_RE.search(stripped):
        _add("parsing", "string_or_input_parsing")

    if _CONCURRENCY_RE.search(stripped):
        _add("concurrency", "thread_or_atomic_primitive")

    if not specification_complete:
        _add("uncertain_spec", "incomplete_specification")
    if oracletrust_status in {"CONTRADICTED", "UNVERIFIED", "INCONCLUSIVE", "STALE", "CONFLICTING"}:
        _add("oracle_conflict", f"oracletrust:{oracletrust_status}")
    if existing_failures:
        _add("failure", "existing_verification_failure")
    if not risks:
        _add("algorithmic", "baseline_algorithmic_check")

    return {
        "risks": sorted(risks),
        "signals": signals,
        "risk_signal_source": "ast_plus_structural" if used_ast else "lexical_structural_fallback",
        "ast_summary_used": used_ast,
    }


def detect_risks(
    source: str,
    *,
    specification_complete: bool,
    oracletrust_status: str = "NO_EVIDENCE",
    existing_failures: bool = False,
    ast_summary: dict[str, Any] | None = None,
) -> set[str]:
    """Return the set of detected verification risk categories for StrataRoute."""
    return set(
        analyze_risk_signals(
            source,
            specification_complete=specification_complete,
            oracletrust_status=oracletrust_status,
            existing_failures=existing_failures,
            ast_summary=ast_summary,
        )["risks"]
    )


def plan_verification(
    *,
    source: str,
    specification_complete: bool,
    time_budget_seconds: float,
    available_tools: set[str] | None = None,
    oracletrust_status: str = "NO_EVIDENCE",
    existing_failures: bool = False,
    cost_history: dict[str, float] | None = None,
    historical_costs: dict[str, dict[str, Any]] | None = None,
    available_memory_bytes: int | None = None,
    ast_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministic risk/cost planner enforcing strict mandatory budget preflight and optional memory ceiling."""
    alias_map = {"compiler": "compile"}
    tools = {alias_map.get(t, t) for t in available_tools} if available_tools is not None else {action.name for action in ACTIONS}
    signal_info = analyze_risk_signals(
        source,
        specification_complete=specification_complete,
        oracletrust_status=oracletrust_status,
        existing_failures=existing_failures,
        ast_summary=ast_summary,
    )
    risks = set(signal_info["risks"])
    cost_map: dict[str, float] = {}
    if isinstance(historical_costs, dict):
        for tool_name, entry in historical_costs.items():
            if isinstance(entry, dict) and (entry.get("sample_count") or 0) > 0:
                med = entry.get("median_seconds")
                if isinstance(med, (int, float)) and not isinstance(med, bool) and math.isfinite(med) and med > 0.0:
                    cost_map[tool_name] = float(med)
    if cost_history:
        for tool_name, raw_cost in cost_history.items():
            if not isinstance(raw_cost, (int, float)) or isinstance(raw_cost, bool) or not math.isfinite(raw_cost) or raw_cost <= 0.0:
                raise ValueError(f"StrataRoute cost_history entry for {tool_name!r} must be a finite positive number.")
            cost_map[tool_name] = float(raw_cost)
    min_memory_by_tool = {"asan": 1_500_000_000, "tsan": 1_500_000_000, "fuzz": 1_500_000_000, "mutation": 1_000_000_000}
    budget = max(0.0, float(time_budget_seconds))
    remaining = budget

    selected: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    candidates = [item for item in ACTIONS if item.name in tools]
    unavailable = [item for item in ACTIONS if item.name not in tools]
    for item in unavailable:
        skipped.append({"name": item.name, "reason": "tool_unavailable"})

    mandatory_items = [item for item in candidates if item.mandatory]
    missing_mandatory = [item.name for item in ACTIONS if item.mandatory and item.name not in tools]
    mandatory_total_cost = round(sum(float(cost_map.get(item.name, item.estimated_seconds)) for item in mandatory_items), 3)
    mandatory_checks_satisfied = (not missing_mandatory) and (budget + 1e-9 >= mandatory_total_cost)
    mandatory_budget_satisfied = budget + 1e-9 >= mandatory_total_cost

    # Preflight-safe mandatory allocation: never allow remaining budget to become negative.
    for action in mandatory_items:
        cost = float(cost_map.get(action.name, action.estimated_seconds))
        if cost <= remaining + 1e-9:
            remaining = max(0.0, remaining - cost)
            selected.append({
                **asdict(action),
                "estimated_seconds": cost,
                "reason": "mandatory_minimum_verification_suite",
                "within_budget": True,
            })
        else:
            skipped.append({
                "name": action.name,
                "reason": "insufficient_budget_for_mandatory_check",
                "estimated_seconds": cost,
                "remaining_budget_seconds": round(remaining, 3),
            })

    optional = [item for item in candidates if not item.mandatory]
    scored: list[tuple[float, int, ActionSpec, float]] = []
    for action in optional:
        req_mem = min_memory_by_tool.get(action.name)
        if available_memory_bytes is not None and req_mem is not None and available_memory_bytes < req_mem:
            skipped.append({
                "name": action.name,
                "reason": "insufficient_memory_budget",
                "required_memory_bytes": req_mem,
                "available_memory_bytes": available_memory_bytes,
            })
            continue
        cost = max(1.0, float(cost_map.get(action.name, action.estimated_seconds)))
        matches = len(risks & set(action.risk_tags))
        if matches == 0 and "failure" not in risks:
            skipped.append({"name": action.name, "reason": "no_relevant_risk_category"})
            continue
        score = ((matches + (0.5 if "failure" in risks else 0.0)) * action.utility) / cost
        scored.append((score, matches, action, cost))

    scored.sort(key=lambda row: (-row[0], -row[1], row[2].name))
    for score, matches, action, cost in scored:
        if not mandatory_budget_satisfied:
            skipped.append({
                "name": action.name,
                "reason": "mandatory_budget_insufficient",
                "estimated_seconds": cost,
            })
            continue
        if cost <= remaining + 1e-9:
            remaining = max(0.0, remaining - cost)
            selected.append({
                **asdict(action),
                "estimated_seconds": cost,
                "reason": f"risk_matched:{','.join(sorted(risks & set(action.risk_tags)))} (score={score:.4f}, matches={matches})",
                "within_budget": True,
            })
        else:
            skipped.append({
                "name": action.name,
                "reason": "exceeds_remaining_time_budget",
                "estimated_seconds": cost,
                "remaining_budget_seconds": round(remaining, 3),
            })

    estimated_selected = round(sum(item["estimated_seconds"] for item in selected), 3)
    if missing_mandatory:
        plan_status = "UNAVAILABLE"
    elif not mandatory_budget_satisfied:
        plan_status = "BUDGET_INSUFFICIENT"
    elif any(
        s.get("reason") in {"exceeds_remaining_time_budget", "tool_unavailable", "insufficient_memory_budget"}
        for s in skipped
    ):
        plan_status = "PLAN_PARTIAL"
    else:
        plan_status = "PLAN_CREATED"

    return {
        "algorithm": "greedy deterministic risk-coverage per execution second v3",
        "plan_status": plan_status,
        "verification_completed": False,
        "mandatory_checks_satisfied": mandatory_checks_satisfied,
        "mandatory_minimum_cost_seconds": mandatory_total_cost,
        "budget_deficit_seconds": round(max(0.0, mandatory_total_cost - budget), 3),
        "risks_detected": sorted(risks),
        "risk_signals": signal_info["signals"],
        "risk_signal_source": signal_info["risk_signal_source"],
        "ast_summary_used": signal_info["ast_summary_used"],
        "actions": selected,
        "skipped": skipped,
        "time_budget_seconds": budget,
        "estimated_selected_seconds": estimated_selected,
        "remaining_budget_seconds": round(remaining, 3),
        "within_budget": mandatory_checks_satisfied and estimated_selected <= budget + 1e-9,
        "result_warning": "Planning selects checks only; it does not execute them or estimate probability of correctness.",
        "complete": False,
    }


def escalate_on_failure(
    failure_status: str,
    *,
    remaining_budget_seconds: float,
    already_executed: set[str],
    available_tools: set[str] | None = None,
) -> list[str]:
    """Recommend escalation tools after compile/runtime/sanitizer/unit failures."""
    alias_map = {"compiler": "compile"}
    tools = {alias_map.get(t, t) for t in available_tools} if available_tools is not None else {action.name for action in ACTIONS}
    if remaining_budget_seconds <= 0:
        return []
    escalation: list[str] = []
    if failure_status == "COMPILE_FAILED":
        for candidate in ("static", "z3"):
            if candidate in tools and candidate not in already_executed:
                escalation.append(candidate)
    if failure_status in {"RUN_FAILED", "UNIT_FAILED", "SANITIZER_FINDING"}:
        for candidate in ("ubsan", "asan", "property", "z3"):
            if candidate in tools and candidate not in already_executed:
                escalation.append(candidate)
    if failure_status in {"RUN_FAILED", "UNIT_FAILED", "PROPERTY_FAILED", "SANITIZER_FINDING"}:
        if "minimizer" in tools and "minimizer" not in already_executed:
            escalation.append("minimizer")
    return escalation


def _defect_benchmark_cases() -> list[dict[str, Any]]:
    """Six real C++17 programs with genuine seeded defects spanning memory, UB, concurrency, property, parsing, and contract bounds."""
    return [
        {
            "id": "heap_oob_asan",
            "defect_type": "memory_heap_oob_read_write",
            "expected_detectors": {"asan"},
            "spec_ok": True,
            "oracle_status": "SUPPORTED",
            "function_spec": None,
            "unit_cases": [],
            "boundary_cases": [],
            "property_expr": None,
            "z3_property": None,
            "source": """
#include <vector>
int touch_buffer(int n) {
    int* buf = new int[4]{1, 2, 3, 4};
    volatile int val = buf[n];
    delete[] buf;
    return val;
}
int main() {
    volatile int idx = 5;
    volatile int r = touch_buffer(idx);
    return (r == r) ? 0 : 1;
}
""",
        },
        {
            "id": "signed_overflow_ubsan",
            "defect_type": "signed_integer_overflow",
            "expected_detectors": {"ubsan", "z3"},
            "spec_ok": True,
            "oracle_status": "SUPPORTED",
            "function_spec": {"function_name": "scale_hundred_k", "parameter_types": ["int"], "return_type": "int", "content_hash": "ub01" * 16},
            "unit_cases": [{"case_id": "u1", "arguments": [2], "expected": 200000}],
            "boundary_cases": [{"case_id": "b1", "arguments": [0], "expected": 0}],
            "property_expr": None,
            "z3_property": {
                "requirement": "Product fits signed 32-bit int when x == 30000",
                "property_expression": "x * 100000 <= 2147483647",
                "variable_names": ["x"],
                "assumptions": ["x == 30000"],
                "assumptions_validated": True,
            },
            "source": """
int scale_hundred_k(int x) {
    return x * 100000;
}
int main() {
    volatile int v = 30000;
    int r = scale_hundred_k(v);
    return (r == r) ? 0 : 1;
}
""",
        },
        {
            "id": "differential_diff_of_squares",
            "defect_type": "differential_oracle_mismatch",
            "expected_detectors": {"differential"},
            "spec_ok": False,
            "oracle_status": "CONFLICTING",
            "function_spec": {"function_name": "diff_squares", "parameter_types": ["int", "int"], "return_type": "int", "content_hash": "df03" * 16},
            "unit_cases": [{"case_id": "u1", "arguments": [4, 0], "expected": 16}, {"case_id": "u2", "arguments": [5, 1], "expected": 24}],
            "boundary_cases": [{"case_id": "b1", "arguments": [0, 1], "expected": -1}],
            "property_expr": None,
            "differential_ref": "(arg0 + arg1) * (arg0 - arg1)",
            "property_ranges": [{"minimum": -20, "maximum": 20}, {"minimum": -20, "maximum": 20}],
            "z3_property": None,
            "source": """
int diff_squares(int a, int b) {
    return a * a - b;
}
int main() {
    return diff_squares(5, 1) == 24 ? 0 : 1;
}
""",
        },
        {
            "id": "parser_crash_fuzz",
            "defect_type": "input_parsing_oob_abort",
            "expected_detectors": {"fuzz", "asan", "ubsan"},
            "spec_ok": True,
            "oracle_status": "SUPPORTED",
            "function_spec": None,
            "unit_cases": [],
            "boundary_cases": [],
            "property_expr": None,
            "z3_property": None,
            "fuzz_source": """
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
int parse_frame(const std::string& raw) {
    if (!raw.empty() && raw[0] == 'V') {
        int buf[2] = {10, 20};
        volatile int idx = 5;
        volatile int leak = buf[idx];
        return leak;
    }
    return static_cast<int>(raw.size());
}
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string raw(reinterpret_cast<const char*>(data), size);
    return parse_frame(raw) & 1;
}
""",
            "fuzz_seeds": ["ok", "hello"],
            "source": """
#include <string>
int parse_frame(const std::string& raw) {
    if (!raw.empty() && raw[0] == 'V') {
        int buf[2] = {10, 20};
        volatile int idx = 5;
        volatile int leak = buf[idx];
        return leak;
    }
    return static_cast<int>(raw.size());
}
int main() {
    return parse_frame("ok") == 2 ? 0 : 1;
}
""",
        },
        {
            "id": "property_abs_overflow",
            "defect_type": "property_boundary_failure",
            "expected_detectors": {"property", "z3"},
            "spec_ok": False,
            "oracle_status": "UNVERIFIED",
            "function_spec": {"function_name": "clamp_upper", "parameter_types": ["int", "int"], "return_type": "int", "content_hash": "pr04" * 16},
            "unit_cases": [{"case_id": "u1", "arguments": [3, 10], "expected": 3}],
            "boundary_cases": [{"case_id": "b1", "arguments": [10, 10], "expected": 10}],
            "property_expr": "result <= arg1",
            "property_ranges": [{"minimum": -20, "maximum": 50}, {"minimum": -10, "maximum": 10}],
            "z3_property": {
                "requirement": "clamp_upper must satisfy result <= upper",
                "property_expression": "x <= upper",
                "variable_names": ["x", "upper"],
                "assumptions": [],
                "assumptions_validated": True,
            },
            "source": """
int clamp_upper(int x, int upper) {
    return x;
}
int main() {
    return clamp_upper(3, 10) == 3 ? 0 : 1;
}
""",
        },
        {
            "id": "contract_negative_return",
            "defect_type": "specification_contract_violation",
            "expected_detectors": {"z3", "boundary", "property"},
            "spec_ok": True,
            "oracle_status": "CONFLICTING",
            "function_spec": {"function_name": "nonneg_step", "parameter_types": ["int"], "return_type": "int", "content_hash": "zn05" * 16},
            "unit_cases": [{"case_id": "u1", "arguments": [5], "expected": 6}],
            "boundary_cases": [{"case_id": "b_neg", "arguments": [-5], "expected": 0}],
            "property_expr": "result >= 0",
            "property_ranges": [{"minimum": -20, "maximum": 20}],
            "z3_property": {
                "requirement": "nonneg_step always returns >= 0 even when x < 0",
                "property_expression": "x + 1 >= 0",
                "variable_names": ["x"],
                "assumptions": ["x >= -5"],
                "assumptions_validated": True,
            },
            "source": """
int nonneg_step(int x) {
    return x + 1;
}
int main() {
    return nonneg_step(5) == 6 ? 0 : 1;
}
""",
        },
    ]


def simulate_planner_selection(*, budget_seconds: float = 120.0, seed: int = 42) -> dict[str, Any]:
    """Deterministic tool-selection overlap simulation (does not execute binaries or sanitizers)."""
    rng = random.Random(seed)
    cases = _defect_benchmark_cases()
    all_tools = {a.name for a in ACTIONS}
    cost_lookup = {a.name: a.estimated_seconds for a in ACTIONS}
    tool_order = [a.name for a in ACTIONS]
    results = []

    for strategy in ("fixed", "all_available", "randomized", "strataroute_adaptive"):
        overlap_hits = 0
        total_est_cost = 0.0
        for case in cases:
            if strategy == "fixed":
                chosen = ["compile", "static", "unit", "boundary"]
            elif strategy == "all_available":
                chosen, running = [], 0.0
                for tool in ALL_TOOLS_ORDER:
                    if running + cost_lookup[tool] <= budget_seconds:
                        chosen.append(tool)
                        running += cost_lookup[tool]
            elif strategy == "randomized":
                chosen = ["compile", "static", "unit", "boundary"]
                running = sum(cost_lookup[t] for t in chosen)
                pool = [t for t in tool_order if t not in chosen]
                rng.shuffle(pool)
                for tool in pool:
                    if running + cost_lookup[tool] <= budget_seconds:
                        chosen.append(tool)
                        running += cost_lookup[tool]
            else:
                plan = plan_verification(
                    source=case["source"],
                    specification_complete=case["spec_ok"],
                    time_budget_seconds=budget_seconds,
                    available_tools=all_tools,
                    oracletrust_status=case["oracle_status"],
                )
                chosen = [a["name"] for a in plan["actions"]]

            overlap_hits += int(bool(set(chosen) & case["expected_detectors"]))
            total_est_cost += sum(cost_lookup[t] for t in chosen if t in cost_lookup)

        results.append({
            "strategy": strategy,
            "simulated_tool_overlap_hits": overlap_hits,
            "simulated_tool_overlap_rate": round(overlap_hits / len(cases), 4),
            "estimated_total_seconds": round(total_est_cost, 2),
        })

    return {
        "mode": "selection_simulation_only",
        "simulation_only": True,
        "budget_seconds": budget_seconds,
        "seed": seed,
        "case_count": len(cases),
        "strategies": results,
        "disclaimer": "Tool-selection simulation using estimated costs; use compare_planner_strategies for actual execution.",
    }


def _execute_tool_on_case(case: dict[str, Any], tool: str) -> tuple[bool, float, str]:
    """Execute one verification tool against a real seeded-defect C++17 case inside the sandbox."""
    t0 = time.perf_counter()
    src = case["source"]
    fn_spec = case.get("function_spec")

    if tool == "compile":
        res = verify_cpp(src, timeout_seconds=10, run_seconds=3)
        dt = time.perf_counter() - t0
        detected = res.get("status") in {"COMPILE_FAILED", "RUN_FAILED", "TIMEOUT"}
        return detected, dt, str(res.get("status", "UNKNOWN"))

    if tool == "static":
        res = run_cpp_static_analysis(src, timeout_seconds=10)
        dt = time.perf_counter() - t0
        warnings = bool(
            (res.get("warnings") or [])
            or res.get("status") == "STATIC_FAIL"
            or "warning:" in str(res.get("stderr") or "").lower()
        )
        return warnings, dt, str(res.get("status", "UNKNOWN"))

    if tool == "unit":
        if not fn_spec or not case.get("unit_cases"):
            return False, time.perf_counter() - t0, "NOT_APPLICABLE"
        res = run_unit_suite(fn_spec, src, case["unit_cases"], timeout_seconds=10)
        dt = time.perf_counter() - t0
        return res.get("status") == "FAILED", dt, str(res.get("status", "UNKNOWN"))

    if tool == "boundary":
        if not fn_spec or not case.get("boundary_cases"):
            return False, time.perf_counter() - t0, "NOT_APPLICABLE"
        res = run_unit_suite(fn_spec, src, case["boundary_cases"], timeout_seconds=10)
        dt = time.perf_counter() - t0
        return res.get("status") == "FAILED", dt, str(res.get("status", "UNKNOWN"))

    if tool == "property":
        if not fn_spec or not case.get("property_expr"):
            return False, time.perf_counter() - t0, "NOT_APPLICABLE"
        res = run_generated_property_suite(
            fn_spec,
            src,
            case.get("property_ranges") or [{"minimum": -10, "maximum": 10}] * len(fn_spec.get("parameter_types", [])),
            case["property_expr"],
            examples=20,
            seed=42,
            timeout_seconds=12,
        )
        dt = time.perf_counter() - t0
        return res.get("status") == "FAILED", dt, str(res.get("status", "UNKNOWN"))

    if tool == "differential":
        if not fn_spec or not case.get("differential_ref"):
            return False, time.perf_counter() - t0, "NOT_APPLICABLE"
        res = run_generated_property_suite(
            fn_spec,
            src,
            case.get("property_ranges") or [{"minimum": -10, "maximum": 10}] * len(fn_spec.get("parameter_types", [])),
            "result == reference",
            reference_expression=case["differential_ref"],
            mode="differential",
            examples=20,
            seed=42,
            timeout_seconds=12,
        )
        dt = time.perf_counter() - t0
        return res.get("status") == "FAILED", dt, str(res.get("status", "UNKNOWN"))

    if tool in {"asan", "ubsan", "tsan"}:
        san_map = {"asan": "address", "ubsan": "undefined", "tsan": "thread"}
        res = verify_cpp_sanitized(src, san_map[tool], timeout_seconds=12, run_seconds=4)
        dt = time.perf_counter() - t0
        detected = res.get("status") == "SANITIZER_FINDING"
        return detected, dt, str(res.get("status", "UNKNOWN"))

    if tool == "fuzz":
        fuzz_src = case.get("fuzz_source")
        if not fuzz_src:
            return False, time.perf_counter() - t0, "NOT_APPLICABLE"
        seeds = [str(s).encode("utf-8") for s in (case.get("fuzz_seeds") or ["A"])]
        res = run_libfuzzer(
            fuzz_src,
            duration_seconds=2,
            max_input_length=64,
            seed_inputs=seeds,
            timeout_seconds=15,
        )
        dt = time.perf_counter() - t0
        detected = res.get("status") in {"CRASH_FOUND", "SANITIZER_FINDING", "FAILED"}
        return detected, dt, str(res.get("status", "UNKNOWN"))

    if tool == "z3":
        z3_cfg = case.get("z3_property")
        if not z3_cfg:
            return False, time.perf_counter() - t0, "NOT_APPLICABLE"
        res = check_integer_property(
            requirement=z3_cfg["requirement"],
            property_expression=z3_cfg["property_expression"],
            variable_names=z3_cfg["variable_names"],
            assumptions=z3_cfg.get("assumptions") or [],
            assumptions_validated=bool(z3_cfg.get("assumptions_validated", False)),
            timeout_ms=1000,
        )
        dt = time.perf_counter() - t0
        return res.get("status") == "COUNTEREXAMPLE_FOUND", dt, str(res.get("status", "UNKNOWN"))

    return False, time.perf_counter() - t0, "UNSUPPORTED_IN_BENCH"


def compare_planner_strategies(*, budget_seconds: float = 120.0, seed: int = 42) -> dict[str, Any]:
    """Compare verification strategies by genuinely executing selected tools when the Linux sandbox is ready."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="StrataRoute benchmark")
    if blocked:
        sim = simulate_planner_selection(budget_seconds=budget_seconds, seed=seed)
        sim["mode"] = "blocked_no_linux_sandbox"
        sim["execution_status"] = "BLOCKED"
        sim["sandbox_status"] = blocked
        sim["strategies"] = [
            {
                **row,
                "defects_detected": 0,
                "detection_rate": 0.0,
                "actual_wall_seconds": 0.0,
                "cases": [],
            }
            for row in sim["strategies"]
        ]
        sim["disclaimer"] = (
            "Real tool execution is BLOCKED without a ready Linux bubblewrap sandbox; "
            "defects_detected is 0 (not simulated) and only simulated_tool_overlap_hits are computed."
        )
        return sim

    rng = random.Random(seed)
    cases = _defect_benchmark_cases()
    all_tools = {a.name for a in ACTIONS}
    cost_lookup = {a.name: a.estimated_seconds for a in ACTIONS}
    tool_order = [a.name for a in ACTIONS]
    results = []

    for strategy in ("fixed", "all_available", "randomized", "strataroute_adaptive"):
        defects_detected = 0
        total_wall_seconds = 0.0
        total_est_seconds = 0.0
        case_rows: list[dict[str, Any]] = []

        for case in cases:
            if strategy == "fixed":
                chosen = ["compile", "static", "unit", "boundary"]
            elif strategy == "all_available":
                chosen, running = [], 0.0
                for tool in ALL_TOOLS_ORDER:
                    if running + cost_lookup[tool] <= budget_seconds:
                        chosen.append(tool)
                        running += cost_lookup[tool]
            elif strategy == "randomized":
                chosen = ["compile", "static", "unit", "boundary"]
                running = sum(cost_lookup[t] for t in chosen)
                pool = [t for t in tool_order if t not in chosen]
                rng.shuffle(pool)
                for tool in pool:
                    if running + cost_lookup[tool] <= budget_seconds:
                        chosen.append(tool)
                        running += cost_lookup[tool]
            else:
                plan = plan_verification(
                    source=case["source"],
                    specification_complete=case["spec_ok"],
                    time_budget_seconds=budget_seconds,
                    available_tools=all_tools,
                    oracletrust_status=case["oracle_status"],
                )
                chosen = [a["name"] for a in plan["actions"]]

            detected_by: list[str] = []
            tool_statuses: dict[str, str] = {}
            case_wall = 0.0
            for tool in chosen:
                hit, elapsed, tool_status = _execute_tool_on_case(case, tool)
                case_wall += elapsed
                tool_statuses[tool] = tool_status
                if hit:
                    detected_by.append(tool)

            defects_detected += int(bool(detected_by))
            total_wall_seconds += case_wall
            total_est_seconds += sum(cost_lookup[t] for t in chosen if t in cost_lookup)
            case_rows.append({
                "case_id": case["id"],
                "defect_type": case["defect_type"],
                "selected_tools": chosen,
                "detected": bool(detected_by),
                "detected_by": detected_by,
                "tool_statuses": tool_statuses,
                "wall_seconds": round(case_wall, 4),
            })

        results.append({
            "strategy": strategy,
            "defects_detected": defects_detected,
            "detection_rate": round(defects_detected / len(cases), 4),
            "actual_wall_seconds": round(total_wall_seconds, 4),
            "estimated_total_seconds": round(total_est_seconds, 2),
            "cases": case_rows,
        })

    return {
        "mode": "real_sandbox_tool_execution",
        "execution_status": "EXECUTED",
        "simulation_only": False,
        "budget_seconds": budget_seconds,
        "seed": seed,
        "case_count": len(cases),
        "strategies": results,
        "disclaimer": (
            "Measured by executing selected verification tools inside the Linux sandbox on 6 seeded-defect C++17 programs; "
            "represents only those 6 synthetic programs."
        ),
    }
