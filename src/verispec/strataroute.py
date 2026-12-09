from __future__ import annotations

from dataclasses import asdict, dataclass
import random
from typing import Any


@dataclass(frozen=True)
class Action:
    name: str
    reason: str
    configured_seconds: float
    risk_categories: tuple[str, ...]
    estimated_peak_memory_bytes: int
    mandatory: bool = False


RISK_WEIGHT = {"memory": 5, "bounds": 4, "integer": 4, "concurrency": 5,
               "input": 4, "contract": 5, "syntax": 3, "test-quality": 2}


def detect_risks(source: str, *, specification_complete: bool,
                 oracletrust_status: str = "NO_EVIDENCE",
                 existing_failures: bool = False) -> set[str]:
    lower = source.casefold()
    tokens = {
        "memory": ("new ", "delete ", "malloc", "free(", "unique_ptr", "shared_ptr", "* "),
        "bounds": ("[", "vector", "array", "span", "at("),
        "integer": ("int ", "long ", "size_t", "+", "-", "*", "/", "%"),
        "concurrency": ("thread", "mutex", "atomic", "async", "condition_variable"),
        "input": ("cin", "getline", "parse", "scanf", "argv", "read("),
    }
    risks = {category for category, indicators in tokens.items() if any(token in lower for token in indicators)}
    risks.add("syntax")
    if not specification_complete or oracletrust_status in {"INCONCLUSIVE", "BLOCKED_CONTRADICTION"}:
        risks.add("contract")
    if existing_failures:
        risks.update({"memory", "bounds", "integer", "contract"})
    return risks


def _cost(action: Action, historical_costs: dict[str, dict[str, Any]] | None) -> tuple[float, str, int]:
    record = (historical_costs or {}).get(action.name)
    if record and isinstance(record.get("median_seconds"), (int, float)) and record["median_seconds"] > 0:
        return float(record["median_seconds"]), "measured_median", int(record.get("sample_count", 0))
    aliases = {"unit": "testoracle_unit", "property": "testoracle_property",
               "differential": "testoracle_differential", "metamorphic": "testoracle_metamorphic",
               "mutation": "testoracle_mutation", "fuzz": "testoracle_fuzz",
               "static": "static_analysis"}
    record = (historical_costs or {}).get(aliases.get(action.name, ""))
    if record and isinstance(record.get("median_seconds"), (int, float)) and record["median_seconds"] > 0:
        return float(record["median_seconds"]), "measured_median", int(record.get("sample_count", 0))
    return action.configured_seconds, "uncalibrated_prior", 0


def _candidate_actions() -> list[Action]:
    return [
        Action("compile", "Required baseline: compile the submitted translation unit.", 10, ("syntax",), 1_000_000_000, True),
        Action("static", "Required baseline: compile-time static diagnostics.", 8, ("syntax", "integer", "bounds"), 1_000_000_000, True),
        Action("unit", "Required baseline: run caller-authored relevant unit cases.", 15, ("behavior", "contract"), 1_500_000_000, True),
        Action("boundary", "Required baseline: exercise explicitly declared boundary cases.", 12, ("bounds", "contract"), 1_500_000_000, True),
        Action("asan", "Ownership and indexing risks justify AddressSanitizer.", 35, ("memory", "bounds"), 3_000_000_000),
        Action("ubsan", "Arithmetic and indexing risks justify UndefinedBehaviorSanitizer.", 25, ("integer", "bounds"), 2_500_000_000),
        Action("tsan", "Shared-state risks justify ThreadSanitizer.", 60, ("concurrency",), 5_000_000_000),
        Action("property", "Generated examples can probe a reviewed property across declared input ranges.", 40, ("contract", "bounds", "integer"), 1_500_000_000),
        Action("differential", "A validated independent reference can expose disagreement.", 45, ("behavior", "contract"), 1_500_000_000),
        Action("metamorphic", "Justified input/output relations can test behavior without an oracle for every input.", 40, ("contract", "behavior"), 1_500_000_000),
        Action("fuzz", "Parsing or memory risks can benefit from coverage-guided fuzzing.", 90, ("input", "memory", "bounds"), 2_500_000_000),
        Action("mutation", "Mutation checks measure the sensitivity of supplied tests.", 120, ("test-quality", "behavior"), 2_000_000_000),
        Action("z3", "Restricted arithmetic properties can be checked with an SMT solver.", 60, ("integer", "contract"), 1_000_000_000),
    ]


def plan_verification(*, source: str, specification_complete: bool, time_budget_seconds: float,
                      available_tools: set[str] | None = None,
                      historical_costs: dict[str, dict[str, Any]] | None = None,
                      available_memory_bytes: int | None = None,
                      oracletrust_status: str = "NO_EVIDENCE",
                      existing_failures: bool = False) -> dict[str, Any]:
    """Greedy deterministic risk coverage using measured medians when enough history exists."""
    risks = detect_risks(source, specification_complete=specification_complete,
                         oracletrust_status=oracletrust_status, existing_failures=existing_failures)
    tools = available_tools if available_tools is not None else {
        "compile", "static", "unit", "boundary", "asan", "ubsan", "tsan", "property",
        "differential", "metamorphic", "fuzz", "mutation", "z3"}
    candidates = _candidate_actions()
    remaining = max(0.0, float(time_budget_seconds))
    selected: list[dict[str, Any]] = []
    unavailable: list[dict[str, Any]] = []
    covered: set[str] = set()
    planned_seconds = 0.0
    pending = list(candidates)

    def available(action: Action, cost: float) -> str | None:
        if action.name not in tools:
            return "required tool is not available in the current environment"
        if available_memory_bytes is not None and available_memory_bytes < action.estimated_peak_memory_bytes:
            return "estimated peak memory exceeds currently available memory"
        if not action.mandatory and cost > remaining:
            return "time budget is exhausted"
        return None

    for action in [item for item in candidates if item.mandatory]:
        cost, source_name, samples = _cost(action, historical_costs)
        reason_unavailable = available(action, cost)
        if reason_unavailable:
            unavailable.append({**asdict(action), "estimated_seconds": cost,
                                "cost_source": source_name, "historical_samples": samples,
                                "status": "UNAVAILABLE", "unavailable_reason": reason_unavailable})
            continue
        over_budget = cost > remaining
        selected.append({**asdict(action), "estimated_seconds": cost,
                         "cost_source": source_name, "historical_samples": samples,
                         "priority_score": None, "status": "PLANNED",
                         "within_budget": not over_budget,
                         "selection_reason": action.reason})
        covered.update(action.risk_categories)
        remaining -= cost
        planned_seconds += cost

    while pending:
        optional = [action for action in pending if not action.mandatory]
        scored = []
        for action in optional:
            cost, source_name, samples = _cost(action, historical_costs)
            new = set(action.risk_categories) & risks - covered
            if not new and not existing_failures:
                pending.remove(action)
                unavailable.append({**asdict(action), "estimated_seconds": cost,
                                    "cost_source": source_name, "historical_samples": samples,
                                    "status": "NOT_RELEVANT", "unavailable_reason": "no uncovered matching risk category"})
                continue
            if action.name not in tools:
                pending.remove(action)
                unavailable.append({**asdict(action), "estimated_seconds": cost,
                                    "cost_source": source_name, "historical_samples": samples,
                                    "status": "UNAVAILABLE", "unavailable_reason": "required tool is not available in the current environment"})
                continue
            if available_memory_bytes is not None and available_memory_bytes < action.estimated_peak_memory_bytes:
                pending.remove(action)
                unavailable.append({**asdict(action), "estimated_seconds": cost,
                                    "cost_source": source_name, "historical_samples": samples,
                                    "status": "UNAVAILABLE", "unavailable_reason": "estimated peak memory exceeds currently available memory"})
                continue
            if cost > remaining:
                pending.remove(action)
                unavailable.append({**asdict(action), "estimated_seconds": cost,
                                    "cost_source": source_name, "historical_samples": samples,
                                    "status": "BUDGET_SKIPPED", "unavailable_reason": "time budget is exhausted"})
                continue
            coverage_weight = sum(RISK_WEIGHT.get(category, 1) for category in new) if new else 1
            score = coverage_weight / max(cost, 0.001)
            scored.append((score, coverage_weight, cost, action, source_name, samples, sorted(new)))
        if not scored:
            break
        score, coverage_weight, cost, action, source_name, samples, new_risks = max(
            scored, key=lambda row: (row[0], row[1], -row[2], row[3].name))
        selected.append({**asdict(action), "estimated_seconds": cost,
                         "cost_source": source_name, "historical_samples": samples,
                         "priority_score": score, "new_risk_coverage": new_risks,
                         "status": "PLANNED", "within_budget": True,
                         "selection_reason": "escalated after failure" if existing_failures and not new_risks else "highest uncovered risk-weight per measured/configured second"})
        covered.update(new_risks)
        pending.remove(action)
        remaining -= cost
        planned_seconds += cost
    return {"algorithm": "greedy deterministic risk-coverage per execution second v2",
            "risk_indicators": sorted(risks), "covered_risks": sorted(covered),
            "uncovered_risks": sorted(risks - covered), "actions": selected,
            "unavailable_actions": unavailable, "configured_budget_seconds": float(time_budget_seconds),
            "estimated_selected_seconds": planned_seconds, "remaining_budget_seconds": remaining,
            "escalated_on_failure": existing_failures,
            "history_warning": "Measured median costs are used only when local execution history exists; other costs are uncalibrated priors.",
            "result_warning": "Planning does not execute checks or estimate probability of correctness.",
            "complete": False}


def escalate_on_failure(failure_status: str, *, remaining_budget_seconds: float,
                        already_executed: set[str], available_tools: set[str]) -> list[str]:
    """Recommend escalating verification checks when an initial run detects a serious defect."""
    if failure_status not in {"COMPILE_FAILED", "RUN_FAILED", "FAILED", "FAILED_RUNTIME", "SANITIZER_FINDING"}:
        return []
    escalation_order = ["static", "ubsan", "asan", "minimizer", "repair"]
    selected: list[str] = []
    budget = max(0.0, remaining_budget_seconds)
    costs = {"static": 8.0, "ubsan": 25.0, "asan": 35.0, "minimizer": 15.0, "repair": 45.0}
    for action in escalation_order:
        if action in already_executed:
            continue
        if action in {"static", "ubsan", "asan"} and action not in available_tools:
            continue
        if costs[action] <= budget:
            selected.append(action)
            budget -= costs[action]
    return selected


def compare_planner_strategies(*, budget_seconds: float = 120.0, seed: int = 42) -> dict[str, Any]:
    """Compare Fixed, All-Available, Randomized, and StrataRoute Adaptive across labeled defect cases."""
    cases = [
        {"case_id": "SR-MEM-01", "source": "int* p = new int[4]; p[4] = 1; delete[] p;", "defect_tools": {"asan", "ubsan"}, "spec_ok": True},
        {"case_id": "SR-INT-01", "source": "int f(int x) { return x * 1000000; }", "defect_tools": {"ubsan", "z3"}, "spec_ok": True},
        {"case_id": "SR-CONC-01", "source": "#include <thread>\nint x=0; void inc(){x++;}", "defect_tools": {"tsan"}, "spec_ok": True},
        {"case_id": "SR-INP-01", "source": "int parse(const char* argv[]) { return argv[1][0]; }", "defect_tools": {"fuzz", "asan"}, "spec_ok": True},
        {"case_id": "SR-BND-01", "source": "int sum(const std::vector<int>& v){ return v[0]; }", "defect_tools": {"asan", "ubsan", "property"}, "spec_ok": True},
        {"case_id": "SR-CONTRACT-01", "source": "int f(int n){ return n <= 0 ? 0 : n; }", "defect_tools": {"unit", "property", "z3"}, "spec_ok": False},
    ]
    all_actions = _candidate_actions()
    action_map = {a.name: a for a in all_actions}
    rng = random.Random(seed)
    strategies = ("fixed", "all_available", "randomized", "strataroute_adaptive")
    report: list[dict[str, Any]] = []

    for strategy in strategies:
        detected = 0
        total_cost = 0.0
        rows = []
        for case in cases:
            if strategy == "fixed":
                chosen = ["compile", "static", "unit", "boundary"]
            elif strategy == "all_available":
                chosen = []
                rem = budget_seconds
                for a in all_actions:
                    if a.mandatory or a.configured_seconds <= rem:
                        chosen.append(a.name)
                        rem -= a.configured_seconds
            elif strategy == "randomized":
                chosen = ["compile", "static", "unit", "boundary"]
                rem = max(0.0, budget_seconds - sum(action_map[n].configured_seconds for n in chosen))
                pool = [a for a in all_actions if not a.mandatory]
                rng.shuffle(pool)
                for a in pool:
                    if a.configured_seconds <= rem:
                        chosen.append(a.name)
                        rem -= a.configured_seconds
            else:
                plan = plan_verification(source=case["source"], specification_complete=case["spec_ok"],
                                         time_budget_seconds=budget_seconds)
                chosen = [a["name"] for a in plan["actions"]]
            cost = sum(action_map[n].configured_seconds for n in chosen if n in action_map)
            hit = bool(set(chosen) & case["defect_tools"])
            detected += int(hit)
            total_cost += cost
            rows.append({"case_id": case["case_id"], "selected": chosen, "cost_seconds": cost, "defect_detected": hit})

        report.append({
            "strategy": strategy,
            "cases": len(cases),
            "defects_detected": detected,
            "detection_rate": round(detected / len(cases), 4),
            "total_estimated_cost_seconds": total_cost,
            "detections_per_100s": round((detected / total_cost) * 100, 4) if total_cost else 0.0,
            "details": rows,
        })

    return {
        "budget_seconds": budget_seconds,
        "seed": seed,
        "case_count": len(cases),
        "strategies": report,
        "scope_note": "Deterministic cost-versus-risk comparison across 6 canonical C++ defect categories under matching budget.",
    }
