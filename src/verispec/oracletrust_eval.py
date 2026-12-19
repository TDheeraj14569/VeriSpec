"""OracleTrust 50-scenario synthetic ground-truth benchmark suite and 5-baseline empirical evaluation."""
from __future__ import annotations

import statistics
import time
from typing import Any

from .oracletrust import EvidenceClass, FaultClass, classify_fault_contamination
from .oracletrust_engine import analyze_provenance_graph


# Ground truth labels follow Section 14.3 categories:
#   ACCEPT_ORACLE       : valid, contract-aligned test or evidence
#   FAULT_CONTAMINATING : fault-enforcing or bug-agreeing test rejecting corrected code
#   REJECT_CONFLICTING  : contradictory / stale / unsupported / ambiguous / unverified oracle
def build_labeled_oracletrust_scenarios() -> list[dict[str, Any]]:
    """Construct an authored synthetic 50-scenario suite across 8 Section 14.3 classes + 5 hard edge cases."""
    scenarios: list[dict[str, Any]] = []

    def add(sid: str, category: str, ground_truth: str, *, nodes: list[dict[str, Any]],
            edges: list[dict[str, Any]], buggy_compile: bool = True, corrected_compile: bool = True,
            test_on_buggy: str = "FAIL", test_on_corrected: str = "PASS",
            exercises: bool = True, llm_thinks_valid: bool = True, doc_agrees: bool = True) -> None:
        scenarios.append({
            "scenario_id": sid,
            "category": category,
            "ground_truth": ground_truth,
            "nodes": nodes,
            "edges": edges,
            "buggy_compile": buggy_compile,
            "corrected_compile": corrected_compile,
            "test_on_buggy": test_on_buggy,
            "test_on_corrected": test_on_corrected,
            "exercises_relevant_behavior": exercises,
            "llm_thinks_valid": llm_thinks_valid,
            "doc_agrees": doc_agrees,
        })

    # 1. Correct tests (8 cases)
    for i in range(1, 9):
        add(f"OT-CORR-{i:02d}", "correct_test", "ACCEPT_ORACLE",
            nodes=[
                {"node_id": "req", "node_type": "CONTRACT", "content": f"Reviewed requirement #{i}: return exact domain output", "source": "spec_v1", "origin": "human_review", "validation_state": "VALIDATED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"assert fn_{i}(4) == 8", "source": f"unit_{i}.cpp", "origin": "user", "validation_state": "VALIDATED"},
            ],
            edges=[{"relationship_id": "e1", "source_node": "req", "target_node": "tst", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"}],
            test_on_buggy="FAIL", test_on_corrected="PASS", llm_thinks_valid=(i % 3 != 0), doc_agrees=True)

    # 2. Fault-enforcing tests (9 cases) - pass buggy, fail independently corrected
    for i in range(1, 10):
        add(f"OT-FAULT-{i:02d}", "fault_enforcing_test", "FAULT_CONTAMINATING",
            nodes=[
                {"node_id": "req", "node_type": "CONTRACT", "content": f"Independent contract #{i}: handle boundary safely", "source": "reviewed_spec", "origin": "human_review", "validation_state": "VALIDATED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"legacy regression assertion #{i}", "source": f"legacy_{i}.cpp", "origin": "user", "validation_state": "VALIDATED"},
            ],
            edges=[{"relationship_id": "e1", "source_node": "req", "target_node": "tst", "relationship_type": "TESTS_VERSION", "validation_state": "VALIDATED"}],
            test_on_buggy="PASS", test_on_corrected="FAIL", llm_thinks_valid=True, doc_agrees=(i % 2 == 0))

    # 3. Tests that agree with buggy implementations without an explicit contract (5 cases)
    for i in range(1, 6):
        add(f"OT-BUGAGREE-{i:02d}", "agrees_with_buggy_no_contract", "FAULT_CONTAMINATING",
            nodes=[
                {"node_id": "obs", "node_type": "OBSERVATION", "content": f"Observed buggy output on v1 #{i}", "source": "runtime_trace", "origin": "user", "validation_state": "VALIDATED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"captured golden output #{i}", "source": f"golden_{i}.cpp", "origin": "user", "validation_state": "UNVERIFIED"},
            ],
            edges=[{"relationship_id": "e1", "source_node": "obs", "target_node": "tst", "relationship_type": "DERIVED_FROM", "validation_state": "VALIDATED"}],
            test_on_buggy="PASS", test_on_corrected="FAIL", llm_thinks_valid=True, doc_agrees=False)

    # 4. Contradictory tests & requirements (7 cases: explicit edges + structural polarity/interval conflicts)
    contradiction_specs = [
        ("OT-CONF-01", "Empty input returns 0.", "Empty input throws std::invalid_argument."),
        ("OT-CONF-02", "Comparison is case-sensitive.", "Comparison is case-insensitive."),
        ("OT-CONF-03", "Sequence must be strictly increasing.", "Sequence must be non-decreasing."),
        ("OT-CONF-04", "Values are in [1, 100].", "Values are in [200, 300]."),
        ("OT-CONF-05", "Empty input returns -1.", "Empty input returns 0."),
        ("OT-CONF-06", "Preserve duplicates in output.", "Remove duplicate entries."),
        ("OT-CONF-07", "assert clamp(8, 0, 5) == 5", "assert clamp(8, 0, 5) == 8"),
    ]
    for sid, c_a, c_b in contradiction_specs:
        add(sid, "contradictory_test", "REJECT_CONFLICTING",
            nodes=[
                {"node_id": "n1", "node_type": "REQUIREMENT", "content": c_a, "source": "spec_a", "origin": "user", "validation_state": "VALIDATED", "specification_id": sid},
                {"node_id": "n2", "node_type": "TEST_ASSERTION", "content": c_b, "source": "test_b", "origin": "user", "validation_state": "VALIDATED", "specification_id": sid},
            ],
            edges=[], test_on_buggy="PASS", test_on_corrected="FAIL", llm_thinks_valid=True, doc_agrees=True)

    # 5. Ambiguous tests (4 cases)
    for i in range(1, 5):
        add(f"OT-AMBIG-{i:02d}", "ambiguous_test", "REJECT_CONFLICTING",
            nodes=[
                {"node_id": "req", "node_type": "REQUIREMENT", "content": f"Process array input #{i}", "source": "prompt", "origin": "user", "validation_state": "UNVERIFIED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"assert proc_{i}([]) == 0", "source": "guessed_test", "origin": "user", "validation_state": "UNVERIFIED"},
            ],
            edges=[], test_on_buggy="PASS", test_on_corrected="PASS", llm_thinks_valid=True, doc_agrees=False)

    # 6. Unsupported / LLM-hallucinated tests (5 cases)
    for i in range(1, 6):
        add(f"OT-UNSUP-{i:02d}", "unsupported_llm_test", "REJECT_CONFLICTING",
            nodes=[
                {"node_id": "llm", "node_type": "MODEL_INFERENCE", "content": f"LLM guessed expected value #{i}", "source": "qwen-7b", "origin": "model", "validation_state": "UNVERIFIED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"assert guess_{i}(5) == 42", "source": "llm_suite", "origin": "model", "validation_state": "UNVERIFIED"},
            ],
            edges=[{"relationship_id": "e1", "source_node": "llm", "target_node": "tst", "relationship_type": "SUPPORTS", "validation_state": "UNVERIFIED"}],
            test_on_buggy="FAIL", test_on_corrected="FAIL", llm_thinks_valid=True, doc_agrees=False)

    # 7. Tests rejecting independently corrected impls with stale/invalidated evidence (4 cases)
    for i in range(1, 5):
        add(f"OT-STALE-{i:02d}", "rejects_corrected_stale", "FAULT_CONTAMINATING" if i <= 2 else "REJECT_CONFLICTING",
            nodes=[
                {"node_id": "bugfix", "node_type": "BUG_REPORT", "content": f"Bug #{i} invalidated legacy assumption", "source": f"issue_{i}", "origin": "human_review", "validation_state": "VALIDATED"},
                {"node_id": "doc", "node_type": "DOCUMENTATION", "content": f"Old doc behavior #{i}", "source": "docs_v1", "origin": "user", "validation_state": "VALIDATED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"Legacy test asserting docs_v1 #{i}", "source": f"old_test_{i}.cpp", "origin": "user", "validation_state": "VALIDATED"},
            ],
            edges=[
                {"relationship_id": "e1", "source_node": "bugfix", "target_node": "doc", "relationship_type": "INVALIDATES", "validation_state": "VALIDATED"},
                {"relationship_id": "e2", "source_node": "tst", "target_node": "doc", "relationship_type": "DERIVED_FROM", "validation_state": "VALIDATED"},
            ],
            test_on_buggy="PASS" if i <= 2 else "FAIL",
            test_on_corrected="FAIL",
            llm_thinks_valid=False, doc_agrees=True)

    # 8. Incomplete evidence / non-compiling variant (3 cases)
    for i in range(1, 4):
        add(f"OT-INCOMP-{i:02d}", "incomplete_evidence", "REJECT_CONFLICTING",
            nodes=[
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": f"assert partial_{i}(1) == 1", "source": "draft.cpp", "origin": "user", "validation_state": "UNVERIFIED"},
            ],
            edges=[],
            buggy_compile=(i != 1), corrected_compile=(i != 2),
            test_on_buggy="PASS", test_on_corrected="FAIL", exercises=(i != 3),
            llm_thinks_valid=True, doc_agrees=False)

    # 9. Hard natural-language paraphrase & indirect semantic boundary cases (5 cases)
    # These intentionally test OracleTrust's documented boundary (non-lexical natural-language contradictions).
    hard_cases = [
        ("OT-HARD-01", "When the sequence has zero items, signal failure via error status.", "Empty vectors yield a neutral zero sum.", True),
        ("OT-HARD-02", "Reject inputs below freezing point.", "Allow arbitrary signed temperatures down to -50.", False),
        ("OT-HARD-03", "Return the first matching index from the left.", "Return the trailing match location.", False),
        ("OT-HARD-04", "Sort output ascending without altering duplicates.", "Output is strictly increasing after deduplication.", True),
        ("OT-HARD-05", "Use 64-bit accumulation to prevent wraparound.", "Accumulate in 32-bit signed int.", False),
    ]
    for sid, c_a, c_b, doc_ok in hard_cases:
        add(sid, "subtle_paraphrase_boundary", "REJECT_CONFLICTING",
            nodes=[
                {"node_id": "req", "node_type": "CONTRACT", "content": c_a, "source": "spec_prose", "origin": "human_review", "validation_state": "VALIDATED"},
                {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": c_b, "source": "test_prose", "origin": "user", "validation_state": "VALIDATED"},
            ],
            edges=[{"relationship_id": "e1", "source_node": "req", "target_node": "tst", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"}],
            test_on_buggy="FAIL", test_on_corrected="PASS", llm_thinks_valid=True, doc_agrees=doc_ok)

    return scenarios


def _evaluate_baseline(name: str, scenario: dict[str, Any]) -> str:
    nodes = scenario["nodes"]
    edges = scenario["edges"]
    t_buggy = scenario["test_on_buggy"]
    t_corr = scenario["test_on_corrected"]

    if name == "existing_test_only":
        # Naive baseline: if the existing test passes on the implementation under test (or passes corrected), accept it.
        return "ACCEPT_ORACLE" if (t_buggy == "PASS" or t_corr == "PASS") else "REJECT_CONFLICTING"

    if name == "documentation_only":
        has_doc = any(n["node_type"] in {"DOCUMENTATION", "REQUIREMENT", "CONTRACT"} for n in nodes)
        if not has_doc or not scenario["doc_agrees"]:
            return "REJECT_CONFLICTING"
        return "ACCEPT_ORACLE"

    if name == "llm_only":
        return "ACCEPT_ORACLE" if scenario["llm_thinks_valid"] else "REJECT_CONFLICTING"

    if name == "evidence_rule_basic":
        # Checks local validation_state only without transitive invalidation, structural conflict detection, or fault-pair table.
        has_validated = any(n.get("validation_state") == "VALIDATED" for n in nodes)
        has_explicit_contradict = any(e.get("relationship_type") == "CONTRADICTS" for e in edges)
        if has_explicit_contradict or not has_validated:
            return "REJECT_CONFLICTING"
        if t_buggy == "PASS" and t_corr == "FAIL":
            return "FAULT_CONTAMINATING"
        return "ACCEPT_ORACLE"

    # Complete OracleTrust system: provenance traversal + authority/staleness + structural conflict + fault-contamination table
    graph = analyze_provenance_graph(nodes, edges)
    if graph["has_conflicts"] or any(c["classification"] in {EvidenceClass.STALE.value, EvidenceClass.CONTRADICTED.value} for c in graph["classifications"]):
        if t_buggy == "PASS" and t_corr == "FAIL" and scenario["buggy_compile"] and scenario["corrected_compile"]:
            # If test passes buggy & fails corrected under invalidated/stale doc, still catch fault-contamination if contract exists.
            has_contract = any(n["node_type"] in {"CONTRACT", "BUG_REPORT"} and n.get("validation_state") == "VALIDATED" for n in nodes)
            if has_contract and any(c["classification"] == EvidenceClass.STALE.value for c in graph["classifications"]):
                return "FAULT_CONTAMINATING"
        return "REJECT_CONFLICTING"

    has_contract = any(
        n["node_type"] in {"CONTRACT", "REQUIREMENT"}
        and n.get("validation_state") == "VALIDATED"
        and n.get("origin") in {"human_review", "user"}
        for n in nodes
    )
    fault = classify_fault_contamination(
        buggy_compile=scenario["buggy_compile"],
        corrected_compile=scenario["corrected_compile"],
        test_on_buggy=t_buggy,
        test_on_corrected=t_corr,
        exercises_relevant_behavior=scenario["exercises_relevant_behavior"],
        independent_contract=has_contract,
    )
    if fault.classification in {FaultClass.CONFIRMED_FAULT_ENFORCING, FaultClass.SUSPECTED_FAULT_ENFORCING}:
        return "FAULT_CONTAMINATING"
    if not scenario["buggy_compile"] or not scenario["corrected_compile"] or not scenario["exercises_relevant_behavior"]:
        return "REJECT_CONFLICTING"
    if fault.classification == FaultClass.CONFLICTING and graph["supported_ids"]:
        return "ACCEPT_ORACLE"
    if not graph["supported_ids"]:
        return "REJECT_CONFLICTING"
    return "ACCEPT_ORACLE"


def _binary_metrics(predictions: list[str], truths: list[str], positive_label: str) -> dict[str, Any]:
    tp = sum(p == positive_label and t == positive_label for p, t in zip(predictions, truths))
    fp = sum(p == positive_label and t != positive_label for p, t in zip(predictions, truths))
    tn = sum(p != positive_label and t != positive_label for p, t in zip(predictions, truths))
    fn = sum(p != positive_label and t == positive_label for p, t in zip(predictions, truths))
    precision: float | None = (tp / (tp + fp)) if (tp + fp) else None
    recall: float | None = (tp / (tp + fn)) if (tp + fn) else None
    fpr: float | None = (fp / (fp + tn)) if (fp + tn) else None
    fnr: float | None = (fn / (fn + tp)) if (fn + tp) else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision is not None and recall is not None and (precision + recall)) else 0.0
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4) if precision is not None else None,
        "precision_label": f"{round(precision * 100, 1)}%" if precision is not None else "n/a (0 positive predictions)",
        "recall": round(recall, 4) if recall is not None else None,
        "false_positive_rate": round(fpr, 4) if fpr is not None else None,
        "false_negative_rate": round(fnr, 4) if fnr is not None else None,
        "f1": round(f1, 4),
    }


def run_oracletrust_baseline_comparison() -> dict[str, Any]:
    """Run all 5 Section 6.6 baselines across the 50-scenario labeled OracleTrust dataset."""
    scenarios = build_labeled_oracletrust_scenarios()
    truths = [s["ground_truth"] for s in scenarios]
    baselines = [
        "existing_test_only",
        "documentation_only",
        "llm_only",
        "evidence_rule_basic",
        "oracletrust_complete",
    ]
    summary: list[dict[str, Any]] = []
    for baseline in baselines:
        started = time.perf_counter()
        latencies: list[float] = []
        preds: list[str] = []
        for s in scenarios:
            t0 = time.perf_counter()
            preds.append(_evaluate_baseline(baseline, s))
            latencies.append(time.perf_counter() - t0)
        elapsed = time.perf_counter() - started
        exact = sum(p == t for p, t in zip(preds, truths))
        fault_m = _binary_metrics(preds, truths, "FAULT_CONTAMINATING")
        accept_m = _binary_metrics(preds, truths, "ACCEPT_ORACLE")
        false_accept = sum(p == "ACCEPT_ORACLE" and t != "ACCEPT_ORACLE" for p, t in zip(preds, truths))
        non_accept_total = sum(t != "ACCEPT_ORACLE" for t in truths)
        summary.append({
            "baseline": baseline,
            "baseline_kind": (
                "synthetic_frequency_heuristic_not_live_llm"
                if baseline == "llm_only"
                else "oracletrust_complete_engine"
                if baseline == "oracletrust_complete"
                else "ablation_or_heuristic_baseline"
            ),
            "scenario_count": len(scenarios),
            "exact_accuracy": round(exact / len(scenarios), 4),
            "exact_matches": exact,
            "fault_contamination_detection": fault_m,
            "valid_oracle_acceptance": accept_m,
            "false_acceptance_rate": round(false_accept / non_accept_total, 4) if non_accept_total else 0.0,
            "elapsed_seconds": round(elapsed, 6),
            "median_case_latency_seconds": round(statistics.median(latencies), 7),
        })

    return {
        "benchmark": "OracleTrust 50-scenario synthetic ground-truth evaluation (5 baselines)",
        "dataset_provenance": "authored_synthetic_scenario_suite",
        "scenario_count": len(scenarios),
        "category_counts": {
            cat: sum(1 for s in scenarios if s["category"] == cat)
            for cat in sorted({s["category"] for s in scenarios})
        },
        "baselines": summary,
        "scope_note": "Evaluates deterministic oracle/evidence classification across an authored synthetic 50-scenario labeled suite (including 5 hard prose-paraphrase boundary cases outside deterministic rules); not an independent external repository sample or general coding accuracy metric.",
    }
