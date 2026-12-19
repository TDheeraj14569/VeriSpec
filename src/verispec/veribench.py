from __future__ import annotations

import math
import statistics
import time

from .oracletrust import FaultClass, classify_fault_contamination


def run_oracletrust_microbench() -> dict:
    """A small deterministic classifier regression benchmark; not a model-quality claim."""
    cases = [
        (True, True, "PASS", "FAIL", True, True, FaultClass.CONFIRMED_FAULT_ENFORCING),
        (True, True, "PASS", "FAIL", True, False, FaultClass.SUSPECTED_FAULT_ENFORCING),
        (True, True, "FAIL", "PASS", True, True, FaultClass.CONFLICTING),
        (True, True, "PASS", "PASS", True, True, FaultClass.NOT_DEMONSTRATED),
        (False, True, "PASS", "FAIL", True, True, FaultClass.UNVERIFIED),
        (True, True, "FAIL", "FAIL", True, True, FaultClass.UNVERIFIED),
        (True, True, "PASS", "FAIL", False, True, FaultClass.NOT_DEMONSTRATED),
    ]
    started = time.perf_counter()
    rows = []
    for i, (bc, cc, buggy, corrected, exercises, trusted, expected) in enumerate(cases, 1):
        case_started = time.perf_counter()
        result = classify_fault_contamination(buggy_compile=bc, corrected_compile=cc,
                                              test_on_buggy=buggy, test_on_corrected=corrected,
                                              exercises_relevant_behavior=exercises,
                                              independent_contract=trusted)
        rows.append({"case": i, "expected": expected.value,
                     "actual": result.classification.value,
                     "passed": result.classification == expected,
                     "latency_seconds": time.perf_counter() - case_started})
    elapsed = time.perf_counter() - started
    passed = sum(1 for row in rows if row["passed"])
    latencies: list[float] = sorted(float(row["latency_seconds"]) for row in rows)
    p95_index = min(len(latencies) - 1, math.ceil(0.95 * len(latencies)) - 1)
    return {"suite": "OracleTrust decision-table microbench v1",
            "scope": "Unit-level classifier validation only; no model or generated-code quality measurement.",
            "sample_count": len(rows), "passed": passed, "failed": len(rows) - passed,
            "accuracy": passed / len(rows), "elapsed_seconds": elapsed,
            "median_latency_seconds": statistics.median(latencies),
            "p95_latency_seconds": latencies[p95_index],
            "rows": rows}
