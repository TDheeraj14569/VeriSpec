from __future__ import annotations

import copy
import math
import time
from collections.abc import Callable, Iterator
from typing import Any


def _shrinks(value: Any) -> Iterator[Any]:
    if isinstance(value, bool):
        if value:
            yield False
        return
    if isinstance(value, int):
        candidates = {0, 1 if value > 0 else -1}
        magnitude = abs(value)
        while magnitude > 1:
            magnitude //= 2
            candidates.add(magnitude if value >= 0 else -magnitude)
        if value >= 0:
            candidates.update(value - (value // divisor) for divisor in (4, 8, 16, 32) if value // divisor)
        else:
            candidates.update(value + (abs(value) // divisor) for divisor in (4, 8, 16, 32) if abs(value) // divisor)
        for candidate in sorted(candidates, key=lambda item: (abs(item), item)):
            if candidate != value:
                yield candidate
        return
    if isinstance(value, float) and math.isfinite(value):
        for candidate in (0.0, -1.0 if value < 0 else 1.0, value / 2.0):
            if candidate != value and math.isfinite(candidate):
                yield candidate
        return
    if isinstance(value, str):
        if value:
            yield ""
        size = len(value)
        chunk = max(1, size // 2)
        while chunk:
            for start in range(0, size, chunk):
                yield value[:start] + value[min(size, start + chunk):]
            chunk //= 2
        return
    if isinstance(value, list):
        size = len(value)
        if size:
            yield []
        chunk = max(1, size // 2)
        while chunk:
            for start in range(0, size, chunk):
                yield value[:start] + value[min(size, start + chunk):]
            chunk //= 2
        for index, item in enumerate(value):
            for smaller in _shrinks(item):
                yield value[:index] + [smaller] + value[index + 1:]


def _ddmin_sequence(
    current: dict[str, Any],
    argument_index: int,
    failure_class: str,
    failure_probe: Callable[[dict[str, Any]], str | None],
    attempt_budget: int,
    attempts: int,
) -> tuple[dict[str, Any], int]:
    """Zeller/Hildebrandt delta debugging (`ddmin`) for list/str sequence arguments."""
    seq = current["arguments"][argument_index]
    n = 2
    while len(seq) >= 2 and attempts < attempt_budget:
        chunk = max(1, len(seq) // n)
        slices = [seq[i:min(len(seq), i + chunk)] for i in range(0, len(seq), chunk)]
        reduced = False
        # Try keeping each chunk (coarse granularity reduction first).
        if len(slices) > 1:
            for sub in slices:
                if attempts >= attempt_budget:
                    break
                candidate = copy.deepcopy(current)
                candidate["arguments"][argument_index] = sub
                attempts += 1
                if failure_probe(copy.deepcopy(candidate)) == failure_class:
                    current = candidate
                    seq = sub
                    n = 2
                    reduced = True
                    break
        if reduced:
            continue
        # Try removing each chunk (complement slices).
        if len(slices) > 2:
            for i in range(len(slices)):
                if attempts >= attempt_budget:
                    break
                complement = seq[:0].join(slices[:i] + slices[i + 1:]) if isinstance(seq, str) else [
                    x for j, sl in enumerate(slices) if j != i for x in sl
                ]
                candidate = copy.deepcopy(current)
                candidate["arguments"][argument_index] = complement
                attempts += 1
                if failure_probe(copy.deepcopy(candidate)) == failure_class:
                    current = candidate
                    seq = complement
                    n = max(n - 1, 2)
                    reduced = True
                    break
        if reduced:
            continue
        if n >= len(seq):
            break
        n = min(len(seq), n * 2)
    return current, attempts


def minimize_test_case(case: dict[str, Any], failure_probe: Callable[[dict[str, Any]], str | None],
                       *, attempt_budget: int = 100) -> dict[str, Any]:
    """Find a deterministic reduced reproducer via ddmin + value shrinking; verifies every reduction."""
    if not 1 <= attempt_budget <= 1000:
        raise ValueError("attempt_budget must be between 1 and 1000")
    original = copy.deepcopy(case)
    failure_class = failure_probe(copy.deepcopy(original))
    started = time.perf_counter()
    attempts = 1
    if failure_class is None:
        return {"status": "NOT_REPRODUCIBLE", "initial_case": original,
                "reduced_case": original, "attempts": attempts,
                "failure_class": None, "elapsed_seconds": time.perf_counter() - started,
                "minimality": "No failure reproduced; no minimization claimed."}
    current = copy.deepcopy(original)
    arguments = current.get("arguments")
    if not isinstance(arguments, list):
        return {"status": "UNSUPPORTED_INPUT_SHAPE", "initial_case": original,
                "reduced_case": original, "attempts": attempts,
                "failure_class": failure_class, "elapsed_seconds": time.perf_counter() - started,
                "minimality": "Only JSON cases with an arguments array are supported."}
    used_ddmin = False
    for argument_index in range(len(arguments)):
        if isinstance(current["arguments"][argument_index], (list, str)) and attempts < attempt_budget:
            used_ddmin = True
            current, attempts = _ddmin_sequence(
                current, argument_index, failure_class, failure_probe, attempt_budget, attempts
            )
        improved = True
        while improved and attempts < attempt_budget:
            improved = False
            value = current["arguments"][argument_index]
            seen = set()
            for candidate_value in _shrinks(value):
                key = repr(candidate_value)
                if key in seen:
                    continue
                seen.add(key)
                candidate = copy.deepcopy(current)
                candidate["arguments"][argument_index] = candidate_value
                attempts += 1
                if failure_probe(copy.deepcopy(candidate)) == failure_class:
                    current = candidate
                    improved = True
                    break
                if attempts >= attempt_budget:
                    break
    return {"status": "REDUCED" if current != original else "UNCHANGED",
            "initial_case": original, "reduced_case": current,
            "attempts": attempts, "failure_class": failure_class,
            "method": "ddmin+value_shrink" if used_ddmin else "value_shrink",
            "elapsed_seconds": time.perf_counter() - started,
            "minimality": "Verified delta-debugged reduction (re-probed after every step); 1-minimality holds only up to attempt_budget."}
