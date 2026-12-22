from __future__ import annotations

import copy
import json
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
        if value == 0:
            return
        candidates = {0}
        if abs(value) > 1:
            candidates.add(1 if value > 0 else -1)
        elif value == -1:
            candidates.add(1)
        magnitude = abs(value)
        while magnitude > 1:
            magnitude //= 2
            candidates.add(magnitude if value >= 0 else -magnitude)
        if value > 0:
            candidates.update(value - (value // divisor) for divisor in (4, 8, 16, 32) if value // divisor)
        else:
            candidates.update(value + (abs(value) // divisor) for divisor in (4, 8, 16, 32) if abs(value) // divisor)
        current_key = (abs(value), 1 if value < 0 else 0, value)
        for candidate in sorted(candidates, key=lambda item: (abs(item), 1 if item < 0 else 0, item)):
            cand_key = (abs(candidate), 1 if candidate < 0 else 0, candidate)
            if cand_key < current_key:
                yield candidate
        return
    if isinstance(value, float) and math.isfinite(value):
        if value == 0.0:
            return
        candidates_f = [0.0, float(math.trunc(value)), float(round(value))]
        if abs(value) > 1.0:
            candidates_f.append(-1.0 if value < 0 else 1.0)
        half = value / 2.0
        if math.isfinite(half) and abs(half) < abs(value):
            candidates_f.append(half)
        for f_cand in candidates_f:
            if (
                f_cand != value
                and math.isfinite(f_cand)
                and (abs(f_cand) < abs(value) or (abs(f_cand) == abs(value) and value < 0 and f_cand > 0))
            ):
                yield f_cand
        return
    if isinstance(value, str):
        if not value:
            return
        yield ""
        size = len(value)
        chunk = max(1, size // 2)
        while chunk:
            for start in range(0, size, chunk):
                sub_list = value[:start] + value[min(size, start + chunk):]
                if len(sub_list) < size:
                    yield sub_list
            chunk //= 2
        return
    if isinstance(value, list):
        size = len(value)
        if size:
            yield []
        chunk = max(1, size // 2)
        while chunk:
            for start in range(0, size, chunk):
                sub_items = value[:start] + value[min(size, start + chunk):]
                if len(sub_items) < size:
                    yield sub_items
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
    deadline_monotonic: float | None = None,
) -> tuple[dict[str, Any], int, bool]:
    """Zeller/Hildebrandt delta debugging (`ddmin`) for list/str sequence arguments."""
    seq = current["arguments"][argument_index]
    n = 2
    while len(seq) >= 2 and attempts < attempt_budget:
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            return current, attempts, True
        chunk = max(1, len(seq) // n)
        slices = [seq[i:min(len(seq), i + chunk)] for i in range(0, len(seq), chunk)]
        reduced = False
        # Try keeping each chunk (coarse granularity reduction first).
        if len(slices) > 1:
            for sub in slices:
                if attempts >= attempt_budget:
                    return current, attempts, True
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    return current, attempts, True
                candidate = copy.deepcopy(current)
                candidate["arguments"][argument_index] = sub
                attempts += 1
                if failure_probe(copy.deepcopy(candidate)) == failure_class:
                    current = candidate
                    seq = sub
                    n = 2
                    reduced = True
                    break
        if attempts >= attempt_budget:
            return current, attempts, True
        if reduced:
            continue
        # Try removing each chunk (complement slices).
        if len(slices) > 2:
            for i in range(len(slices)):
                if attempts >= attempt_budget:
                    return current, attempts, True
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    return current, attempts, True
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
        if attempts >= attempt_budget:
            return current, attempts, True
        if reduced:
            continue
        if n >= len(seq):
            break
        n = min(len(seq), n * 2)
    return current, attempts, (attempts >= attempt_budget and len(seq) >= 2)


def minimize_test_case(
    case: dict[str, Any],
    failure_probe: Callable[[dict[str, Any]], str | None],
    *,
    attempt_budget: int = 100,
    deadline_monotonic: float | None = None,
    recompute_expected: Callable[[list[Any]], Any] | None = None,
) -> dict[str, Any]:
    """Find a deterministic reduced reproducer via ddmin + value shrinking respecting monotonic deadlines."""
    if not 1 <= attempt_budget <= 1000:
        raise ValueError("attempt_budget must be between 1 and 1000")
    original = copy.deepcopy(case)
    started = time.perf_counter()

    def _probe_with_oracle(cand: dict[str, Any]) -> str | None:
        if recompute_expected is not None and isinstance(cand.get("arguments"), list):
            cand["expected"] = recompute_expected(list(cand["arguments"]))
        return failure_probe(cand)
    if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
        return {
            "status": "BUDGET_EXHAUSTED",
            "budget_exhausted": True,
            "reduced": False,
            "initial_case": original,
            "reduced_case": original,
            "attempts": 0,
            "failure_class": None,
            "elapsed_seconds": time.perf_counter() - started,
            "minimality": "Job time deadline already exhausted before minimization started.",
        }
    failure_class = _probe_with_oracle(copy.deepcopy(original))
    attempts = 1
    if failure_class is None:
        return {
            "status": "NOT_REPRODUCIBLE",
            "budget_exhausted": False,
            "reduced": False,
            "initial_case": original,
            "reduced_case": original,
            "attempts": attempts,
            "failure_class": None,
            "elapsed_seconds": time.perf_counter() - started,
            "minimality": "No failure reproduced; no minimization claimed.",
        }
    current = copy.deepcopy(original)
    arguments = current.get("arguments")
    if not isinstance(arguments, list):
        return {
            "status": "UNSUPPORTED_INPUT_SHAPE",
            "budget_exhausted": False,
            "reduced": False,
            "initial_case": original,
            "reduced_case": original,
            "attempts": attempts,
            "failure_class": failure_class,
            "elapsed_seconds": time.perf_counter() - started,
            "minimality": "Only JSON cases with an arguments array are supported.",
        }

    def _bound_probe(cand: dict[str, Any]) -> str | None:
        res_cls = _probe_with_oracle(cand)
        if res_cls == failure_class:
            # Update current's expected consistently if recomputed for a shrinking step
            return res_cls
        return None

    used_ddmin = False
    budget_exhausted = False
    visited_states: set[str] = {json.dumps(current["arguments"], sort_keys=True, default=str)}
    for argument_index in range(len(arguments)):
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            budget_exhausted = True
            break
        if isinstance(current["arguments"][argument_index], (list, str)) and attempts < attempt_budget:
            used_ddmin = True
            current, attempts, dd_exhausted = _ddmin_sequence(
                current, argument_index, failure_class, _bound_probe, attempt_budget, attempts,
                deadline_monotonic=deadline_monotonic,
            )
            visited_states.add(json.dumps(current["arguments"], sort_keys=True, default=str))
            if recompute_expected is not None and isinstance(current.get("arguments"), list):
                current["expected"] = recompute_expected(list(current["arguments"]))
            if dd_exhausted:
                budget_exhausted = True
                break
        improved = True
        while improved:
            improved = False
            value = current["arguments"][argument_index]
            for candidate_value in _shrinks(value):
                if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
                    budget_exhausted = True
                    break
                candidate = copy.deepcopy(current)
                candidate["arguments"][argument_index] = candidate_value
                state_key = json.dumps(candidate["arguments"], sort_keys=True, default=str)
                if state_key in visited_states:
                    continue
                if attempts >= attempt_budget:
                    budget_exhausted = True
                    break
                visited_states.add(state_key)
                attempts += 1
                if _probe_with_oracle(candidate) == failure_class:
                    current = candidate
                    improved = True
                    break
            if budget_exhausted:
                break
        if budget_exhausted:
            break
    was_reduced = current != original
    status = "BUDGET_EXHAUSTED" if budget_exhausted else ("REDUCED" if was_reduced else "UNCHANGED")
    expected_recomputed = recompute_expected is not None
    if was_reduced and not expected_recomputed and failure_class != "runtime_failure":
        # Never keep a stale expected value from the unreduced original input when reducing assertion inputs without an oracle.
        current["original_expected"] = original.get("expected")
        current["expected"] = None
        current["expected_unknown"] = True
    return {
        "status": status,
        "budget_exhausted": budget_exhausted,
        "reduced": was_reduced,
        "initial_case": original,
        "reduced_case": current,
        "attempts": attempts,
        "failure_class": failure_class,
        "oracle_mode": "dynamic_recomputed_expected" if expected_recomputed else (
            "crash_invariant" if failure_class == "runtime_failure" else (
                "expected_unknown_unrecomputed" if was_reduced else "fixed_expected_snapshot"
            )
        ),
        "method": "ddmin+value_shrink" if used_ddmin else "value_shrink",
        "elapsed_seconds": time.perf_counter() - started,
        "minimality": (
            "Minimization halted before exhausting shrink candidates (attempt_budget or deadline reached); partial witness retained without minimality guarantee."
            if budget_exhausted
            else (
                "Arguments minimized against failure class without an independent expected-output oracle; reduced_case['expected'] marked unknown."
                if (was_reduced and not expected_recomputed and failure_class != "runtime_failure")
                else "Verified delta-debugged reduction (re-probed after every step); 1-minimality verified across generated shrink candidates."
            )
        ),
    }
