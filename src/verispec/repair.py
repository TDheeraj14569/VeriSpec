from __future__ import annotations

import difflib
import hashlib
import re
import time
from collections.abc import Callable
from typing import Any

from .repograph import _scan_cpp_lexical

FORBIDDEN_UNSAFE_PATTERNS = (
    (re.compile(r"\bsystem\s*\("), "Calls std::system(), which is disallowed in repaired candidate code."),
    (re.compile(r"\bpopen\s*\("), "Calls popen(), which is disallowed in repaired candidate code."),
    (
        re.compile(r"\b(?:execl|execlp|execle|execv|execvp|execve|execvpe|fexecve)\s*\("),
        "Calls exec*() family, which is disallowed in repaired candidate code.",
    ),
    (
        re.compile(r"\bposix_spawnp?\s*\("),
        "Calls posix_spawn*(), which is disallowed in repaired candidate code.",
    ),
    (re.compile(r"\bfork\s*\("), "Calls fork(), which is disallowed in repaired candidate code."),
    (re.compile(r"\bvfork\s*\("), "Calls vfork(), which is disallowed in repaired candidate code."),
    (re.compile(r"\bgets\s*\("), "Calls unsafe gets()."),
    (re.compile(r"\b__asm__\b|\b__asm\b|\basm\s+(?:volatile\s*)?\("), "Contains inline assembly."),
)


def source_hash(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _revision(number: int, source: str, result: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"revision": number, "source_code": source, "sha256": source_hash(source),
            "verification": result}


ACCEPTED_EXTRA_STATUSES = {"PASS", "STATIC_PASS", "VERIFIED_FOR_SPECIFIED_PROPERTY"}


def validate_patch_structure(
    candidate: str,
    previous: str,
    *,
    specification: dict[str, Any] | None = None,
    ast_validator: Callable[[str], dict[str, Any]] | None = None,
    require_ast_pass: bool = False,
) -> tuple[bool, dict[str, Any], str | None]:
    """Validate candidate patch size, diff sanity, unsafe operations, and optional AST signature."""
    nonempty = bool(candidate.strip())
    size_ok = len(candidate.encode("utf-8")) <= 100_000
    changed = candidate != previous
    if not nonempty or not size_ok:
        return False, {"nonempty": nonempty, "size_within_limit": size_ok, "changed": changed}, \
            "Model output did not contain a non-empty source file within the size limit."
    if not changed:
        return False, {"nonempty": True, "size_within_limit": True, "changed": False}, \
            "Candidate is identical to the preceding revision."

    lexical_code, _ = _scan_cpp_lexical(candidate)
    for pattern, reason in FORBIDDEN_UNSAFE_PATTERNS:
        if pattern.search(lexical_code):
            return False, {"nonempty": True, "size_within_limit": True, "unsafe_operation": reason}, \
                f"Patch rejected: {reason}"

    if specification and specification.get("function_name"):
        fn_name = str(specification["function_name"])
        leaf_name = fn_name.split("::")[-1]
        if not re.search(rf"\b{re.escape(leaf_name)}\b", lexical_code):
            return False, {"nonempty": True, "size_within_limit": True, "missing_target_symbol": fn_name}, \
                f"Patch rejected: target specification symbol `{fn_name}` was removed."

    ast_summary: dict[str, Any] | None = None
    if ast_validator is not None:
        ast_summary = ast_validator(candidate) or {}
        ast_status = str(ast_summary.get("status") or "").upper()
        if ast_status == "SIGNATURE_MISMATCH":
            return False, {"nonempty": True, "size_within_limit": True, "ast_lock": ast_summary}, \
                "Patch rejected: AST-Lock detected a function signature mismatch against the approved specification."
        if ast_status == "PARSE_FAILED":
            return False, {"nonempty": True, "size_within_limit": True, "ast_lock": ast_summary}, \
                "Patch rejected: AST-Lock failed to parse candidate C++ translation unit."
        if require_ast_pass and ast_status != "PASS":
            return False, {"nonempty": True, "size_within_limit": True, "ast_lock": ast_summary}, \
                f"Patch blocked/inconclusive: mandatory AST-Lock returned {ast_status or 'MISSING_STATUS'}."

    return True, {"nonempty": True, "size_within_limit": True, "changed": True, "ast_lock": ast_summary}, None


def bounded_repair(*, specification: dict[str, Any], source: str, max_attempts: int,
                   test_candidate: Callable[[str], dict[str, Any]],
                   generate_candidate: Callable[[str, dict[str, Any], int], dict[str, Any]],
                   minimize_failure: Callable[[dict[str, Any], str], dict[str, Any] | None] | None = None,
                   ast_validator: Callable[[str], dict[str, Any]] | None = None,
                   require_ast_pass: bool = False,
                   additional_verify: Callable[[str], dict[str, Any]] | None = None,
                   time_budget_seconds: float | None = None) -> dict[str, Any]:
    """Generate/test at most three scoped source revisions; never alters specs or repository files."""
    if not 1 <= max_attempts <= 3:
        raise ValueError("max_attempts must be between one and three")
    started = time.perf_counter()
    current = source
    current_revision = 0
    baseline = test_candidate(current)
    baseline_extra: dict[str, Any] | None = None
    if baseline.get("status") == "PASS" and additional_verify is not None:
        baseline_extra = additional_verify(current)
    revisions = [_revision(0, current, {
        **baseline,
        **({"additional_verification": baseline_extra} if baseline_extra is not None else {}),
    })]
    attempts: list[dict[str, Any]] = []
    extra_ok = (
        baseline_extra is None
        or (
            isinstance(baseline_extra, dict)
            and str(baseline_extra.get("status") or "").upper() in ACCEPTED_EXTRA_STATUSES
        )
    )
    if baseline.get("status") == "PASS" and extra_ok:
        return {"status": "NOT_NEEDED", "attempts": attempts, "revisions": revisions,
                "final_revision": 0, "elapsed_seconds": time.perf_counter() - started,
                "scope": "The initial implementation passed all supplied tests and additional verification checks."}
    if baseline.get("status") in {"BLOCKED", "TIMEOUT", "UNSUPPORTED"} or (
        isinstance(baseline_extra, dict) and str(baseline_extra.get("status") or "").upper() in {"BLOCKED", "TIMEOUT", "UNSUPPORTED"}
    ):
        fail_src = baseline_extra or baseline
        out_status = "TIMEOUT" if str(fail_src.get("status") or "").upper() == "TIMEOUT" else "BLOCKED"
        return {"status": out_status, "attempts": attempts, "revisions": revisions,
                "final_revision": 0, "initial_failure": fail_src,
                "elapsed_seconds": time.perf_counter() - started,
                "scope": "Repair did not run because the initial baseline verification could not complete."}
    if not specification.get("content_hash"):
        return {"status": "INCONCLUSIVE", "attempts": attempts, "revisions": revisions,
                "final_revision": 0, "initial_failure": baseline_extra or baseline,
                "elapsed_seconds": time.perf_counter() - started,
                "scope": "An approved, hashed specification is required for repair."}

    passing_baseline_ids = {
        str(row.get("case_id"))
        for row in (baseline.get("case_results") or [])
        if row.get("status") == "PASS" and row.get("case_id") is not None
    }
    failure = baseline_extra if (baseline.get("status") == "PASS" and baseline_extra is not None) else baseline
    if minimize_failure is not None:
        minimized = minimize_failure(failure, current)
        if minimized:
            failure = {**failure, "minimized_counterexample": minimized}

    for attempt_number in range(1, max_attempts + 1):
        if time_budget_seconds is not None and (time.perf_counter() - started) >= time_budget_seconds:
            attempts.append({"attempt": attempt_number, "status": "TIMEOUT",
                             "reason": "Repair time budget exhausted before generating candidate."})
            break
        generated = generate_candidate(current, failure, attempt_number)
        candidate = generated.get("source_code")
        candidate_text = candidate if isinstance(candidate, str) else ""
        valid_struct, structural, reject_reason = validate_patch_structure(
            candidate_text,
            current,
            specification=specification,
            ast_validator=ast_validator,
            require_ast_pass=require_ast_pass,
        )
        if not valid_struct:
            attempts.append({"attempt": attempt_number, "status": "REJECTED",
                             "reason": reject_reason,
                             "structural_validation": structural,
                             "model_metrics": generated.get("model_metrics")})
            continue

        if time_budget_seconds is not None and (time.perf_counter() - started) >= time_budget_seconds:
            attempts.append({"attempt": attempt_number, "status": "TIMEOUT",
                             "reason": "Repair time budget exhausted before test execution."})
            break

        verification = test_candidate(candidate_text)
        case_rows = verification.get("case_results")
        now_passing_ids = {
            str(row.get("case_id"))
            for row in (case_rows or [])
            if row.get("status") == "PASS" and row.get("case_id") is not None
        }
        regressed_cases = sorted(passing_baseline_ids - now_passing_ids) if case_rows else sorted(passing_baseline_ids)
        missing_regression_detail = bool(passing_baseline_ids and not case_rows)

        extra_checks: dict[str, Any] | None = None
        extra_passed = True
        if verification.get("status") == "PASS" and additional_verify is not None:
            if time_budget_seconds is not None and (time.perf_counter() - started) >= time_budget_seconds:
                extra_checks = {"status": "TIMEOUT", "reason": "Repair time budget exhausted before additional verification."}
                extra_passed = False
            else:
                extra_checks = additional_verify(candidate_text)
                extra_passed = (
                    isinstance(extra_checks, dict)
                    and str(extra_checks.get("status") or "").upper() in ACCEPTED_EXTRA_STATUSES
                )

        revision_id = len(revisions)
        revisions.append(_revision(revision_id, candidate_text, {
            **verification,
            **({"additional_verification": extra_checks} if extra_checks is not None else {}),
        }))
        patch = "".join(difflib.unified_diff(current.splitlines(keepends=True),
                                             candidate_text.splitlines(keepends=True),
                                             fromfile=f"revision-{revision_id - 1}", tofile=f"revision-{revision_id}"))

        accepted = (
            verification.get("status") == "PASS"
            and not regressed_cases
            and not missing_regression_detail
            and extra_passed
        )
        extra_status = str((extra_checks or {}).get("status") or "").upper()
        if accepted:
            attempt_status = "ACCEPTED"
        elif regressed_cases or missing_regression_detail:
            attempt_status = "REJECTED_REGRESSION"
        elif extra_checks is not None and extra_status in {"BLOCKED", "TIMEOUT", "UNSUPPORTED", "INCONCLUSIVE"}:
            attempt_status = extra_status
        else:
            attempt_status = "FAILED"
        attempt = {
            "attempt": attempt_number,
            "status": attempt_status,
            "revision": revision_id,
            "patch": patch,
            "patch_summary": generated.get("patch_summary"),
            "regressed_cases": regressed_cases,
            "structural_validation": structural,
            "additional_verification": extra_checks,
            "model_metrics": generated.get("model_metrics"),
            "test_result": verification,
        }
        attempts.append(attempt)

        if accepted:
            return {"status": "REPAIRED", "attempts": attempts, "revisions": revisions,
                    "final_revision": revision_id, "final_source_code": candidate_text,
                    "initial_code_hash": revisions[0]["sha256"], "final_code_hash": source_hash(candidate_text),
                    "elapsed_seconds": time.perf_counter() - started,
                    "scope": "The final revision passed the supplied regression tests and configured additional checks; this does not prove general correctness."}

        # Preserve additional verification failure diagnostics so later attempts never see "Failure (PASS)".
        next_failure = dict(verification)
        if not extra_passed and isinstance(extra_checks, dict):
            extra_parts: list[str] = []
            if extra_checks.get("reason"):
                extra_parts.append(str(extra_checks["reason"]))
            if extra_checks.get("stderr"):
                extra_parts.append(str(extra_checks["stderr"]))
            details = extra_checks.get("details")
            if isinstance(details, dict):
                for tool_key, tool_res in details.items():
                    if not isinstance(tool_res, dict):
                        continue
                    t_status = str(tool_res.get("status") or "UNKNOWN")
                    if t_status not in ACCEPTED_EXTRA_STATUSES:
                        t_msg = tool_res.get("reason") or tool_res.get("stderr") or tool_res.get("warnings") or ""
                        extra_parts.append(f"[{tool_key}:{t_status}] {str(t_msg)[:1200]}")
            combined_stderr = "\n".join(part for part in (verification.get("stderr"), *extra_parts) if part)
            next_failure = {
                **verification,
                "status": (extra_checks.get("status") or "FAILED") if verification.get("status") == "PASS" else verification.get("status"),
                "stderr": combined_stderr,
                "additional_verification": extra_checks,
            }

        # Do not advance `current` to a candidate that broke previously passing regression cases,
        # failed to compile, or whose mandatory additional verification was blocked/timed out.
        if (
            not regressed_cases
            and not missing_regression_detail
            and verification.get("status") not in {"COMPILE_FAILED", "BLOCKED", "TIMEOUT"}
            and extra_status not in {"BLOCKED", "TIMEOUT", "UNSUPPORTED", "INCONCLUSIVE"}
        ):
            current = candidate_text
            current_revision = revision_id
            failure = next_failure
            if minimize_failure is not None:
                minimized = minimize_failure(failure, current)
                if minimized:
                    failure = {**failure, "minimized_counterexample": minimized}
        else:
            failure = {
                **next_failure,
                "regressed_cases": regressed_cases,
                "previous_failure": failure.get("status"),
            }

    timed_out = bool(attempts and attempts[-1].get("status") == "TIMEOUT")
    return {"status": "TIMEOUT" if timed_out else "FAILED", "attempts": attempts, "revisions": revisions,
            "final_revision": current_revision, "final_source_code": current,
            "initial_code_hash": revisions[0]["sha256"], "final_code_hash": source_hash(current),
            "elapsed_seconds": time.perf_counter() - started,
            "scope": (
                "Repair time budget was exhausted before satisfying all acceptance criteria."
                if timed_out
                else "The configured repair budget was exhausted without satisfying all acceptance criteria."
            )}


def rollback_revision(result: dict[str, Any], revision_number: int) -> dict[str, Any]:
    revisions = result.get("revisions")
    if not isinstance(revisions, list) or not 0 <= revision_number < len(revisions):
        raise ValueError("Requested repair revision does not exist.")
    revision = revisions[revision_number]
    return {"selected_revision": revision_number, "source_code": revision["source_code"],
            "sha256": revision["sha256"], "verification": revision.get("verification"),
            "scope": "Source revision exported for caller review; no project file was modified."}
