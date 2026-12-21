#!/usr/bin/env python3
"""Run one explicit local model trial through VeriSpec's API and sandbox."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from verispec.veribench_tasks import TASKS, _evaluate_task, build_generation_prompt  # noqa: E402

TERMINAL_STATES = {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}


def request_json(base_url: str, method: str, route: str,
                 payload: dict[str, Any] | None = None, timeout: int = 30) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers: dict[str, str] = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    operator_token = os.getenv("VERISPEC_OPERATOR_TOKEN", "").strip()
    if operator_token:
        headers["X-VeriSpec-Operator-Token"] = operator_token
    request = Request(base_url.rstrip("/") + route, data=data, method=method, headers=headers)
    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read(4000).decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {route} returned HTTP {exc.code}: {detail}") from exc
    except (URLError, TimeoutError) as exc:
        raise RuntimeError(f"{method} {route} could not reach the local VeriSpec API: {exc}") from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"{method} {route} returned a non-object JSON response.")
    return result


def source_digest(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def corpus_digest(tasks: list[dict[str, Any]]) -> str:
    public_contract = [{key: task[key] for key in (
        "task_id", "title", "split", "description", "approved_constraints",
        "visible_examples", "hidden_cases", "input_generator", "reference_source",
    )} for task in tasks]
    canonical = json.dumps(public_contract, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def ensure_model_loaded(base_url: str) -> dict[str, Any]:
    status = request_json(base_url, "GET", "/model/status")
    if status.get("available"):
        return status
    print("Loading the configured local model in the WSL API...", flush=True)
    loaded = request_json(base_url, "POST", "/model/load", timeout=1200)
    if not loaded.get("available"):
        raise RuntimeError("The model-load endpoint returned without an available model.")
    return loaded


def wait_for_job(base_url: str, job_id: str, timeout_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        job = request_json(base_url, "GET", f"/jobs/{job_id}", timeout=15)
        if job.get("state") in TERMINAL_STATES:
            return job
        time.sleep(3.0)
    request_json(base_url, "POST", f"/jobs/{job_id}/cancel", timeout=15)
    raise TimeoutError(f"Job {job_id} exceeded the {timeout_seconds}s study timeout and was cancelled.")


def _output_path(args: argparse.Namespace, started: datetime) -> Path:
    return Path(args.output) if args.output else REPO_ROOT / "artifacts" / "veribench" / \
        f"{args.split}_trial_{started.strftime('%Y-%m-%dT%H-%M-%SZ')}.json"


def _write_artifact(args: argparse.Namespace, tasks: list[dict[str, Any]],
                    results: list[dict[str, Any]], model_status: dict[str, Any],
                    started_at: str, finished_at: str, *, reconstructed: bool = False) -> Path:
    passing = sum(1 for item in results if (item.get("evaluation") or {}).get("status") == "PASS")
    failed = sum(1 for item in results if item.get("evaluation") and
                 (item.get("evaluation") or {}).get("status") != "PASS")
    no_candidate = sum(1 for item in results if not item.get("evaluation"))
    metrics = next((item.get("generation_metrics") for item in results if item.get("generation_metrics")), {})
    config = next((item.get("model_configuration") for item in results if item.get("model_configuration")), {})
    artifact = {
        "title": f"VeriSpec {args.split} split single trial",
        "started_at": started_at,
        "finished_at": finished_at,
        "split": args.split,
        "task_count": len(tasks),
        "completed_task_count": len(results),
        "trial_status": "COMPLETED" if len(results) == len(tasks) else "IN_PROGRESS",
        "corpus_sha256": corpus_digest(tasks),
        "model_identity": model_status.get("model_identity") or metrics.get("model_identity") or metrics.get("model"),
        "model_sha256": model_status.get("model_sha256") or metrics.get("model_sha256"),
        "model_configuration": {key: model_status.get(key) for key in
                                ("runtime", "context_size", "threads", "gpu_layers", "parallel_slots")}
                               if model_status else config,
        "protocol": "One model job per selected task through the local VeriSpec API. The generation prompt contains only the task description, constraints, and visible examples. The corrected reference and hidden cases are used only by the local evaluator after candidate generation. No task-level retries are performed; the API may perform its bounded structured-output correction attempt.",
        "reconstructed_from_persisted_jobs": reconstructed,
        "generation_timeout_seconds": args.task_timeout,
        "evaluator_timeout_seconds": args.evaluator_timeout,
        "candidate_count": len(results) - no_candidate,
        "generation_job_count": len(results),
        "generation_attempt_count": sum(max(1, len((item.get("generation_metrics") or {}).get("schema_attempts", [])))
                                         for item in results),
        "passed_tasks": passing,
        "failed_or_blocked_candidates": failed,
        "no_candidate_tasks": no_candidate,
        "total_evaluator_cases": sum((item.get("evaluation") or {}).get("attempted_case_count", 0)
                                      for item in results),
        "results": results,
        "scope_note": "One candidate-corpus trial; task-level functional results only. This is not independent expert review, repeated-trial evidence, a controlled baseline/ablation, or proof of general correctness.",
    }
    output = _output_path(args, datetime.fromisoformat(started_at.replace("Z", "+00:00")))
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_text(json.dumps(artifact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output)
    print(f"Saved {passing}/{len(results)} passing candidates ({no_candidate} no-candidate tasks) to {output}", flush=True)
    return output


def rebuild_trial_from_database(args: argparse.Namespace) -> Path:
    tasks = [task for task in TASKS if task["split"] == args.split]
    if args.max_tasks is not None:
        tasks = tasks[:args.max_tasks]
    if args.split == "held_out" and not args.confirm_held_out_exposure:
        raise RuntimeError("The held-out split stays locked unless --confirm-held-out-exposure is supplied.")
    database_path = Path(args.db_path)
    if not database_path.is_absolute():
        database_path = REPO_ROOT / database_path
    if not database_path.is_file():
        raise RuntimeError(f"VeriSpec database was not found at {database_path}.")
    with sqlite3.connect(database_path) as connection:
        rows = connection.execute("SELECT id,state,request_json,result_json,error,created_at FROM jobs ORDER BY created_at DESC").fetchall()
    decoded = [(row, json.loads(row[2])) for row in rows]
    results: list[dict[str, Any]] = []
    matched_times: list[str] = []
    model_status: dict[str, Any] = {}
    for task in tasks:
        prompt = build_generation_prompt(task)
        match = next(((row, request) for row, request in decoded if request.get("request") == prompt), None)
        if match is None:
            raise RuntimeError(f"No persisted API generation job matched {task['task_id']}.")
        row, _ = match
        job_id, job_state, _, result_json, error, created_at = row
        job_result = json.loads(result_json) if result_json else {}
        source = job_result.get("source_code") if isinstance(job_result, dict) else None
        evaluation = (_evaluate_task(task, source, timeout_seconds=args.evaluator_timeout)
                      if isinstance(source, str) and source else None)
        receipt = job_result.get("receipt") if isinstance(job_result, dict) else None
        metrics = job_result.get("model_metrics") if isinstance(job_result, dict) else None
        model_config = receipt.get("model_configuration") if isinstance(receipt, dict) else None
        if not model_status:
            model_status = {"model_identity": (metrics or {}).get("model_identity") or (metrics or {}).get("model"),
                            "model_sha256": (metrics or {}).get("model_sha256"),
                            "runtime": (model_config or {}).get("runtime"),
                            **{key: (model_config or {}).get(key) for key in
                               ("context_size", "threads", "gpu_layers", "parallel_slots")}}
        results.append({
            "task_id": task["task_id"], "title": task["title"], "job_id": job_id,
            "job_state": job_state,
            "generation_result_status": job_result.get("status") if isinstance(job_result, dict) else None,
            "specification_state": (job_result.get("specification") or {}).get("validation_state")
                if isinstance(job_result, dict) else None,
            "validation_issues": job_result.get("validation_issues") if isinstance(job_result, dict) else None,
            "ambiguity_items": job_result.get("ambiguity_items") if isinstance(job_result, dict) else None,
            "receipt_status": receipt.get("status") if isinstance(receipt, dict) else None,
            "generation_metrics": metrics,
            "model_configuration": model_config,
            "generation_verification": job_result.get("verification") if isinstance(job_result, dict) else None,
            "candidate_source_sha256": source_digest(source) if isinstance(source, str) else None,
            "candidate_source": source, "evaluation": evaluation, "error": error,
        })
        matched_times.append(created_at)
    started_at = min(matched_times)
    finished_at = datetime.now(UTC).isoformat()
    return _write_artifact(args, tasks, results, model_status, started_at, finished_at, reconstructed=True)


def run_trial(args: argparse.Namespace) -> Path:
    tasks = [task for task in TASKS if task["split"] == args.split]
    if args.max_tasks is not None:
        tasks = tasks[:args.max_tasks]
    if not tasks:
        raise RuntimeError("The selected split contains no tasks.")
    if args.split == "held_out" and not args.confirm_held_out_exposure:
        raise RuntimeError("The held-out split stays locked unless --confirm-held-out-exposure is supplied.")

    base_url = args.api_url.rstrip("/") + "/api/v1"
    model_status = ensure_model_loaded(base_url)
    results: list[dict[str, Any]] = []
    started = datetime.now(UTC)

    for index, task in enumerate(tasks, start=1):
        print(f"[{index}/{len(tasks)}] Generating {task['task_id']} — {task['title']}", flush=True)
        prompt = build_generation_prompt(task)
        job = request_json(base_url, "POST", "/jobs", {
            "request": prompt,
            "language": "C++",
            "language_standard": "C++17",
            "time_budget_seconds": args.task_timeout,
            "evidence_ids": [],
        }, timeout=30)
        job_id = job.get("job_id")
        if not isinstance(job_id, str):
            raise RuntimeError(f"Task {task['task_id']} did not receive a job ID.")
        job = wait_for_job(base_url, job_id, args.task_timeout + 90)
        result = job.get("result") or {}
        source = result.get("source_code") if isinstance(result, dict) else None
        evaluation = (_evaluate_task(task, source, timeout_seconds=args.evaluator_timeout)
                      if isinstance(source, str) and source else None)
        receipt = result.get("receipt") if isinstance(result, dict) else None
        metrics = result.get("model_metrics") if isinstance(result, dict) else None
        result_record = {
            "task_id": task["task_id"],
            "title": task["title"],
            "job_id": job_id,
            "job_state": job.get("state"),
            "generation_result_status": result.get("status") if isinstance(result, dict) else None,
            "specification_state": (result.get("specification") or {}).get("validation_state")
                if isinstance(result, dict) else None,
            "validation_issues": result.get("validation_issues") if isinstance(result, dict) else None,
            "ambiguity_items": result.get("ambiguity_items") if isinstance(result, dict) else None,
            "receipt_status": receipt.get("status") if isinstance(receipt, dict) else None,
            "generation_verification": result.get("verification") if isinstance(result, dict) else None,
            "generation_metrics": metrics,
            "candidate_source_sha256": source_digest(source) if isinstance(source, str) else None,
            "candidate_source": source,
            "evaluation": evaluation,
            "error": job.get("error"),
        }
        results.append(result_record)
        state = evaluation.get("status") if evaluation else "NO_CANDIDATE"
        _write_artifact(args, tasks, results, model_status, started.isoformat(),
                        datetime.now(UTC).isoformat())
        print(f"    job={job.get('state')} evaluation={state}", flush=True)

    finished = datetime.now(UTC)
    return _write_artifact(args, tasks, results, model_status, started.isoformat(), finished.isoformat())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("development", "held_out"), default="development")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--task-timeout", type=int, default=600)
    parser.add_argument("--evaluator-timeout", type=int, default=30)
    parser.add_argument("--max-tasks", type=int)
    parser.add_argument("--output")
    parser.add_argument("--db-path", default=os.getenv("VERISPEC_DB_PATH", "./data/verispec.sqlite3"))
    parser.add_argument("--dry-run", action="store_true",
                        help="Validate the selected split and report task count without contacting the API.")
    parser.add_argument("--rebuild-from-db", action="store_true",
                        help="Re-evaluate the latest persisted API jobs for each task and rebuild the trial artifact without model generation.")
    parser.add_argument("--confirm-held-out-exposure", action="store_true",
                        help="Required to access the internal held-out task prompts and cases.")
    args = parser.parse_args()
    if args.task_timeout < 30 or args.task_timeout > 3600 or args.evaluator_timeout < 1:
        parser.error("timeouts must be between 30 and 3600 seconds (generation) and at least one second (evaluation)")
    if args.max_tasks is not None and args.max_tasks < 1:
        parser.error("--max-tasks must be positive")
    if args.dry_run:
        selected = [task for task in TASKS if task["split"] == args.split]
        if args.max_tasks is not None:
            selected = selected[:args.max_tasks]
        if args.split == "held_out" and not args.confirm_held_out_exposure:
            parser.error("--confirm-held-out-exposure is required even for a held-out dry run")
        print(json.dumps({"split": args.split, "task_count": len(selected),
                          "api_contacted": False, "model_loaded": False}))
        return 0
    try:
        if args.rebuild_from_db:
            rebuild_trial_from_database(args)
        else:
            run_trial(args)
    except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
        print(f"VeriBench trial failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
