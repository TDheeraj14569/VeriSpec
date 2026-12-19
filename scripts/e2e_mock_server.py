#!/usr/bin/env python3
"""E2E harness server launcher using a deterministic local fake model strictly for browser UI lifecycle tests."""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import uvicorn

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from verispec.api import create_app
from verispec.inference import GenerationCancelled


class _E2ELifecycleFakeModel:
    """In-memory test double for browser E2E generation, repair, and cancellation testing."""

    def __init__(self) -> None:
        self._loaded = True
        self._cancelled: set[str] = set()

    def status(self) -> dict[str, Any]:
        return {
            "available": self._loaded,
            "runtime": "e2e-mock-adapter",
            "model_identity": "e2e-test-double",
            "context_size": 4096,
            "tokens_per_second": 42.0,
        }

    def load(self) -> dict[str, Any]:
        self._loaded = True
        return self.status()

    def unload(self) -> dict[str, Any]:
        self._loaded = False
        return self.status()

    def cancel_generation(self, request_id: str) -> dict[str, Any]:
        self._cancelled.add(request_id)
        return {"cancelled": True, "request_id": request_id}

    cancel = cancel_generation

    def generate(self, prompt: str, *, request_id: str | None = None, **_kwargs: Any) -> dict[str, Any]:
        if "slow_cancel_task" in prompt.lower():
            for _ in range(80):
                if request_id and request_id in self._cancelled:
                    raise GenerationCancelled("E2E mock generation cancelled by caller.")
                time.sleep(0.05)

        if "Repair this C++17 source file" in prompt:
            repaired_cpp = "int clamp_value(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }"
            return {
                "text": json.dumps({
                    "source_code": repaired_cpp,
                    "patch_summary": "Fixed lower/upper clamp bounds in E2E repair pass.",
                    "assumptions": [],
                }),
                "elapsed_seconds": 0.04,
                "prompt_tokens": 90,
                "generated_tokens": 35,
                "tokens_per_second": 800.0,
            }

        approved_contract: dict[str, Any] = {}
        marker = "must NOT alter function_name, parameter_types, return_type, output_contract, or drop approved constraints):"
        if marker in prompt:
            tail = prompt.split(marker, 1)[1].lstrip()
            json_line = tail.splitlines()[0].strip()
            try:
                loaded = json.loads(json_line)
                if isinstance(loaded, dict):
                    approved_contract = loaded
            except json.JSONDecodeError:
                approved_contract = {}

        fn_name = str(approved_contract.get("function_name") or "clamp_value")
        spec_obj = {
            "title": str(approved_contract.get("title") or fn_name),
            "description": str(approved_contract.get("description") or "Bounded clamp implementation"),
            "language": "C++",
            "language_standard": "C++17",
            "function_name": fn_name,
            "interface": approved_contract.get("interface") or f"int {fn_name}(int v, int lo, int hi)",
            "parameter_types": approved_contract.get("parameter_types") or ["int", "int", "int"],
            "return_type": approved_contract.get("return_type") or "int",
            "input_domain": approved_contract.get("input_domain"),
            "output_contract": approved_contract.get("output_contract") or f"Clamps input within [lo, hi] in {fn_name}.",
            "preconditions": approved_contract.get("preconditions") or [],
            "postconditions": approved_contract.get("postconditions") or [],
            "invariants": approved_contract.get("invariants") or [],
            "edge_cases": approved_contract.get("edge_cases") or [],
            "error_conditions": approved_contract.get("error_conditions") or [],
            "memory_constraints": approved_contract.get("memory_constraints"),
            "time_constraints": approved_contract.get("time_constraints"),
            "complexity_constraints": approved_contract.get("complexity_constraints"),
            "concurrency_constraints": approved_contract.get("concurrency_constraints"),
            "user_assumptions": approved_contract.get("user_assumptions") or [],
            "model_assumptions": [],
            "ambiguity_items": [],
            "source_references": [],
        }
        return {
            "text": json.dumps({
                "specification": spec_obj,
                "explanation": "E2E deterministic clamp implementation.",
                "assumptions": [],
                "approach": "Bounded conditional branch",
                "complexity": "O(1)",
                "source_code": (
                f"// E2E-GENERATED-CLAMP\n"
                f"int {fn_name}(int v, int lo, int hi) {{ return v < lo ? lo : (v > hi ? hi : v); }}"
            ),
                "potential_risks": [],
                "recommended_tests": ["Check lo and hi boundary values"],
            }),
            "elapsed_seconds": 0.05,
            "prompt_tokens": 110,
            "generated_tokens": 45,
            "tokens_per_second": 900.0,
        }


def main() -> None:
    db_path = Path(os.environ["VERISPEC_DB_PATH"]).resolve()
    port = int(os.environ.get("VERISPEC_E2E_PORT", "8765"))
    app = create_app(db_path)
    fake = _E2ELifecycleFakeModel()
    model = app.state.model
    model.status = fake.status
    model.load = fake.load
    model.unload = fake.unload
    model.generate = fake.generate
    model.cancel_generation = fake.cancel_generation
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
