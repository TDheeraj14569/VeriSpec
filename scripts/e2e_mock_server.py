#!/usr/bin/env python3
"""E2E harness server launcher using a deterministic local fake model strictly for browser UI lifecycle tests."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import uvicorn

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import verispec.api as api_mod
from verispec.api import create_app
from verispec.ast_lock import find_clangxx, find_libtooling_binary
from verispec.inference import GenerationCancelled
from verispec.sandbox import find_cpp_compiler, verify_cpp_sanitized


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
            repaired_cpp = (
                "// E2E-REPAIRED-CLAMP\n"
                "int clamp_value(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }"
            )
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
        initial_source = (
            "// E2E-DEFECTIVE-CLAMP\nint " + fn_name + "(int v, int lo, int hi) { return v; }"
            if "defective_repair_task" in prompt.lower()
            else f"// E2E-GENERATED-CLAMP\nint {fn_name}(int v, int lo, int hi) {{ return v < lo ? lo : (v > hi ? hi : v); }}"
        )
        return {
            "text": json.dumps({
                "specification": spec_obj,
                "explanation": "E2E deterministic clamp implementation.",
                "assumptions": [],
                "approach": "Bounded conditional branch",
                "complexity": "O(1)",
                "source_code": initial_source,
                "potential_risks": [],
                "recommended_tests": ["Check lo and hi boundary values"],
            }),
            "elapsed_seconds": 0.05,
            "prompt_tokens": 110,
            "generated_tokens": 45,
            "tokens_per_second": 900.0,
        }


def _real_linux_sandbox_ready() -> bool:
    if sys.platform != "linux" or not shutil.which("bwrap") or not find_cpp_compiler():
        return False
    if not (find_clangxx() or find_libtooling_binary()):
        return False
    try:
        p1 = subprocess.run(
            ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "/bin/true"],
            capture_output=True, timeout=5, check=False, shell=False,
        )
        if p1.returncode != 0:
            return False
        if shutil.which("systemd-run"):
            p2 = subprocess.run(
                ["systemd-run", "--user", "--scope", "--quiet", "/bin/true"],
                capture_output=True, timeout=5, check=False, shell=False,
            )
            if p2.returncode != 0:
                return False
        else:
            return False
        asan_probe = verify_cpp_sanitized("int main() { return 0; }", "address", timeout_seconds=15, run_seconds=5)
        return asan_probe.get("status") == "PASS"
    except OSError:
        return False


def _install_e2e_harness_runners() -> None:
    """Install local deterministic C++ harness doubles ONLY when host lacks Linux bubblewrap+systemd-run (e.g. Windows)."""
    def _eval_clamp(source: str, args: list[Any]) -> int:
        v, lo, hi = int(args[0]), int(args[1]), int(args[2])
        if "v < lo ? lo : (v > hi ? hi : v)" in source:
            return lo if v < lo else (hi if v > hi else v)
        return v

    def fake_verify_cpp(source: str, **_kw: Any) -> dict[str, Any]:
        has_main = "int main(" in source
        return {
            "status": "PASS" if has_main else "COMPILE_FAILED",
            "reason": "E2E harness check",
            "exit_code": 0 if has_main else 1,
            "stdout": "",
            "stderr": "" if has_main else "undefined reference to 'main'",
            "elapsed_seconds": 0.01,
            "compiler": "e2e-simulated-cpp17",
            "compile_flags": ["-std=c++17"],
        }

    def fake_static(source: str, **_kw: Any) -> dict[str, Any]:
        return {"status": "STATIC_PASS", "elapsed_seconds": 0.01, "compiler": "e2e-simulated-cpp17"}

    def fake_sanitized(source: str, sanitizer: str, **_kw: Any) -> dict[str, Any]:
        return {"status": "PASS", "sanitizer": sanitizer, "elapsed_seconds": 0.01}

    def fake_unit(spec: dict[str, Any], source: str, cases: list[dict[str, Any]], **_kw: Any) -> dict[str, Any]:
        rows = []
        passed = failed = 0
        for idx, c in enumerate(cases):
            actual = _eval_clamp(source, c.get("arguments") or [0, 0, 0])
            ok = actual == c.get("expected")
            passed += int(ok)
            failed += int(not ok)
            rows.append({"case_id": str(c.get("case_id", idx + 1)), "status": "PASS" if ok else "FAIL"})
        return {
            "mode": "unit",
            "status": "PASS" if failed == 0 else "FAILED",
            "case_count": len(cases),
            "passed_cases": passed,
            "failed_cases": failed,
            "case_results": rows,
            "execution": {"status": "PASS" if failed == 0 else "RUN_FAILED"},
        }

    def fake_boundary(spec: dict[str, Any], source: str, **_kw: Any) -> dict[str, Any]:
        return {"mode": "boundary", "status": "PASS", "vector_count": 9, "elapsed_seconds": 0.01}

    def fake_ast(source: str, **kw: Any) -> dict[str, Any]:
        spec = kw.get("specification") or {}
        fn = str(spec.get("function_name") or "clamp_value")
        return {
            "status": "PASS",
            "semantic_ast": True,
            "functions": [{"name": fn, "definition": True}],
            "signature_mismatches": [],
            "elapsed_seconds": 0.01,
        }

    api_mod.verify_cpp = fake_verify_cpp
    api_mod.run_cpp_static_analysis = fake_static
    api_mod.verify_cpp_sanitized = fake_sanitized
    api_mod.run_unit_suite = fake_unit
    api_mod.run_boundary_suite = fake_boundary
    api_mod.compute_available_tools = lambda **kw: {"compile", "static", "unit", "boundary", "asan", "ubsan", "minimizer"}
    orig_execute = api_mod.execute_verification_pipeline

    def e2e_execute_wrapper(*args: Any, **kwargs: Any) -> Any:
        kwargs["isolated"] = True
        kwargs["available_tools"] = {"compile", "static", "unit", "boundary", "asan", "ubsan", "minimizer"}
        runners = dict(kwargs.get("runners") or {})
        runners["validate_generated_against_index"] = fake_ast
        kwargs["runners"] = runners
        return orig_execute(*args, **kwargs)

    api_mod.execute_verification_pipeline = e2e_execute_wrapper


def main() -> None:
    if not _real_linux_sandbox_ready():
        _install_e2e_harness_runners()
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
