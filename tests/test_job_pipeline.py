"""Dedicated orchestration & regression tests for job_pipeline, receipt source binding, boundary testing, Z3 dispatch, CORS/token auth, counterfactual pagination, and VeriBench Z3 controls."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("VERISPEC_TESTING", "1")

from fastapi.testclient import TestClient

from verispec.api import create_app
from verispec.job_pipeline import (
    compute_available_tools,
    detect_contract_drift,
    evaluate_job_acceptance,
    execute_verification_pipeline,
)
from verispec.minimizer import minimize_test_case
from verispec.proofcraft import check_integer_property
from verispec.receipt import build_proof_receipt
from verispec.resources import ResourceCoordinator
from verispec.schemas import JobCreate, SpecCreate
from verispec.specification import build_spec
from verispec.testoracle import run_mutation_suite
from verispec.veribench_experiments import _task_formal_property


class _DummyModel:
    def __init__(self, repair_sources: list[str] | None = None):
        self._repairs = list(repair_sources or [])

    def status(self):
        return {"available": True, "model_identity": "dummy-qwen", "model_sha256": "m" * 64}

    def generate(self, prompt, **kwargs):
        src = self._repairs.pop(0) if self._repairs else "int clamp_x(int x) { return x < 0 ? 0 : x; }"
        payload = {
            "source_code": src,
            "patch_summary": "Repair failing check.",
            "assumptions": ["Returns clamped value"],
        }
        return {"text": json.dumps(payload), "elapsed_seconds": 0.1, "generated_tokens": 20, "prompt_tokens": 30}


class _DummyAppState:
    def __init__(self):
        self.resources = ResourceCoordinator(max_parallel=1, minimum_available_bytes=0)


def _sha(src: str) -> str:
    return hashlib.sha256(src.encode("utf-8")).hexdigest()


def _make_spec(*, fn_name: str = "clamp_x") -> tuple[object, dict]:
    spec, _ = build_spec(
        SpecCreate(
            title=fn_name,
            description="Clamp integer or compute safe value.",
            function_name=fn_name,
            interface=f"int {fn_name}(int x)",
            parameter_types=["int"],
            return_type="int",
            output_contract="Return non-negative clamped value.",
            origin="user",
        )
    )
    spec_json = {**spec.model_dump(mode="json"), "validation_state": "VALIDATED"}
    return spec, spec_json


class JobPipelineUnitAndIntegrationTests(unittest.TestCase):
    def test_compute_available_tools_matches_executor_capabilities(self):
        without_formal = compute_available_tools(
            isolated=True,
            has_compiler=True,
            has_unit_cases=True,
            has_property_spec=True,
            has_differential_spec=False,
            has_z3=True,
            has_callable_spec=True,
            has_formal_property=False,
        )
        self.assertIn("unit", without_formal)
        self.assertIn("boundary", without_formal)
        self.assertIn("property", without_formal)
        self.assertNotIn("z3", without_formal)

        with_formal = compute_available_tools(
            isolated=True,
            has_compiler=True,
            has_unit_cases=True,
            has_property_spec=True,
            has_differential_spec=False,
            has_z3=True,
            has_callable_spec=True,
            has_formal_property=True,
        )
        self.assertIn("z3", with_formal)

    def test_acceptance_and_receipt_fail_closed_on_missing_or_stale_source_hash_and_unsupported_required(self):
        final_src = "int f(int x) { return x; }"
        final_sha = _sha(final_src)
        stale_sha = _sha("int f(int x) { return x - 1; }")

        # 1. Unit PASS + Property UNSUPPORTED when Property required -> MUST be PARTIALLY_VERIFIED, NOT VERIFIED_WITHIN_DECLARED_SCOPE
        status_unsup, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": final_sha},
            ast_lock_result={"status": "UNAVAILABLE"},
            static_result={"status": "STATIC_PASS", "source_sha256": final_sha},
            sanitizer_results={"address": {"status": "PASS", "source_sha256": final_sha}},
            test_results={
                "unit": {"status": "PASS", "source_sha256": final_sha},
                "property": {"status": "UNSUPPORTED", "source_sha256": final_sha},
            },
            required_checks={"compile", "unit", "property"},
            expected_source_sha256=final_sha,
        )
        self.assertEqual(status_unsup, "PARTIALLY_VERIFIED")

        # 2. Unit PASS + Property skipped due to TIMEOUT -> MUST be BLOCKED, NEVER VERIFIED_WITHIN_DECLARED_SCOPE
        status_timeout, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": final_sha},
            ast_lock_result={"status": "UNAVAILABLE"},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "PASS", "source_sha256": final_sha},
                "property": {"status": "TIMEOUT", "source_sha256": final_sha},
            },
            required_checks={"compile", "unit", "property"},
            expected_source_sha256=final_sha,
        )
        self.assertEqual(status_timeout, "BLOCKED")

        # 3. Differential UNSUPPORTED or Sanitizer NOT_RUN -> PARTIALLY_VERIFIED
        status_san_missing, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": final_sha},
            ast_lock_result={"status": "UNAVAILABLE"},
            static_result=None,
            sanitizer_results={},
            test_results={"differential": {"status": "PASS", "source_sha256": final_sha}},
            required_checks={"compile", "differential", "asan"},
            expected_source_sha256=final_sha,
        )
        self.assertEqual(status_san_missing, "PARTIALLY_VERIFIED")

        # 4. Stale property PASS from prior revision mixed with V2 unit PASS -> INCONCLUSIVE in BOTH evaluator & ProofReceipt!
        status_stale, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": final_sha},
            ast_lock_result={"status": "UNAVAILABLE"},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "PASS", "source_sha256": final_sha},
                "property": {"status": "PASS", "source_sha256": stale_sha},
            },
            required_checks={"compile", "unit", "property"},
            expected_source_sha256=final_sha,
        )
        self.assertEqual(status_stale, "INCONCLUSIVE")

        stale_receipt = build_proof_receipt(
            job_id="j-stale",
            status="VERIFIED_WITHIN_DECLARED_SCOPE",
            scope="Attempt with stale property check",
            specification_hash="s" * 64,
            initial_source="int f(int x) { return x - 1; }",
            final_source=final_src,
            compile_and_run={"status": "PASS", "source_sha256": final_sha},
            test_results={
                "unit": {"status": "PASS", "source_sha256": final_sha},
                "property": {"status": "PASS", "source_sha256": stale_sha},
            },
        )
        self.assertEqual(stale_receipt["status"], "INCONCLUSIVE")
        self.assertFalse(stale_receipt["source_revision_binding"]["consistent"])
        self.assertEqual(stale_receipt["source_revision_binding"]["mismatched_checks"][0]["check"], "test:property")

    def test_post_repair_reruns_all_channels_and_catches_regressed_property_and_ubsan(self):
        v1 = "int clamp_x(int x) { return -1; }"
        v2 = "int clamp_x(int x) { return x + 1; } // fixes unit, breaks prop & ubsan"
        v1_sha = _sha(v1)
        spec, spec_json = _make_spec()

        def prop_runner(_spec, src, _bounds, _expr, **_kw):
            if src == v1:
                return {"status": "PASS"}
            return {"status": "FAILED", "reason": "Property failed on V2."}

        def ubsan_runner(src, mode, **_kw):
            if mode == "address":
                return {"status": "PASS"}
            return {"status": "PASS" if src == v1 else "SANITIZER_FINDING", "reason": "Signed overflow on V2"}

        payload = JobCreate(
            request="Implement clamp_x",
            specification_id=spec.specification_id,
            verification_cases=[{"case_id": "u1", "arguments": [0], "expected": 1}],
            property_expression="result >= 0",
            parameter_ranges=[{"minimum": 0, "maximum": 10}],
            execute_plan=True,
            run_repair=True,
            time_budget_seconds=120,
        )
        parsed = SimpleNamespace(
            source_code=v1,
            explanation="",
            assumptions=[],
            approach="",
            complexity="",
            potential_risks=[],
            recommended_tests=[],
        )
        ast_fake = {
            "status": "PASS",
            "semantic_ast": True,
            "functions": [{"name": "clamp_x", "signature": "int clamp_x(int)", "return_type": "int"}],
            "calls": [],
        }

        out = execute_verification_pipeline(
            job_id="job-stale-catch",
            payload=payload,
            spec=spec,
            specification_json=spec_json,
            spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
            evidence_analysis={"status": "NO_EVIDENCE", "classifications": [], "contradictions": []},
            parsed=parsed,
            generated={"elapsed_seconds": 0.1},
            schema_attempts=[],
            history={},
            available_tools={"compile", "static", "unit", "boundary", "property", "asan", "ubsan", "mutation"},
            isolated=True,
            memory_available=8_000_000_000,
            job_deadline=time.monotonic() + 120.0,
            app_state=_DummyAppState(),
            model=_DummyModel([v2]),
            cancelled_fn=lambda: False,
            decode_json_fn=json.loads,
            missing_entrypoint_fn=lambda _: False,
            record_metric_fn=lambda *a: None,
            runners={
                "validate_generated_against_index": lambda src, specification=None: ast_fake,
                "verify_cpp": lambda src, **_kw: {"status": "PASS", "compiler": "clang++", "compile_flags": ["-std=c++17"]},
                "run_cpp_static_analysis": lambda src, **_kw: {"status": "STATIC_PASS"},
                "verify_cpp_sanitized": ubsan_runner,
                "run_unit_suite": lambda _s, src, _c, **_kw: {
                    "status": "PASS" if src == v2 else "FAILED",
                    "case_results": [{"case_id": "u1", "status": "PASS" if src == v2 else "FAIL"}],
                },
                "run_boundary_suite": lambda _s, src, **_kw: {"status": "PASS"},
                "run_generated_property_suite": prop_runner,
                "run_mutation_suite": lambda _s, src, _c, **_kw: {"status": "COMPLETED", "mutants_generated": 1, "mutants_killed": 1, "mutants_survived": 0, "mutation_score": 1.0},
            },
            prompt_version="test",
        )
        assert out is not None
        # Property failure on V2 caused _job_test to reject V2 during repair (keeping V1) AND
        # AST-Lock summary fed StrataRoute directly:
        self.assertEqual(out["result"]["verification_plan"]["risk_signal_source"], "ast_plus_structural")
        self.assertTrue(out["result"]["verification_plan"]["ast_summary_used"])
        # Because V2 failed property on attempt 1, repair stayed FAILED on V1;
        # EVERY check on final receipt matches initial_sha, NEVER stale mixed V1/V2 results:
        self.assertNotEqual(out["final_status"], "VERIFIED_WITHIN_DECLARED_SCOPE")
        self.assertTrue(out["receipt"]["source_revision_binding"]["consistent"])
        self.assertEqual(out["result"]["test_results"]["unit"]["source_sha256"], v1_sha)
        self.assertEqual(out["result"]["test_results"]["boundary"]["source_sha256"], v1_sha)
        self.assertIn("boundary", out["receipt"]["planned_action_outcomes"])

    def test_repair_triggers_and_rechecks_failing_property_asan_ubsan_ast_channels_and_z3_dispatch(self):
        v1_bad = "int clamp_x(int x) { int buf[2] = {0, x}; return (x + 1) > 0 ? buf[1] : buf[1]; }"
        v2_good = "int clamp_x(int x) { int buf[2] = {0, x}; return (x + 0) < 0 ? buf[0] : buf[1]; }"
        v2_sha = _sha(v2_good)
        spec, spec_json = _make_spec()

        # Test all 4 non-unit failure triggers + Z3 inline formal dispatch:
        # Case 1: Unit passes, Property fails -> repair validates & fixes property -> post-repair stamps V2 on every check!
        # Also covers property-only job with NO unit cases supplied!
        for scenario in ("property_no_unit", "asan_only", "ubsan_only", "ast_only"):
            model = _DummyModel([v2_good])
            seen_prop_calls = {"n": 0}

            def unit_fn(_s, src, _c, **_kw):
                return {"status": "PASS", "case_results": [{"case_id": "u1", "status": "PASS"}]}

            def prop_fn(_s, src, _b, _e, _sc=scenario, _calls=seen_prop_calls, **_kw):
                _calls["n"] += 1
                if _sc == "property_no_unit" and src == v1_bad:
                    return {"status": "FAILED", "reason": "Negative x not clamped"}
                return {"status": "PASS"}

            def san_fn(src, mode, _sc=scenario, **_kw):
                if _sc == "asan_only" and mode == "address" and src == v1_bad:
                    return {"status": "SANITIZER_FINDING", "reason": "ASan OOB on V1"}
                if _sc == "ubsan_only" and mode == "undefined" and src == v1_bad:
                    return {"status": "SANITIZER_FINDING", "reason": "UBSan overflow on V1"}
                return {"status": "PASS"}

            def ast_fn(src, specification=None, _sc=scenario):
                if _sc == "ast_only" and src == v1_bad:
                    return {"status": "SIGNATURE_MISMATCH", "semantic_ast": True, "signature_mismatches": ["wrong param"]}
                return {"status": "PASS", "semantic_ast": True, "functions": [{"name": "clamp_x", "signature": "int clamp_x(int)", "return_type": "int"}], "calls": []}

            cases = [] if scenario == "property_no_unit" else [{"case_id": "u1", "arguments": [5], "expected": 5}]
            fp = {
                "requirement": "Offset invariant",
                "property_expression": "x + 1 > x",
                "variable_names": ["x"],
            }
            from verispec.schemas import ProofCraftRequest
            payload = JobCreate(
                request="Implement clamp_x",
                specification_id=spec.specification_id,
                verification_cases=cases,
                property_expression="result >= 0" if scenario == "property_no_unit" else None,
                parameter_ranges=[{"minimum": -5, "maximum": 5}] if scenario == "property_no_unit" else [],
                formal_property=ProofCraftRequest(**fp),
                execute_plan=True,
                run_repair=True,
                time_budget_seconds=120,
            )
            parsed = SimpleNamespace(
                source_code=v1_bad, explanation="", assumptions=[], approach="", complexity="", potential_risks=[], recommended_tests=[]
            )
            out = execute_verification_pipeline(
                job_id=f"job-{scenario}",
                payload=payload,
                spec=spec,
                specification_json=spec_json,
                spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
                evidence_analysis={"status": "NO_EVIDENCE", "classifications": [], "contradictions": []},
                parsed=parsed,
                generated={"elapsed_seconds": 0.1},
                schema_attempts=[],
                history={},
                available_tools=compute_available_tools(
                    isolated=True,
                    has_compiler=True,
                    has_unit_cases=bool(cases),
                    has_property_spec=(scenario == "property_no_unit"),
                    has_differential_spec=False,
                    has_z3=True,
                    has_callable_spec=True,
                    has_formal_property=True,
                ),
                isolated=True,
                memory_available=8_000_000_000,
                job_deadline=time.monotonic() + 120.0,
                app_state=_DummyAppState(),
                model=model,
                cancelled_fn=lambda: False,
                decode_json_fn=json.loads,
                missing_entrypoint_fn=lambda _: False,
                record_metric_fn=lambda *a: None,
                runners={
                    "validate_generated_against_index": ast_fn,
                    "verify_cpp": lambda src, **_kw: {"status": "PASS", "compiler": "clang++", "compile_flags": ["-std=c++17"]},
                    "run_cpp_static_analysis": lambda src, **_kw: {"status": "STATIC_PASS"},
                    "verify_cpp_sanitized": san_fn,
                    "run_unit_suite": unit_fn,
                    "run_boundary_suite": lambda _s, src, **_kw: {"status": "PASS"},
                    "run_generated_property_suite": prop_fn,
                    "run_mutation_suite": lambda _s, src, _c, **_kw: {"status": "COMPLETED", "mutants_generated": 1, "mutants_killed": 1, "mutants_survived": 0, "mutation_score": 1.0},
                    "check_integer_property": check_integer_property,
                },
                prompt_version="test",
            )
            assert out is not None
            self.assertEqual(out["source"], v2_good, f"Scenario {scenario} failed to repair")
            self.assertEqual(out["final_status"], "VERIFIED_WITHIN_DECLARED_SCOPE", f"Scenario {scenario} status mismatch")
            self.assertEqual(out["receipt"]["final_code_hash"], v2_sha)
            self.assertTrue(out["receipt"]["source_revision_binding"]["consistent"])
            for rec in out["result"]["check_records"].values():
                if rec.get("status") not in {"NOT_RUN", "UNAVAILABLE", "SKIPPED"}:
                    self.assertEqual(rec.get("source_sha256"), v2_sha)
            if scenario in {"asan_only", "ubsan_only", "property_no_unit"}:
                self.assertEqual(out["result"]["sanitizers"]["address"]["source_sha256"], v2_sha)
                self.assertEqual(out["result"]["sanitizers"]["undefined"]["source_sha256"], v2_sha)
            self.assertEqual(out["result"]["test_results"]["boundary"]["source_sha256"], v2_sha)
            self.assertEqual(out["receipt"]["planned_action_outcomes"]["z3"], "VERIFIED_FOR_SPECIFIED_PROPERTY")
            if scenario == "property_no_unit":
                self.assertGreaterEqual(seen_prop_calls["n"], 3)

    def test_counterfactual_pagination_over_1000_nodes_cors_and_strict_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "pg.sqlite3")
            with TestClient(app) as client:
                spec = client.post("/api/v1/specifications", json={
                    "title": "vsum",
                    "description": "Handle empty vector input.",
                    "function_name": "vsum",
                    "parameter_types": ["const std::vector<int>&"],
                    "return_type": "int",
                }).json()["specification"]

                # Insert old scoped evidence node FIRST, then >1050 unrelated evidence rows
                old_root = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "REQUIREMENT",
                    "content": "Scoped requirement root",
                    "source": "spec_doc",
                    "origin": "human_review",
                    "metadata": {"specification_id": spec["specification_id"], "function_name": "vsum"},
                }).json()["node_id"]
                client.post(f"/api/v1/oracletrust/evidence/{old_root}/validate", json={
                    "reviewer": "Lead", "review_note": "Approved root requirement",
                })

                with app.state.database.connect() as conn:
                    rows = [
                        (
                            f"noise-{i}",
                            "OBSERVATION",
                            f"Unrelated noise {i}",
                            "noise",
                            None,
                            None,
                            f"hash{i}",
                            "1.0",
                            f"2026-12-14T12:00:{i % 60:02d}+00:00",
                            "user",
                            "UNVERIFIED",
                            json.dumps({"specification_id": f"OTHER-{i % 10}", "function_name": "other"}),
                        )
                        for i in range(1060)
                    ]
                    conn.executemany("INSERT INTO evidence_nodes VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", rows)

                cf = client.post(f"/api/v1/specifications/{spec['specification_id']}/counterfactuals")
                self.assertEqual(cf.status_code, 200)
                body = cf.json()
                self.assertIn(old_root, body["scoped_evidence_ids"])
                self.assertFalse(body["evidence_context"]["context_truncated"])

                # CORS preflight allows X-VeriSpec-Operator-Token
                preflight = client.options(
                    f"/api/v1/specifications/{spec['specification_id']}/validate",
                    headers={
                        "Origin": "http://127.0.0.1:5173",
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "Content-Type, X-VeriSpec-Operator-Token",
                    },
                )
                self.assertEqual(preflight.status_code, 200)
                self.assertIn("x-verispec-operator-token", preflight.headers.get("access-control-allow-headers", "").lower())

                # Strict mode requires VERISPEC_OPERATOR_TOKEN to be configured & supplied
                with mock.patch.dict(os.environ, {"VERISPEC_REQUIRE_OPERATOR_TOKEN": "1", "VERISPEC_OPERATOR_TOKEN": ""}, clear=False):
                    denied = client.post(f"/api/v1/specifications/{spec['specification_id']}/validate", json={
                        "reviewer": "Lead", "review_note": "Attempt without configured token",
                    })
                    self.assertEqual(denied.status_code, 403)

    def test_veribench_z3_properties_are_honestly_unsupported_without_source_encoding(self):
        formal = _task_formal_property({
            "function_name": "clamp_value",
            "parameter_types": ["int", "int", "int"],
            "input_domain": "low <= high, x in [0, 100]",
        })
        self.assertIsNone(formal)
        pos = check_integer_property(
            requirement="Bounded clamp slack identity",
            property_expression="(res - low) + (high - res) == (high - low) and (res + delta) >= (low + 1)",
            variable_names=["res", "low", "high", "delta"],
            assumptions=["low <= high", "res >= low", "res <= high", "delta >= 1"],
            assumptions_validated=True,
        )
        self.assertEqual(pos["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")
        neg = check_integer_property(
            requirement="Negative control check",
            property_expression="(res + delta) <= high",
            variable_names=["res", "low", "high", "delta"],
            assumptions=["low <= high", "res >= low", "res <= high", "delta >= 1"],
            assumptions_validated=True,
        )
        self.assertEqual(neg["status"], "COUNTEREXAMPLE_FOUND")

    def test_run_boundary_suite_builds_harness_and_reports_pass(self):
        from verispec.testoracle import run_boundary_suite
        spec = {
            "function_name": "clamp_x",
            "parameter_types": ["int"],
            "return_type": "int",
        }
        src = "int clamp_x(int x) { return x < 0 ? 0 : x; }"
        def _fake_worker(_cand: str, _driver: str, *, stdin_bytes: bytes = b"", **_kw):
            call_count = sum(1 for ln in stdin_bytes.decode("utf-8").splitlines() if ln.startswith("CALL "))
            return {
                "status": "PASS",
                "stdout": "",
                "result_stream": "".join(f"OK {i} i:0\n" for i in range(call_count)),
                "result_truncated": False,
                "elapsed_seconds": 0.05,
            }

        with mock.patch("verispec.testoracle.verify_cpp_isolated_worker", side_effect=_fake_worker):
            res = run_boundary_suite(spec, src, timeout_seconds=10)
        self.assertEqual(res["mode"], "boundary")
        self.assertEqual(res["status"], "PASS")
        self.assertGreater(res["vector_count"], 0)

    def test_mutation_completed_does_not_fail_unit_pass_and_handles_partial_and_zero_valid(self):
        from verispec.job_pipeline import evaluate_job_acceptance
        from verispec.receipt import build_proof_receipt
        from verispec.repair import source_hash as sha256_text

        src = "int clamp_x(int x) { return x < 0 ? 0 : x; }"
        src_sha = sha256_text(src)
        spec_sha = "spec-sha-mut-1"

        # 1. Unit PASS + mutation COMPLETED -> VERIFIED (NOT FAILED!)
        st_ok, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            static_result=None,
            sanitizer_results={"address": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha}},
            test_results={
                "unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "boundary": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": {
                    "status": "COMPLETED", "mutants_generated": 3, "mutants_killed": 3, "mutants_survived": 0,
                    "mutation_score": 1.0, "source_sha256": src_sha, "specification_sha256": spec_sha,
                },
            },
            required_checks={"compile", "ast_lock", "unit", "boundary", "asan", "mutation"},
            expected_source_sha256=src_sha,
            expected_specification_sha256=spec_sha,
        )
        self.assertEqual(st_ok, "VERIFIED_WITHIN_DECLARED_SCOPE")

        # 2. Unit PASS + mutation PARTIAL -> PARTIALLY_VERIFIED (never FAILED)
        st_partial, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": {"status": "PARTIAL", "source_sha256": src_sha, "specification_sha256": spec_sha},
            },
            required_checks={"compile", "unit", "mutation"},
            expected_source_sha256=src_sha,
            expected_specification_sha256=spec_sha,
        )
        self.assertEqual(st_partial, "PARTIALLY_VERIFIED")

        # 3. Unit FAIL + mutation COMPLETED -> FAILED
        st_fail, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "FAILED", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": {"status": "COMPLETED", "mutants_generated": 2, "mutants_killed": 2, "mutants_survived": 0},
            },
            required_checks={"compile", "unit"},
            expected_source_sha256=src_sha,
            expected_specification_sha256=spec_sha,
        )
        self.assertEqual(st_fail, "FAILED")

        # 4. Zero valid mutants -> mutation_score must be None with insufficiency warning (not 100% coverage)
        zero_mut_receipt = build_proof_receipt(
            job_id="j-zero-mut",
            status="VERIFIED_WITHIN_DECLARED_SCOPE",
            scope="Unit passed.",
            specification_hash=spec_sha,
            initial_source=src,
            final_source=src,
            compile_and_run={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            test_results={
                "unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": {
                    "status": "COMPLETED", "mutants_generated": 2, "killed": 0, "survived": 0, "invalid": 2,
                    "mutation_score": 1.0, "source_sha256": src_sha, "specification_sha256": spec_sha,
                },
            },
        )
        self.assertIsNone(zero_mut_receipt["mutation_statistics"]["mutation_score"])
        self.assertEqual(zero_mut_receipt["mutation_statistics"]["coverage_strength"], "INSUFFICIENT_NO_VALID_MUTANTS")
        self.assertTrue(any("zero valid mutants" in item.lower() for item in zero_mut_receipt["known_limitations"]))

    def test_minimizer_not_reported_executed_when_run_repair_false_and_no_failure(self):
        from verispec.job_pipeline import execute_verification_pipeline
        from verispec.schemas import UnitTestCase
        from verispec.specification import build_spec

        src = "int clamp_x(int x) { return x < 0 ? 0 : x; }"
        spec, _spec_prov = build_spec(SpecCreate(
            title="Clamp",
            description="Clamp non-negative",
            function_name="clamp_x",
            interface="int clamp_x(int x)",
            parameter_types=["int"],
            return_type="int",
            output_contract="Returns max(0, x).",
        ))
        spec_json = spec.model_dump()
        parsed = SimpleNamespace(
            specification=spec,
            explanation="ok",
            assumptions=[],
            approach="ok",
            complexity="O(1)",
            source_code=src,
            potential_risks=[],
            recommended_tests=[],
        )
        payload = JobCreate(
            request="Clamp",
            specification_id=spec.specification_id,
            execute_plan=True,
            run_repair=False,
            verification_cases=[UnitTestCase(case_id="c1", arguments=[-5], expected=0)],
        )
        out = execute_verification_pipeline(
            job_id="job-min-skip",
            payload=payload,
            spec=spec,
            specification_json=spec_json,
            spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
            evidence_analysis={"status": "NO_EVIDENCE", "generation_allowed": True, "supported_claims": []},
            parsed=parsed,
            generated={"elapsed_seconds": 0.1},
            schema_attempts=[],
            history={},
            available_tools={"compile", "static", "unit", "boundary", "minimizer"},
            isolated=True,
            memory_available=8_000_000_000,
            job_deadline=time.monotonic() + 60.0,
            app_state=_DummyAppState(),
            model=_DummyModel(),
            cancelled_fn=lambda: False,
            decode_json_fn=json.loads,
            missing_entrypoint_fn=lambda _: False,
            record_metric_fn=lambda *a: None,
            runners={
                "validate_generated_against_index": lambda s, specification=None: {"status": "PASS", "semantic_ast": True},
                "verify_cpp": lambda s, **_kw: {"status": "PASS", "compiler": "clang++", "compile_flags": ["-std=c++17"]},
                "run_cpp_static_analysis": lambda s, **_kw: {"status": "STATIC_PASS"},
                "verify_cpp_sanitized": lambda s, m, **_kw: {"status": "PASS"},
                "run_unit_suite": lambda _s, s, _c, **_kw: {"status": "PASS", "case_results": [{"case_id": "c1", "status": "PASS"}]},
                "run_boundary_suite": lambda _s, s, **_kw: {"status": "PASS"},
                "run_generated_property_suite": lambda *a, **kw: {"status": "PASS"},
            },
            prompt_version="test",
        )
        assert out is not None
        self.assertNotIn("counterexample_minimizer", out["receipt"]["executed_checks"])
        self.assertNotIn("minimizer", out["result"]["check_records"])

        # When unit ACTUALLY fails with run_repair=False and StrataRoute escalates minimizer, standalone minimization runs cleanly & stays FAILED.
        fail_payload = JobCreate(
            request="Clamp",
            specification_id=spec.specification_id,
            execute_plan=True,
            run_repair=False,
            verification_cases=[UnitTestCase(case_id="c_neg", arguments=[-100], expected=0)],
        )
        fail_out = execute_verification_pipeline(
            job_id="job-min-fail",
            payload=fail_payload,
            spec=spec,
            specification_json=spec_json,
            spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
            evidence_analysis={"status": "NO_EVIDENCE", "generation_allowed": True, "supported_claims": []},
            parsed=parsed,
            generated={"elapsed_seconds": 0.1},
            schema_attempts=[],
            history={},
            available_tools={"compile", "static", "unit", "boundary", "asan", "ubsan", "minimizer"},
            isolated=True,
            memory_available=8_000_000_000,
            job_deadline=time.monotonic() + 60.0,
            app_state=_DummyAppState(),
            model=_DummyModel(),
            cancelled_fn=lambda: False,
            decode_json_fn=json.loads,
            missing_entrypoint_fn=lambda _: False,
            record_metric_fn=lambda *a: None,
            runners={
                "validate_generated_against_index": lambda s, specification=None: {"status": "PASS", "semantic_ast": True},
                "verify_cpp": lambda s, **_kw: {"status": "PASS", "compiler": "clang++", "compile_flags": ["-std=c++17"]},
                "run_cpp_static_analysis": lambda s, **_kw: {"status": "STATIC_PASS"},
                "verify_cpp_sanitized": lambda s, m, **_kw: {"status": "PASS"},
                "run_unit_suite": lambda _s, s, cases, **_kw: {
                    "status": "FAILED" if any(c["arguments"][0] < 0 for c in cases) else "PASS",
                    "case_results": [{"case_id": c["case_id"], "status": "FAIL" if c["arguments"][0] < 0 else "PASS"} for c in cases],
                },
                "run_boundary_suite": lambda _s, s, **_kw: {"status": "PASS"},
                "run_generated_property_suite": lambda *a, **kw: {"status": "PASS"},
            },
            prompt_version="test",
        )
        assert fail_out is not None
        self.assertEqual(fail_out["final_status"], "FAILED")
        self.assertIn("counterexample_minimizer", fail_out["receipt"]["executed_checks"])
        self.assertEqual(fail_out["result"]["check_records"]["minimizer"]["specification_sha256"], spec.content_hash)
        self.assertIn("minimized_case", fail_out["receipt"]["counterexample_minimization"])

    def test_contract_drift_repair_diagnostics_revision_hashes_and_ast_tier_policies(self):
        from verispec.job_pipeline import detect_contract_drift, evaluate_job_acceptance
        from verispec.receipt import build_proof_receipt
        from verispec.repair import bounded_repair
        from verispec.repair import source_hash as sha256_text

        # 1. detect_contract_drift rejects omitted return_type, interface, output_contract, input_domain, preconditions
        approved = {
            "function_name": "clamp_x",
            "interface": "int clamp_x(int x)",
            "parameter_types": ["int"],
            "return_type": "int",
            "output_contract": "Returns non-negative x",
            "input_domain": "32-bit signed integers",
            "preconditions": ["x >= -1000"],
        }
        drifted = {
            "function_name": "clamp_x",
            "interface": None,
            "parameter_types": ["int"],
            "return_type": None,
            "output_contract": "",
            "input_domain": None,
            "preconditions": [],
        }
        drifts = detect_contract_drift(approved, drifted)
        self.assertTrue(any("return_type" in d for d in drifts))
        self.assertTrue(any("interface" in d for d in drifts))
        self.assertTrue(any("output_contract" in d for d in drifts))
        self.assertTrue(any("input_domain" in d for d in drifts))
        self.assertTrue(any("preconditions" in d for d in drifts))

        # 2. bounded_repair propagates additional_verify failure diagnostics to next attempt (never "Failure (PASS)")
        seen_failures: list[dict[str, object]] = []
        v1 = "int clamp_x(int x) { return x; }"
        v2 = "int clamp_x(int x) { return x < 0 ? 0 : x; } // fixed san"

        def _gen(_src, failure_info, attempt_num):
            seen_failures.append(dict(failure_info))
            return {"source_code": v1 if attempt_num == 1 else v2, "patch_summary": f"try {attempt_num}", "assumptions": []}

        rep = bounded_repair(
            specification={"output_contract": "clamp_x", "content_hash": "spec-hash-1"},
            source="int clamp_x(int x) { return -1; }",
            max_attempts=2,
            test_candidate=lambda s: {"status": "PASS", "case_results": [{"case_id": "c1", "status": "PASS"}]} if "x" in s else {"status": "FAILED", "case_results": [{"case_id": "c1", "status": "FAIL"}]},
            generate_candidate=_gen,
            additional_verify=lambda s: {"status": "PASS"} if "fixed san" in s else {"status": "SANITIZER_FINDING", "details": {"address": {"status": "SANITIZER_FINDING", "stderr": "use-after-free in clamped"}}},
        )
        self.assertEqual(rep["status"], "REPAIRED")
        self.assertEqual(len(seen_failures), 2)
        self.assertEqual(seen_failures[1]["status"], "SANITIZER_FINDING")
        self.assertIn("use-after-free in clamped", seen_failures[1]["stderr"])

        # 3. Missing specification_sha256 in check_records rejected by BOTH evaluate_job_acceptance & ProofReceipt
        src_sha = sha256_text(v2)
        bad_spec_recs = {
            "compile": {"check": "compile", "status": "PASS", "source_sha256": src_sha},
            "unit": {"check": "unit", "status": "PASS", "source_sha256": src_sha},
        }
        st_missing_spec, _ = evaluate_job_acceptance(
            checks=bad_spec_recs["compile"],
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": "spec-123"},
            static_result=None,
            sanitizer_results={},
            test_results={"unit": bad_spec_recs["unit"]},
            check_records=bad_spec_recs,
            required_checks={"compile", "unit"},
            expected_source_sha256=src_sha,
            expected_specification_sha256="spec-123",
        )
        self.assertEqual(st_missing_spec, "INCONCLUSIVE")
        rec_missing_spec = build_proof_receipt(
            job_id="j-miss-spec",
            status="VERIFIED_WITHIN_DECLARED_SCOPE",
            scope="Test",
            specification_hash="spec-123",
            initial_source=v2,
            final_source=v2,
            compile_and_run=bad_spec_recs["compile"],
            test_results={"unit": bad_spec_recs["unit"]},
            check_records=bad_spec_recs,
        )
        self.assertEqual(rec_missing_spec["status"], "INCONCLUSIVE")
        self.assertEqual(rec_missing_spec["source_revision_binding"]["mismatched_checks"][0]["reason"], "missing_specification_sha256")

        # 4. AST-Lock UNAVAILABLE downgrades mandatory mode to PARTIALLY_VERIFIED, while explicit require_ast_lock=False records lower tier
        st_ast_req, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": "spec-123"},
            ast_lock_result={"status": "UNAVAILABLE"},
            static_result=None,
            sanitizer_results={},
            test_results={"unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": "spec-123"}},
            required_checks={"compile", "ast_lock", "unit"},
            expected_source_sha256=src_sha,
            expected_specification_sha256="spec-123",
        )
        self.assertEqual(st_ast_req, "PARTIALLY_VERIFIED")
        lower_tier_rec = build_proof_receipt(
            job_id="j-lower-tier",
            status="VERIFIED_WITHIN_DECLARED_SCOPE",
            scope="Lower tier without semantic AST",
            specification_hash="spec-123",
            initial_source=v2,
            final_source=v2,
            compile_and_run={"status": "PASS", "source_sha256": src_sha, "specification_sha256": "spec-123"},
            ast_lock_result={"status": "UNAVAILABLE"},
            test_results={"unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": "spec-123"}},
        )
        self.assertTrue(lower_tier_rec["ast_lock_summary"]["omitted_semantic_validation"])
        self.assertTrue(any("ast-lock" in item.lower() for item in lower_tier_rec["known_limitations"]))

    def test_api_job_generation_prompt_includes_full_approved_specification_constraints(self):
        from fastapi.testclient import TestClient

        from verispec.api import create_app

        tmp_dir = Path(tempfile.mkdtemp(prefix="verispec-fullspec-prompt-"))
        captured_prompts: list[str] = []
        try:
            app = create_app(tmp_dir / "test.sqlite3")
            with TestClient(app) as client:
                sp = client.post("/api/v1/specifications", json={
                    "title": "Bounded Safe Clamp",
                    "description": "Clamp input to bounds without UB.",
                    "language_standard": "C++17",
                    "function_name": "clamp_val",
                    "interface": "int clamp_val(int x, int lo, int hi)",
                    "parameter_types": ["int", "int", "int"],
                    "return_type": "int",
                    "input_domain": "Signed 32-bit integers where lo <= hi",
                    "output_contract": "Returns value in [lo, hi].",
                    "preconditions": ["lo <= hi"],
                    "edge_cases": ["x == INT_MIN boundary check"],
                    "complexity_constraints": "O(1) time and O(1) space",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{sp['specification_id']}/validate", json={
                    "reviewer": "AuditTester",
                    "review_note": "Confirmed full constraints must propagate to prompt.",
                })

                def _capture_generate(prompt, **_kw):
                    captured_prompts.append(prompt)
                    return {
                        "text": json.dumps({
                            "specification": {
                                "title": sp["title"],
                                "description": sp["description"],
                                "language": "C++",
                                "language_standard": "C++17",
                                "function_name": "clamp_val",
                                "interface": "int clamp_val(int x, int lo, int hi)",
                                "parameter_types": ["int", "int", "int"],
                                "return_type": "int",
                                "input_domain": "Signed 32-bit integers where lo <= hi",
                                "output_contract": "Returns value in [lo, hi].",
                                "preconditions": ["lo <= hi"],
                                "postconditions": [],
                                "invariants": [],
                                "edge_cases": ["x == INT_MIN boundary check"],
                                "error_conditions": [],
                                "memory_constraints": None,
                                "time_constraints": None,
                                "complexity_constraints": "O(1) time and O(1) space",
                                "concurrency_constraints": None,
                                "user_assumptions": [],
                                "model_assumptions": [],
                                "ambiguity_items": [],
                                "source_references": [],
                            },
                            "explanation": "Direct clamp implementation",
                            "assumptions": [],
                            "approach": "branch",
                            "complexity": "O(1)",
                            "source_code": "int clamp_val(int x, int lo, int hi) { return x < lo ? lo : (x > hi ? hi : x); }",
                            "potential_risks": [],
                            "recommended_tests": [],
                        }),
                        "elapsed_seconds": 0.05,
                    }

                model = client.app.state.model
                with (
                    mock.patch.object(model, "status", return_value={"available": True, "runtime": "mock", "model_identity": "mock-model"}),
                    mock.patch.object(model, "generate", side_effect=_capture_generate),
                ):
                    resp = client.post("/api/v1/jobs", json={
                        "request": "Implement clamp_val",
                        "specification_id": sp["specification_id"],
                        "execute_plan": False,
                        "run_repair": False,
                        "require_ast_lock": False,
                    })
                    self.assertEqual(resp.status_code, 202)
                    jid = resp.json()["job_id"]
                    job_data = {}
                    for _ in range(60):
                        job_data = client.get(f"/api/v1/jobs/{jid}").json()
                        if job_data["state"] in {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}:
                            break
                        time.sleep(0.05)

                self.assertEqual(len(captured_prompts), 1)
                self.assertIn("lo <= hi", captured_prompts[0])
                self.assertIn("INT_MIN boundary check", captured_prompts[0])
                self.assertIn("Signed 32-bit integers where lo <= hi", captured_prompts[0])
                self.assertEqual(job_data["result"]["receipt"]["specification_hash"], sp["content_hash"])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_mutation_zero_valid_mutants_downgrades_required_acceptance_without_false_full_pass(self):
        src = "void noop_fn(int x) { return; }"
        src_sha = _sha(src)
        spec, spec_json = _make_spec(fn_name="noop_fn")
        spec_sha = spec_json["content_hash"]

        with mock.patch("verispec.testoracle.run_unit_suite", return_value={"status": "PASS", "case_results": []}):
            zero_mut = run_mutation_suite(
                spec_json,
                src,
                [{"case_id": "u1", "arguments": [5], "expected": None}],
            )
        self.assertEqual(zero_mut["status"], "COMPLETED")
        self.assertEqual(zero_mut["execution_status"], "COMPLETED")
        self.assertEqual(zero_mut["adequacy_status"], "INSUFFICIENT_NO_VALID_MUTANTS")
        self.assertEqual(zero_mut["valid_mutants"], 0)
        self.assertTrue(zero_mut["zero_valid_mutants_warning"])
        self.assertIsNone(zero_mut["mutation_score"])

        # All generated mutants failing compilation -> also valid_mutants == 0 and INSUFFICIENT_NO_VALID_MUTANTS
        calls = {"n": 0}

        def _baseline_ok_mutants_invalid(*_a, **_kw):
            calls["n"] += 1
            if calls["n"] == 1:
                return {"status": "PASS", "case_results": []}
            return {"status": "COMPILE_FAILED", "reason": "invalid mutant"}

        with mock.patch("verispec.testoracle.run_unit_suite", side_effect=_baseline_ok_mutants_invalid):
            all_inv_live = run_mutation_suite(
                spec_json,
                "int fn_inv(int x) { return x + 1; }",
                [{"case_id": "u1", "arguments": [5], "expected": 6}],
            )
        self.assertGreaterEqual(all_inv_live["total_generated"], 1)
        self.assertEqual(all_inv_live["valid_mutants"], 0)
        self.assertEqual(all_inv_live["adequacy_status"], "INSUFFICIENT_NO_VALID_MUTANTS")
        self.assertIsNone(all_inv_live["mutation_score"])

        all_invalid_mut = {
            **zero_mut,
            "total_generated": 2,
            "mutants_generated": 2,
            "invalid": 2,
            "valid_mutants": 0,
            "source_sha256": src_sha,
            "specification_sha256": spec_sha,
        }
        st_req_zero, outcomes_zero = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": {**zero_mut, "source_sha256": src_sha, "specification_sha256": spec_sha},
            },
            required_checks={"compile", "ast_lock", "unit", "mutation"},
            expected_source_sha256=src_sha,
            expected_specification_sha256=spec_sha,
        )
        self.assertEqual(st_req_zero, "PARTIALLY_VERIFIED")
        self.assertEqual(outcomes_zero["mutation"], "INSUFFICIENT_NO_VALID_MUTANTS")

        st_req_inv, outcomes_inv = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": all_invalid_mut,
            },
            required_checks={"compile", "ast_lock", "unit", "mutation"},
            expected_source_sha256=src_sha,
            expected_specification_sha256=spec_sha,
        )
        self.assertEqual(st_req_inv, "PARTIALLY_VERIFIED")
        self.assertEqual(outcomes_inv["mutation"], "INSUFFICIENT_NO_VALID_MUTANTS")

        # Non-mandatory mutation keeps behavioral PASS while COMPLETED & valid mutants pass cleanly
        st_opt_ok, _ = evaluate_job_acceptance(
            checks={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            ast_lock_result={"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
            static_result=None,
            sanitizer_results={},
            test_results={
                "unit": {"status": "PASS", "source_sha256": src_sha, "specification_sha256": spec_sha},
                "mutation": {**zero_mut, "source_sha256": src_sha, "specification_sha256": spec_sha},
            },
            required_checks={"compile", "ast_lock", "unit"},
            expected_source_sha256=src_sha,
            expected_specification_sha256=spec_sha,
        )
        self.assertEqual(st_opt_ok, "VERIFIED_WITHIN_DECLARED_SCOPE")

    def test_contract_drift_catches_changed_and_omitted_constraints_across_all_fields_and_halts_job(self):
        approved = {
            "function_name": "clamp_bounded",
            "return_type": "int",
            "parameter_types": ["int", "int", "int"],
            "interface": "int clamp_bounded(int x, int lo, int hi)",
            "output_contract": "Returns x clamped to [lo, hi].",
            "input_domain": "0 <= lo <= hi <= 1000",
            "preconditions": ["lo <= hi", "x >= -1000"],
            "postconditions": ["result >= lo", "result <= hi"],
            "invariants": ["no integer overflow"],
            "edge_cases": ["x == lo", "x == hi"],
            "error_conditions": ["throw std::invalid_argument if lo > hi"],
            "memory_constraints": "O(1) auxiliary stack memory",
            "time_constraints": "< 1 microsecond",
            "complexity_constraints": "O(1) time",
            "concurrency_constraints": "Reentrant and stateless",
            "user_assumptions": ["inputs fit in signed 32-bit int"],
        }
        # Exact match with reordered list items and whitespace differences must NOT flag false drift
        reordered = {
            **approved,
            "input_domain": "0 <= lo <= hi <= 1000",
            "preconditions": ["x >= -1000", "lo <= hi"],
            "postconditions": ["result <= hi", "result >= lo"],
            "edge_cases": ["x == hi", "x == lo"],
        }
        self.assertEqual(detect_contract_drift(approved, reordered), [])

        scalar_mutations = {
            "function_name": "clamp_other",
            "return_type": "long",
            "output_contract": "Returns raw x.",
            "input_domain": "10 <= lo <= hi <= 100",
            "memory_constraints": "O(n) heap memory",
            "time_constraints": "< 10 milliseconds",
            "complexity_constraints": "O(n) time",
            "concurrency_constraints": "Requires external mutex",
        }
        for field_name, bad_val in scalar_mutations.items():
            changed = {**approved, field_name: bad_val}
            self.assertTrue(detect_contract_drift(approved, changed), f"Missed changed {field_name}")
            omitted = {**approved, field_name: None}
            self.assertTrue(detect_contract_drift(approved, omitted), f"Missed omitted {field_name}")

        list_mutations = {
            "parameter_types": ["int", "int"],
            "preconditions": ["lo <= hi", "x >= 0"],
            "postconditions": ["result > lo", "result <= hi"],
            "invariants": ["uses dynamic allocation"],
            "edge_cases": ["x == lo"],
            "error_conditions": ["return -1 if lo > hi"],
            "user_assumptions": ["inputs fit in unsigned 64-bit"],
        }
        for field_name, bad_list in list_mutations.items():
            changed = {**approved, field_name: bad_list}
            self.assertTrue(detect_contract_drift(approved, changed), f"Missed changed list {field_name}")
            omitted = {**approved, field_name: []}
            self.assertTrue(detect_contract_drift(approved, omitted), f"Missed empty list {field_name}")

        self.assertTrue(detect_contract_drift(approved, {**approved, "interface": "int clamp_bounded(int a, long b, int c)"}))

        # Full API /api/v1/jobs halt verification: drifted postcondition stops before compile or repair
        tmp_dir = Path(tempfile.mkdtemp(prefix="verispec-drift-api-"))
        try:
            app = create_app(tmp_dir / "drift.sqlite3")
            with TestClient(app) as client:
                sp = client.post("/api/v1/specifications", json={
                    "title": "Bounded Clamp",
                    "description": "Clamp value inside [lo, hi].",
                    "language_standard": "C++17",
                    "function_name": "clamp_x",
                    "interface": "int clamp_x(int x, int lo, int hi)",
                    "parameter_types": ["int", "int", "int"],
                    "return_type": "int",
                    "input_domain": "0 <= lo <= hi",
                    "output_contract": "Returns value in [lo, hi].",
                    "preconditions": ["lo <= hi"],
                    "postconditions": ["result >= lo", "result <= hi"],
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{sp['specification_id']}/validate", json={
                    "reviewer": "AuditTester",
                    "review_note": "Verify drifted model postconditions stop before sandbox.",
                })
                drifted_payload = {
                    "specification": {
                        "title": sp["title"],
                        "description": sp["description"],
                        "language": "C++",
                        "language_standard": "C++17",
                        "function_name": "clamp_x",
                        "interface": "int clamp_x(int x, int lo, int hi)",
                        "parameter_types": ["int", "int", "int"],
                        "return_type": "int",
                        "input_domain": "0 <= lo <= hi",
                        "output_contract": "Returns value in [lo, hi].",
                        "preconditions": ["lo <= hi"],
                        "postconditions": ["result > lo"],  # Silenty weakened postcondition
                        "invariants": [],
                        "edge_cases": [],
                        "error_conditions": [],
                        "memory_constraints": None,
                        "time_constraints": None,
                        "complexity_constraints": None,
                        "concurrency_constraints": None,
                        "user_assumptions": [],
                        "model_assumptions": [],
                        "ambiguity_items": [],
                        "source_references": [],
                    },
                    "explanation": "Drifted",
                    "assumptions": [],
                    "approach": "branch",
                    "complexity": "O(1)",
                    "source_code": "int clamp_x(int x, int lo, int hi) { return x; }",
                    "potential_risks": [],
                    "recommended_tests": [],
                }
                model = client.app.state.model
                with (
                    mock.patch.object(model, "status", return_value={"available": True, "runtime": "mock", "model_identity": "mock"}),
                    mock.patch.object(model, "generate", return_value={"text": json.dumps(drifted_payload), "elapsed_seconds": 0.02}),
                    mock.patch("verispec.api.verify_cpp") as compile_mock,
                ):
                    resp = client.post("/api/v1/jobs", json={
                        "request": "Implement clamp_x",
                        "specification_id": sp["specification_id"],
                        "execute_plan": True,
                        "run_repair": True,
                    })
                    self.assertEqual(resp.status_code, 202)
                    jid = resp.json()["job_id"]
                    job_data = {}
                    for _ in range(60):
                        job_data = client.get(f"/api/v1/jobs/{jid}").json()
                        if job_data["state"] in {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}:
                            break
                        time.sleep(0.05)

                compile_mock.assert_not_called()
                self.assertEqual(job_data["state"], "COMPLETED")
                self.assertEqual(job_data["result"]["status"], "INCONCLUSIVE")
                self.assertEqual(job_data["result"]["receipt"]["status"], "INCONCLUSIVE")
                self.assertTrue(any("postconditions" in item for item in job_data["result"]["contract_drift"]))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_minimizer_deadline_exhaustion_property_gating_and_runtime_crash_shrinking(self):
        # 1. Expired deadline stops BEFORE calling failure_probe cleanly
        probe_calls = 0

        def _never_called(_cand):
            nonlocal probe_calls
            probe_calls += 1
            return True

        expired = minimize_test_case(
            [1, 2, 3, 4],
            _never_called,
            deadline_monotonic=time.monotonic() - 1.0,
        )
        self.assertEqual(expired["status"], "BUDGET_EXHAUSTED")
        self.assertTrue(expired["budget_exhausted"])
        self.assertEqual(probe_calls, 0)

        # 2. Property-only tools exclude minimizer (no unit cases)
        prop_only_tools = compute_available_tools(
            isolated=True,
            has_compiler=True,
            has_unit_cases=False,
            has_property_spec=True,
            has_differential_spec=False,
            has_z3=False,
            has_callable_spec=True,
            has_formal_property=False,
        )
        self.assertNotIn("minimizer", prop_only_tools)
        self.assertIn("property", prop_only_tools)

        # 3. FAILED_RUNTIME with NOT_RUN row STILL shrinks failing vector via execute_verification_pipeline
        spec, spec_json = _make_spec(fn_name="sum_vec")
        src = "int sum_vec(const std::vector<int>& v) { return v.size() >= 2 ? 1/0 : 0; }"
        payload = JobCreate(
            request="Implement sum_vec",
            specification_id=spec.specification_id,
            verification_cases=[{"case_id": "crash-vec", "arguments": [[1, 2, 3, 4]], "expected": 10}],
            execute_plan=True,
            run_repair=False,
            time_budget_seconds=120,
        )
        parsed = SimpleNamespace(
            source_code=src, explanation="", assumptions=[], approach="", complexity="",
            potential_risks=[], recommended_tests=[],
        )
        ast_ok = {
            "status": "PASS", "semantic_ast": True,
            "functions": [{"name": "sum_vec", "signature": "int sum_vec(const std::vector<int>&)", "return_type": "int"}],
            "calls": [],
        }

        def _crash_unit_runner(_s, _src, cases, **_kw):
            vec = cases[0]["arguments"][0]
            if len(vec) >= 2:
                return {"status": "FAILED_RUNTIME", "case_results": [{"case_id": cases[0]["case_id"], "status": "NOT_RUN"}]}
            return {"status": "PASS", "case_results": [{"case_id": cases[0]["case_id"], "status": "PASS"}]}

        out = execute_verification_pipeline(
            job_id="job-crash-min",
            payload=payload,
            spec=spec,
            specification_json=spec_json,
            spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
            evidence_analysis={"status": "NO_EVIDENCE", "classifications": [], "contradictions": []},
            parsed=parsed,
            generated={"elapsed_seconds": 0.05},
            schema_attempts=[],
            history={},
            available_tools={"compile", "unit", "boundary", "minimizer"},
            isolated=True,
            memory_available=8_000_000_000,
            job_deadline=time.monotonic() + 60.0,
            app_state=_DummyAppState(),
            model=_DummyModel(),
            cancelled_fn=lambda: False,
            decode_json_fn=json.loads,
            missing_entrypoint_fn=lambda _: False,
            record_metric_fn=lambda *a: None,
            runners={
                "validate_generated_against_index": lambda _src, specification=None: ast_ok,
                "verify_cpp": lambda _src, **_kw: {"status": "PASS", "compiler": "clang++", "compile_flags": ["-std=c++17"]},
                "run_cpp_static_analysis": lambda _src, **_kw: {"status": "STATIC_PASS"},
                "verify_cpp_sanitized": lambda _src, **_kw: {"status": "PASS"},
                "run_unit_suite": _crash_unit_runner,
                "run_boundary_suite": lambda _s, _src, **_kw: {"status": "PASS"},
                "run_generated_property_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "run_differential_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "run_mutation_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "bounded_repair": lambda *a, **kw: {"status": "NOT_NEEDED", "revisions": [], "final_source_code": src},
                "minimize_test_case": minimize_test_case,
            },
            prompt_version="test",
        )
        assert out is not None
        self.assertEqual(out["receipt"]["counterexample_minimization"]["status"], "REDUCED")
        self.assertEqual(len(out["receipt"]["counterexample_minimization"]["minimized_case"]["arguments"][0]), 2)

        # 4. NOT_REPRODUCIBLE status is preserved accurately instead of being overwritten to NO_REDUCTION
        out_nonrepro = execute_verification_pipeline(
            job_id="job-nonrepro-min",
            payload=payload,
            spec=spec,
            specification_json=spec_json,
            spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
            evidence_analysis={"status": "NO_EVIDENCE", "classifications": [], "contradictions": []},
            parsed=parsed,
            generated={"elapsed_seconds": 0.05},
            schema_attempts=[],
            history={},
            available_tools={"compile", "unit", "boundary", "minimizer"},
            isolated=True,
            memory_available=8_000_000_000,
            job_deadline=time.monotonic() + 60.0,
            app_state=_DummyAppState(),
            model=_DummyModel(),
            cancelled_fn=lambda: False,
            decode_json_fn=json.loads,
            missing_entrypoint_fn=lambda _: False,
            record_metric_fn=lambda *a: None,
            runners={
                "validate_generated_against_index": lambda _src, specification=None: ast_ok,
                "verify_cpp": lambda _src, **_kw: {"status": "PASS", "compiler": "clang++", "compile_flags": ["-std=c++17"]},
                "run_cpp_static_analysis": lambda _src, **_kw: {"status": "STATIC_PASS"},
                "verify_cpp_sanitized": lambda _src, **_kw: {"status": "PASS"},
                "run_unit_suite": _crash_unit_runner,
                "run_boundary_suite": lambda _s, _src, **_kw: {"status": "PASS"},
                "run_generated_property_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "run_differential_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "run_mutation_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "bounded_repair": lambda *a, **kw: {"status": "NOT_NEEDED", "revisions": [], "final_source_code": src},
                "minimize_test_case": lambda case, _probe, **_kw: {
                    "status": "NOT_REPRODUCIBLE", "reduced": False, "attempts": 1,
                    "original_case": case, "minimized_case": case,
                },
            },
            prompt_version="test",
        )
        assert out_nonrepro is not None
        self.assertEqual(out_nonrepro["receipt"]["counterexample_minimization"]["status"], "NOT_REPRODUCIBLE")

    def test_contract_drift_preserves_identifier_case_and_string_literal_spaces(self):
        approved = {
            "function_name": "clamp_x",
            "interface": "int clamp_x(int x)",
            "parameter_types": ["int"],
            "return_type": "int",
            "output_contract": "Returns clamped value.",
            "input_domain": "0 <= x <= MAX_SIZE",
            "preconditions": ['msg != "a b"', "x <= MAX_SIZE"],
        }
        same_ws = {
            **approved,
            "input_domain": "0<=x<=MAX_SIZE",
            "preconditions": ["x<=MAX_SIZE", 'msg!="a b"'],
        }
        self.assertEqual(detect_contract_drift(approved, same_ws), [])
        self.assertTrue(detect_contract_drift(approved, {**approved, "input_domain": "0 <= x <= max_size"}))
        self.assertTrue(detect_contract_drift(approved, {**approved, "preconditions": ['msg != "ab"', "x <= MAX_SIZE"]}))
        self.assertTrue(detect_contract_drift(approved, {**approved, "preconditions": ['msg != "a b"', "x <= max_size"]}))

    def test_unsupported_sanitizer_stays_unsupported_and_omitted_from_executed_checks(self):
        spec, spec_json = _make_spec(fn_name="id_s")
        src = "int id_s(int x) { std::vector<int> v(1, x); return v[0] / 1; }"
        payload = JobCreate(
            request="Return x",
            specification_id=spec.specification_id,
            verification_cases=[{"case_id": "c1", "arguments": [5], "expected": 5}],
            execute_plan=True,
            run_repair=False,
            time_budget_seconds=120,
        )
        parsed = SimpleNamespace(
            source_code=src, explanation="", assumptions=[], approach="", complexity="",
            potential_risks=[], recommended_tests=[],
        )
        ast_ok = {
            "status": "PASS", "semantic_ast": True,
            "functions": [{"name": "id_s", "signature": "int id_s(int)", "return_type": "int"}],
            "calls": [],
        }

        def _san(_src, mode, **_kw):
            if mode == "undefined":
                return {"status": "UNSUPPORTED", "reason": "UBSan runtime unavailable"}
            return {"status": "PASS"}

        out = execute_verification_pipeline(
            job_id="job-san-unsup",
            payload=payload,
            spec=spec,
            specification_json=spec_json,
            spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": [], "model_inferred_assumptions": []},
            evidence_analysis={"status": "NO_EVIDENCE", "classifications": [], "contradictions": []},
            parsed=parsed,
            generated={"elapsed_seconds": 0.05},
            schema_attempts=[],
            history={},
            available_tools={"compile", "static", "unit", "boundary", "asan", "ubsan", "tsan"},
            isolated=True,
            memory_available=8_000_000_000,
            job_deadline=time.monotonic() + 60.0,
            app_state=_DummyAppState(),
            model=_DummyModel(),
            cancelled_fn=lambda: False,
            decode_json_fn=json.loads,
            missing_entrypoint_fn=lambda _: False,
            record_metric_fn=lambda *a: None,
            runners={
                "validate_generated_against_index": lambda _src, specification=None: ast_ok,
                "verify_cpp": lambda _src, **_kw: {"status": "PASS", "compiler": "g++", "compile_flags": ["-std=c++17"]},
                "run_cpp_static_analysis": lambda _src, **_kw: {"status": "STATIC_PASS"},
                "verify_cpp_sanitized": _san,
                "run_unit_suite": lambda _s, _src, cases, **_kw: {"status": "PASS", "case_results": [{"case_id": c["case_id"], "status": "PASS"} for c in cases]},
                "run_boundary_suite": lambda _s, _src, **_kw: {"status": "PASS"},
                "run_generated_property_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "run_differential_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "run_mutation_suite": lambda *a, **kw: {"status": "NOT_RUN"},
                "bounded_repair": lambda *a, **kw: {"status": "NOT_NEEDED", "revisions": [], "final_source_code": src},
                "minimize_test_case": minimize_test_case,
            },
            prompt_version="test",
        )
        assert out is not None
        rec = out["receipt"]
        self.assertEqual(rec["sanitizer_results"]["undefined"], "UNSUPPORTED")
        self.assertEqual(out["result"]["sanitizers"]["undefined"]["status"], "UNSUPPORTED")
        self.assertEqual(out["result"]["check_records"]["ubsan"]["status"], "UNSUPPORTED")
        self.assertNotIn("sanitizer_undefined", rec["executed_checks"])
        self.assertIn("sanitizer_address", rec["executed_checks"])


if __name__ == "__main__":
    unittest.main()
