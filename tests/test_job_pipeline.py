"""Dedicated orchestration & regression tests for job_pipeline, receipt source binding, boundary testing, Z3 dispatch, CORS/token auth, counterfactual pagination, and VeriBench Z3 controls."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

from verispec.api import create_app
from verispec.job_pipeline import (
    compute_available_tools,
    evaluate_job_acceptance,
    execute_verification_pipeline,
)
from verispec.proofcraft import check_integer_property
from verispec.receipt import build_proof_receipt
from verispec.resources import ResourceCoordinator
from verispec.schemas import JobCreate, SpecCreate
from verispec.specification import build_spec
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
        v1_sha, v2_sha = _sha(v1), _sha(v2)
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
                "run_mutation_suite": lambda _s, src, _c, **_kw: {"status": "PASS", "mutants_generated": 1, "mutants_killed": 1, "mutation_score": 1.0},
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

            def prop_fn(_s, src, _b, _e, **_kw):
                seen_prop_calls["n"] += 1
                if scenario == "property_no_unit" and src == v1_bad:
                    return {"status": "FAILED", "reason": "Negative x not clamped"}
                return {"status": "PASS"}

            def san_fn(src, mode, **_kw):
                if scenario == "asan_only" and mode == "address" and src == v1_bad:
                    return {"status": "SANITIZER_FINDING", "reason": "ASan OOB on V1"}
                if scenario == "ubsan_only" and mode == "undefined" and src == v1_bad:
                    return {"status": "SANITIZER_FINDING", "reason": "UBSan overflow on V1"}
                return {"status": "PASS"}

            def ast_fn(src, specification=None):
                if scenario == "ast_only" and src == v1_bad:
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
                    "run_mutation_suite": lambda _s, src, _c, **_kw: {"status": "PASS", "mutants_generated": 1, "mutants_killed": 1, "mutation_score": 1.0},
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

    def test_veribench_z3_properties_are_non_tautological_with_negative_controls(self):
        formal = _task_formal_property({
            "function_name": "clamp_value",
            "parameter_types": ["int", "int", "int"],
            "input_domain": "low <= high, x in [0, 100]",
        })
        self.assertIsNotNone(formal)
        assert formal is not None
        self.assertNotEqual(formal["property_expression"], " and ".join(formal["assumptions"]))
        pos = check_integer_property(
            requirement=formal["requirement"],
            property_expression=formal["property_expression"],
            variable_names=formal["variable_names"],
            assumptions=formal["assumptions"],
            assumptions_validated=True,
        )
        self.assertEqual(pos["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")
        neg = check_integer_property(
            requirement="Negative control check",
            property_expression=formal["negative_control_property"],
            variable_names=formal["variable_names"],
            assumptions=formal["assumptions"],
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
        with mock.patch("verispec.testoracle.verify_cpp", side_effect=lambda code, **kw: {
            "status": "PASS",
            "stdout": next((line for line in code.splitlines() if "BOUNDARY_COMPLETE_" in line), "").split('"')[1].replace("\\n", "\n"),
            "elapsed_seconds": 0.05,
        }):
            res = run_boundary_suite(spec, src, timeout_seconds=10)
        self.assertEqual(res["mode"], "boundary")
        self.assertEqual(res["status"], "PASS")
        self.assertGreater(res["vector_count"], 0)


if __name__ == "__main__":
    unittest.main()
