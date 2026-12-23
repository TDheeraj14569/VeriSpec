from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

os.environ.setdefault("VERISPEC_TESTING", "1")

import z3
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import ValidationError

from verispec.api import create_app
from verispec.ast_lock import _param_type_compatible, validate_generated_against_index
from verispec.gguf_meta import GGUF_MAGIC, inspect_gguf_file
from verispec.inference import LlamaCppAdapter, ModelUnavailable
from verispec.job_pipeline import detect_contract_drift
from verispec.minimizer import minimize_test_case
from verispec.oracletrust_engine import extract_claim_signature, run_fault_contamination_experiment
from verispec.proofcraft import check_integer_property
from verispec.receipt import build_proof_receipt, finalize_receipt_digest, verify_receipt_digest
from verispec.repair import bounded_repair
from verispec.repograph import analyze_impact, detect_changed_symbols, index_repository, retrieve_relevant_context
from verispec.sandbox import verify_cpp_translation_units
from verispec.schemas import EvidenceCreate
from verispec.strataroute import analyze_risk_signals, plan_verification
from verispec.testoracle import (
    TestOracleError,
    _extract_candidate_param_decls,
    _strip_comments_strings_and_macros,
    build_unit_harness,
    run_boundary_suite,
    run_generated_property_suite,
)
from verispec.veribench_experiments import export_benchmarks_directory, regenerate_veribench_svgs


def _sample_path_for(route_path: str) -> str:
    return (
        route_path.replace("{spec_id}", "sample-spec")
        .replace("{specification_id}", "sample-spec")
        .replace("{evidence_id}", "sample-ev")
        .replace("{relationship_id}", "sample-rel")
        .replace("{job_id}", "sample-job")
        .replace("{repo_id}", "sample-repo")
        .replace("{repair_id}", "sample-repair")
        .replace("{receipt_id}", "sample-receipt")
        .replace("{replay_id}", "sample-replay")
        .replace("{task_id}", "VS-001")
    )


class AuditV3HardeningAndCorrectnessTests(unittest.TestCase):
    def test_global_operator_auth_middleware_covers_all_api_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "auth.sqlite3")
            api_routes = [
                r for r in app.routes
                if isinstance(r, APIRoute) and r.path.startswith("/api/")
            ]
            self.assertGreater(len(api_routes), 15)
            with mock.patch.dict(os.environ, {"VERISPEC_OPERATOR_TOKEN": "top-secret-token-v3"}, clear=False):
                with TestClient(app) as client:
                    health = client.get("/api/v1/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertTrue(health.json()["operator_token_configured"])
                    for route in api_routes:
                        if route.path == "/api/v1/health":
                            continue
                        target = _sample_path_for(route.path)
                        for method in sorted(route.methods or set()):
                            if method in {"HEAD", "OPTIONS"}:
                                continue
                            res = client.request(method, target)
                            self.assertEqual(
                                res.status_code,
                                403,
                                f"Expected unauthenticated {method} {route.path} to return 403, got {res.status_code}: {res.text}",
                            )

    def test_strict_origin_tuple_rejects_mismatched_port_and_remote_review_with_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "origin_remote.sqlite3")
            with mock.patch.dict(os.environ, {"VERISPEC_OPERATOR_TOKEN": "remote-op-secret"}, clear=False):
                with TestClient(app, client=("198.51.100.42", 55000)) as remote_client:
                    headers = {"X-VeriSpec-Operator-Token": "remote-op-secret"}
                    # Wrong scheme/port in Origin must be rejected even on loopback IP
                    bad_port = remote_client.post(
                        "/api/v1/specifications",
                        json={
                            "title": "t", "description": "d", "function_name": "f",
                            "parameter_types": ["int"], "return_type": "int", "output_contract": "returns x",
                        },
                        headers={**headers, "Origin": "http://127.0.0.1:9999"},
                    )
                    self.assertEqual(bad_port.status_code, 403)

                    created = remote_client.post(
                        "/api/v1/specifications",
                        json={
                            "title": "t", "description": "d", "function_name": "f",
                            "parameter_types": ["int"], "return_type": "int", "output_contract": "returns x",
                        },
                        headers=headers,
                    )
                    self.assertEqual(created.status_code, 201, created.text)
                    spec_id = created.json()["specification"]["specification_id"]

                    reviewed = remote_client.post(
                        f"/api/v1/specifications/{spec_id}/validate",
                        json={"reviewer": "RemoteLead", "review_note": "Verified remotely via operator token."},
                        headers=headers,
                    )
                    self.assertEqual(reviewed.status_code, 200, reviewed.text)
                    self.assertEqual(reviewed.json()["review_trust_boundary"], "remote_operator_token_verified")
                    self.assertTrue(reviewed.json()["authenticated_access"])
                    self.assertTrue(reviewed.json()["reviewer_identity_self_asserted"])

    def test_startup_lifespan_persists_verifiable_receipt_for_interrupted_job(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "recovery.sqlite3"
            app1 = create_app(db_path)
            with TestClient(app1):
                with app1.state.database.connect() as conn:
                    conn.execute(
                        "INSERT INTO jobs(id, state, request_json, result_json, created_at, updated_at) VALUES(?,?,?,?,?,?)",
                        ("job-interrupted-1", "GENERATING", json.dumps({"request": "add"}), None, "2026-12-20T00:00:00Z", "2026-12-20T00:00:00Z"),
                    )
            app2 = create_app(db_path)
            with TestClient(app2) as client2:
                job = client2.get("/api/v1/jobs/job-interrupted-1").json()
                self.assertEqual(job["state"], "FAILED")
                receipt = job["result"]["receipt"]
                self.assertEqual(receipt["status"], "FAILED")
                self.assertTrue(verify_receipt_digest(receipt))
                rec_api = client2.get(f"/api/v1/receipts/{receipt['receipt_id']}").json()
                self.assertTrue(verify_receipt_digest(rec_api))

    def test_physical_directory_isolation_and_include_harness_defense(self) -> None:
        # Verify directory layout isolation via mocked sandbox calls on all platforms
        calls: list[tuple[list[str], Path, list[str]]] = []

        def fake_run(bwrap, work_dir, cmd, *, stdout_path, stderr_path, **_kw):
            del bwrap
            work_path = Path(work_dir)
            snapshot_names = sorted(p.name for p in work_path.iterdir())
            calls.append((list(cmd), work_path, snapshot_names))
            stdout_path.write_text("ALL_OK\n", encoding="utf-8")
            stderr_path.write_text("", encoding="utf-8")
            if "-c" in cmd and "-o" in cmd:
                out_name = Path(cmd[cmd.index("-o") + 1]).name
                (work_path / out_name).write_bytes(b"OBJ")
            elif "-o" in cmd:
                out_name = Path(cmd[cmd.index("-o") + 1]).name
                (work_path / out_name).write_bytes(b"BIN")
            return 0, True, None

        with (
            mock.patch("verispec.sandbox._preflight_sandbox", return_value=("/usr/bin/g++", "/usr/bin/bwrap", None)),
            mock.patch("verispec.sandbox._run_sandboxed", side_effect=fake_run),
            mock.patch("verispec.sandbox._enforce_isolated_candidate_object", return_value=None),
        ):
            res = verify_cpp_translation_units("int foo() { return 1; }", "int foo(); int main() { return 0; }")
        self.assertEqual(res["status"], "PASS")
        self.assertGreaterEqual(len(calls), 4)
        cand_cmd, cand_dir, cand_files = calls[0]
        harn_cmd, harn_dir, harn_files = calls[1]
        self.assertIn("/work/candidate.cpp", cand_cmd)
        self.assertIn("/work/harness.cpp", harn_cmd)
        self.assertNotEqual(cand_dir, harn_dir)
        self.assertIn("candidate.cpp", cand_files)
        self.assertNotIn("harness.cpp", cand_files)
        self.assertIn("harness.cpp", harn_files)
        self.assertNotIn("candidate.cpp", harn_files)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux bubblewrap isolation check")
    def test_linux_live_tu_blocks_include_harness_and_undef_main(self) -> None:
        from verispec.sandbox import _preflight_sandbox

        _, _, err = _preflight_sandbox()
        if err:
            self.skipTest(err["reason"])
        cand = '#include "harness.cpp"\nint add_vals(int a, int b) { return a + b; }'
        harn = "int add_vals(int a, int b); int main() { return add_vals(1, 2) == 3 ? 0 : 1; }"
        res = verify_cpp_translation_units(cand, harn, timeout_seconds=15)
        self.assertEqual(res["status"], "COMPILE_FAILED")

        # Candidate #undef main + custom `main() { return 0; }` must NOT hijack oracle harness verdict
        cand_undef = "#undef main\nint add_vals(int a, int b) { return 999; }\nint main() { return 0; }"
        res_undef = verify_cpp_translation_units(cand_undef, harn, timeout_seconds=15)
        self.assertEqual(res_undef["status"], "RUN_FAILED")

        # Without objcopy symbol neutralization, colliding `main` must fail closed at compile/link
        real_which = __import__("shutil").which
        with mock.patch("verispec.sandbox.shutil.which", side_effect=lambda name: None if name == "objcopy" else real_which(name)):
            res_blocked = verify_cpp_translation_units(cand_undef, harn, timeout_seconds=15)
        self.assertEqual(res_blocked["status"], "COMPILE_FAILED")

    def test_oracletrust_negation_nested_asserts_and_fault_timeout(self) -> None:
        s1 = extract_claim_signature({
            "node_id": "a", "node_type": "REQUIREMENT", "source": "s",
            "content": "Empty input is not invalid; empty input returns 0.",
            "metadata": {"specification_id": "s1", "function_name": "f"},
        })
        self.assertNotIn("empty_invalid", s1.tags)
        self.assertIn("empty_zero", s1.tags)

        s2 = extract_claim_signature({
            "node_id": "b", "node_type": "REQUIREMENT", "source": "s",
            "content": "Comparison is not case-insensitive and vector has no duplicates.",
            "metadata": {"specification_id": "s1", "function_name": "f"},
        })
        self.assertIn("case_sensitive", s2.tags)
        self.assertNotIn("case_insensitive", s2.tags)
        self.assertIn("duplicates_reject", s2.tags)

        s3 = extract_claim_signature({
            "node_id": "c", "node_type": "TEST_ASSERTION", "source": "s",
            "content": 'fn(std::vector<int>({1, 2})) == 3 && norm("a\\"b") == "ab"',
            "metadata": {"specification_id": "s1", "function_name": "fn"},
        })
        self.assertEqual(len(s3.assertions), 2)

        with (
            mock.patch(
                "verispec.testoracle.run_unit_suite",
                side_effect=[{"status": "FAILED", "case_results": [{"case_id": "c1", "status": "FAIL"}]}],
            ),
            mock.patch("verispec.oracletrust_engine.time.monotonic", side_effect=[0.0, 100.0]),
        ):
            fc = run_fault_contamination_experiment(
                specification={"specification_id": "s1", "function_name": "f", "parameter_types": ["int"], "return_type": "int"},
                buggy_source="int f(int x) { return x; }",
                corrected_source="int f(int x) { return x + 1; }",
                cases=[{"case_id": "c1", "arguments": [1], "expected": 2}],
                independent_contract_reviewed=True,
                timeout_seconds=10,
            )
            self.assertEqual(fc["status"], "TIMEOUT")

    def test_proofcraft_type_checks_and_z3_unknown_fail_closed(self) -> None:
        bad_mix = check_integer_property(
            requirement="mix", property_expression="x and (True + 1)", variable_names=["x", "y"]
        )
        self.assertEqual(bad_mix["status"], "UNSUPPORTED")

        bad_idx = check_integer_property(
            requirement="idx",
            property_expression="x >= 0",
            variable_names=["x", "n"],
            array_bounds={"buf": {"index": "x > 0", "length": "n"}},
            assumptions_validated=True,
        )
        self.assertEqual(bad_idx["status"], "INVALID_SPECIFICATION")

        with mock.patch.object(z3.Solver, "check", return_value=z3.unknown), \
             mock.patch.object(z3.Solver, "reason_unknown", return_value="incomplete"):
            res = check_integer_property(
                requirement="unknown test", property_expression="x + 1 > x", variable_names=["x"]
            )
            self.assertEqual(res["status"], "UNKNOWN")

    def test_inference_clamping_usage_null_and_malformed_sse(self) -> None:
        adapter = LlamaCppAdapter(context_size=512, threads=1, gpu_layers=0, port=18089, max_tokens=256)
        self.assertEqual(adapter.context_size, 512)
        self.assertEqual(adapter.threads, 1)
        self.assertEqual(adapter.gpu_layers, 0)
        self.assertEqual(adapter.port, 18089)
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        adapter.process = fake_proc
        _temp, eff_max, ctx_info, _deadline = adapter._prepare_generation_params(
            "hello", max_tokens=2048, temperature=0.1, timeout_seconds=30
        )
        self.assertEqual(eff_max, 256)
        self.assertIn("estimated_prompt_tokens", ctx_info)

        # Duplicate active request_id must fail cleanly
        with adapter._active_lock:
            adapter._active["dup-id"] = mock.MagicMock()
        try:
            with self.assertRaises(ModelUnavailable):
                adapter._request_json(ctx_info, 10, "dup-id", ctx_info, 0.1)
        finally:
            with adapter._active_lock:
                adapter._active.pop("dup-id", None)

        fake_resp = mock.MagicMock()
        fake_resp.status = 200
        raw_body = json.dumps({
            "choices": [{"message": {"content": "int f() { return 0; }"}, "finish_reason": "stop"}],
            "usage": None,
        }).encode("utf-8")
        fake_resp.read1.side_effect = [raw_body, b""]
        fake_resp.read.side_effect = [raw_body, b""]
        fake_conn = mock.MagicMock()
        fake_conn.getresponse.return_value = fake_resp
        with mock.patch("verispec.inference.http.client.HTTPConnection", return_value=fake_conn):
            out = adapter._request_json(ctx_info, 10, "r-usage-null", ctx_info, 0.1)
            self.assertIsNone(out["prompt_tokens"])
            self.assertEqual(out["text"], "int f() { return 0; }")

        # Malformed JSON inside SSE stream must fail closed
        bad_sse_resp = mock.MagicMock()
        bad_sse_resp.status = 200
        bad_sse_resp.read1.side_effect = [b"data: {broken_json\n", b""]
        bad_sse_resp.read.side_effect = [b"data: {broken_json\n", b""]
        bad_sse_conn = mock.MagicMock()
        bad_sse_conn.getresponse.return_value = bad_sse_resp
        with mock.patch("verispec.inference.http.client.HTTPConnection", return_value=bad_sse_conn):
            with mock.patch.object(adapter, "count_tokens_exact", return_value=2):
                with self.assertRaises(ModelUnavailable):
                    adapter.generate_stream("hello", timeout_seconds=5)

    def test_testoracle_refs_raw_strings_trailing_return_metamorphic_and_boundary_exc(self) -> None:
        spec_mut = {
            "specification_id": "s_ref", "function_name": "inc",
            "parameter_types": ["int&"], "return_type": "int", "output_contract": "x",
        }
        with self.assertRaises(TestOracleError):
            build_unit_harness(spec_mut, [{"case_id": "c1", "arguments": [1], "expected": 2}])

        raw_code = 'int f() { const char* s = R"tag(// still raw\n/*)tag"; return 1\'000\'000; }'
        stripped = _strip_comments_strings_and_macros(raw_code)
        self.assertNotIn("still raw", stripped)
        self.assertIn("return 1'000'000;", stripped)

        decls = _extract_candidate_param_decls(
            "auto clamp_v(int x, const std::string& s) -> int { return x; }",
            "clamp_v",
            2,
        )
        self.assertEqual(decls, ["int x", "const std::string& s"])

        spec_ok = {
            "specification_id": "s_ok", "function_name": "id_val",
            "parameter_types": ["int"], "return_type": "int", "output_contract": "id",
        }
        with self.assertRaises(TestOracleError):
            run_generated_property_suite(
                spec_ok,
                "int id_val(int x) { return x; }",
                [{"name": "x", "min_value": -10, "max_value": 10}],
                "result == result",
                examples=1,
                mode="metamorphic",
                transformed_arguments=[[1]],
            )

        def fake_boundary_run(src_arg: str, driver_arg: str, *, stdin_bytes: bytes = b"", **_kw):
            del src_arg, driver_arg
            call_count = sum(1 for ln in stdin_bytes.decode("utf-8").splitlines() if ln.startswith("CALL "))
            rows = ["EXC 0"] + [f"OK {i} i:0" for i in range(1, call_count)]
            return {"status": "PASS", "stdout": "", "result_stream": "\n".join(rows) + "\n", "result_truncated": False}

        with mock.patch("verispec.testoracle.verify_cpp_isolated_worker", side_effect=fake_boundary_run):
            b_res = run_boundary_suite(spec_ok, "int id_val(int x) { return x; }")
        self.assertEqual(b_res["status"], "PASS")
        self.assertEqual(b_res["exceptions_thrown"], 1)
        self.assertEqual(b_res["exception_indices"], [0])
        self.assertIn("unhandled C++ exception", b_res.get("boundary_note", ""))

    def test_ast_lock_qualifiers_and_strataroute_schema_keys(self) -> None:
        self.assertFalse(_param_type_compatible("int&", "int"))
        self.assertFalse(_param_type_compatible("int&&", "int"))
        self.assertFalse(_param_type_compatible("int*", "int"))
        self.assertTrue(_param_type_compatible("const int&", "int"))

        # Mutable int& does NOT match spec expecting int when indexed semantically
        with mock.patch(
            "verispec.ast_lock.index_translation_unit",
            return_value={
                "status": "PASS",
                "semantic_ast": True,
                "functions": [{
                    "kind": "FunctionDecl", "name": "f", "qualified_name": "f",
                    "qualified_type": "int (int &)",
                    "definition": True,
                    "return_type": "int", "parameter_types": ["int &"],
                    "parameters": [{"type": "int &"}],
                }],
                "methods": [],
                "records": [],
                "namespaces": [],
                "calls": [],
                "references": [],
            },
        ):
            ast_res = validate_generated_against_index(
                "int f(int& x) { return x; }",
                specification={"function_name": "f", "parameter_types": ["int"], "return_type": "int"},
            )
            self.assertEqual(ast_res["status"], "SIGNATURE_MISMATCH")

        with mock.patch(
            "verispec.ast_lock.index_translation_unit",
            return_value={
                "status": "PASS",
                "semantic_ast": True,
                "functions": [{
                    "kind": "FunctionDecl", "name": "f", "qualified_name": "f",
                    "qualified_type": "int (const int &)",
                    "definition": True,
                    "return_type": "int", "parameter_types": ["const int &"],
                    "parameters": [{"type": "const int &"}],
                }],
                "methods": [],
                "records": [],
                "namespaces": [],
                "calls": [],
                "references": [],
            },
        ):
            ast_const_ref = validate_generated_against_index(
                "int f(const int& x) { return x; }",
                specification={"function_name": "f", "parameter_types": ["int"], "return_type": "int"},
            )
            self.assertNotEqual(ast_const_ref["status"], "SIGNATURE_MISMATCH")

        risks = analyze_risk_signals(
            "int calc(int x) { return x; }",
            specification_complete=True,
            ast_summary={
                "semantic_ast": True,
                "functions": [{
                    "name": "calc",
                    "qualified_type": "double (std::vector<int> *, double)",
                    "parameters": [{"type": "std::vector<int>*"}],
                }],
            },
        )
        self.assertTrue(risks["ast_summary_used"])
        self.assertIn("pointer", risks["risks"])
        self.assertIn("array", risks["risks"])

        plan = plan_verification(
            source="int f(int x) { return x; }",
            specification_complete=True,
            time_budget_seconds=120.0,
            available_tools=["compiler", "static", "unit", "boundary"],
            available_memory_bytes=1024,
        )
        self.assertEqual(plan["plan_status"], "PLAN_PARTIAL")

    def test_repograph_methods_namespaces_and_relative_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            f1 = root / "math.cpp"
            f1.write_text(
                "namespace demo {\nstruct Calc {\n    int eval(int x) { return x; }\n};\n}\n",
                encoding="utf-8",
            )
            # Simulate unresolved relative root path AND string root path
            idx_str = index_repository(str(root))
            self.assertEqual(len(idx_str["files"]), 1)
            idx1 = index_repository(root / ".")
            self.assertEqual(len(idx1["files"]), 1)
            ctx = retrieve_relevant_context(idx1, "Calc eval demo")
            self.assertEqual(len(ctx["matches"]), 1)
            f1.write_text(
                "namespace demo2 {\nstruct Calc {\n    int eval2(int x) { return x; }\n};\n}\n",
                encoding="utf-8",
            )
            idx2 = index_repository(root)
            changes = detect_changed_symbols(idx1, idx2)
            self.assertTrue("eval" in changes["changed_symbols"] or "eval2" in changes["changed_symbols"])
            imp = analyze_impact(idx2, ["eval2"])
            self.assertIn("math.cpp", imp["impacted_files"])
            # Also confirm namespaces field triggers analyze_impact
            idx2["files"][0]["namespaces"] = ["demo2"]
            imp_ns = analyze_impact(idx2, ["demo2"])
            self.assertIn("math.cpp", imp_ns["impacted_files"])

    def test_minimizer_float_convergence_repair_comment_and_job_pipeline_edges(self) -> None:
        red = minimize_test_case(
            {"case_id": "f1", "arguments": [-0.5], "expected": 0.0},
            lambda c: "failure" if c["arguments"][0] <= 0.0 else None,
            recompute_expected=lambda args: args[0] + 1.0,
        )
        self.assertEqual(red["reduced_case"]["arguments"], [0.0])
        self.assertEqual(red["reduced_case"]["expected"], 1.0)
        self.assertEqual(red["oracle_mode"], "dynamic_recomputed_expected")

        rep = bounded_repair(
            specification={"function_name": "f", "content_hash": "a" * 64},
            source="// demo mentioning fork safely in comment\nint f(int x) { return x; }",
            max_attempts=1,
            test_candidate=lambda src: (
                {"status": "PASS", "exit_code": 0}
                if "x + 1" in src
                else {"status": "FAILED", "exit_code": 1}
            ),
            generate_candidate=lambda prompt, failure, attempt: {
                "source_code": "// another fork comment\nint f(int x) { return x + 1; }"
            },
        )
        self.assertEqual(rep["status"], "REPAIRED")

        # execute_plan=False with formal_property must not hit UnboundLocalError
        with tempfile.TemporaryDirectory() as j_tmp:
            app = create_app(Path(j_tmp) / "z3_noplan.sqlite3")
            with TestClient(app) as client:
                s_res = client.post("/api/v1/specifications", json={
                    "title": "inc", "description": "inc", "function_name": "inc",
                    "interface": "int inc(int x)", "parameter_types": ["int"],
                    "return_type": "int", "output_contract": "returns x + 1",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{s_res['specification_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Approved specification for execute_plan=False z3 test",
                })
                gen_payload = json.dumps({
                    "specification": {
                        "title": "inc", "description": "inc", "function_name": "inc",
                        "interface": "int inc(int x)", "parameter_types": ["int"],
                        "return_type": "int", "output_contract": "returns x + 1",
                    },
                    "source_code": "int inc(int x) { return x + 1; }",
                    "assumptions": [],
                    "explanation": "ok",
                })
                with (
                    mock.patch.object(app.state.model, "status", return_value={"available": True, "runtime": "mock", "context_size": 4096}),
                    mock.patch.object(app.state.model, "generate", return_value={
                        "text": gen_payload, "prompt_tokens": 10, "generated_tokens": 20, "elapsed_seconds": 0.1,
                    }),
                    mock.patch("verispec.api.verify_cpp", return_value={"status": "PASS", "exit_code": 0}),
                    mock.patch("verispec.api.run_cpp_static_analysis", return_value={"status": "STATIC_PASS", "warnings": []}),
                    mock.patch("verispec.api.validate_generated_against_index", return_value={
                        "status": "PASS", "semantic_ast": False, "signature_mismatches": [], "reason": "ok",
                    }),
                ):
                    j = client.post("/api/v1/jobs", json={
                        "request": "implement inc",
                        "specification_id": s_res["specification_id"],
                        "execute_plan": False,
                        "run_repair": False,
                        "formal_property": {
                            "requirement": "Bounded successor",
                            "property_expression": "x + 1 > x",
                            "variable_names": ["x"],
                        },
                    })
                    self.assertEqual(j.status_code, 202, j.text)
                    done = client.get(f"/api/v1/jobs/{j.json()['job_id']}").json()
                    for _ in range(40):
                        if done.get("state") in {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}:
                            break
                        done = client.get(f"/api/v1/jobs/{j.json()['job_id']}").json()
                    self.assertEqual(done.get("state"), "COMPLETED", done)
                    self.assertIn("z3", done["result"]["receipt"]["required_checks"])
                    self.assertEqual(len(done["result"]["receipt"]["formal_properties_checked"]), 1)

        # Comment drift normalization preserves behavior while altered expression triggers drift
        base_spec = {
            "function_name": "inc", "return_type": "int",
            "parameter_types": ["int"], "output_contract": "x + 1",
            "preconditions": ["/* check */ x >= 0"], "postconditions": ["result > x"],
        }
        same_spec = {**base_spec, "preconditions": ["x >= 0 // trailing comment"]}
        self.assertFalse(detect_contract_drift(base_spec, same_spec))
        diff_spec = {**base_spec, "preconditions": ["x >= 10"]}
        self.assertTrue(detect_contract_drift(base_spec, diff_spec))

    def test_schema_metadata_bounds_receipt_nan_guard_gguf_and_report_outdir(self) -> None:
        with self.assertRaises(ValidationError):
            EvidenceCreate(
                node_type="REQUIREMENT",
                content="too deep",
                source="user",
                metadata={"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}},
            )
        with self.assertRaises(ValidationError):
            EvidenceCreate(
                node_type="REQUIREMENT",
                content="nan meta",
                source="user",
                metadata={"score": float("nan")},
            )

        receipt = build_proof_receipt(
            job_id="t1",
            request_id="r1",
            status="PARTIALLY_VERIFIED",
            scope="s",
            specification_hash="0" * 64,
            model_status={"model": "m"},
            generation_metrics={"prompt_tokens": 1, "generated_tokens": 1, "elapsed_seconds": float("nan")},
            compile_and_run={"status": "PASS", "exit_code": 0},
        )
        finalized = finalize_receipt_digest(receipt)
        self.assertIsNone(finalized["inference_latency_seconds"])
        self.assertTrue(verify_receipt_digest(finalized))

        with tempfile.TemporaryDirectory() as tmp:
            nested_gguf = Path(tmp) / "nested.gguf"
            # Build GGUF v3 with 1 KV containing nested array depth > _MAX_ARRAY_DEPTH (8)
            k = b"deep.arr"
            payload = bytearray(GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1))
            payload += struct.pack("<Q", len(k)) + k
            payload += struct.pack("<I", 9)  # KV value type = ARRAY
            for _ in range(9):
                payload += struct.pack("<IQ", 9, 1)  # array of array (length 1)
            payload += struct.pack("<IQ", 4, 0)  # inner empty uint32 array
            nested_gguf.write_bytes(bytes(payload))
            g_res = inspect_gguf_file(nested_gguf)
            self.assertFalse(g_res["compatible"])
            self.assertIn("nested array depth", g_res["reason"])

            out_dir = Path(tmp) / "isolated_reports"
            out_dir.mkdir(parents=True, exist_ok=True)
            rep_file = Path(tmp) / "rep.json"
            sample_rep = {
                "configurations": [{"configuration": f"cfg_{k}", "post_repair_correctness": 0.8} for k in range(8)],
                "oracletrust_evaluation": {"baselines": [{"baseline": "oracletrust_complete", "exact_accuracy": 0.9, "exact_matches": 45, "scenario_count": 50}]},
                "strataroute_evaluation": {"strategies": [{"strategy": "strataroute_adaptive", "detection_rate": 1.0, "defects_detected": 6, "total_cases": 6, "actual_wall_seconds": 10.0}]},
            }
            rep_file.write_text(json.dumps(sample_rep), encoding="utf-8")
            generated_svgs = regenerate_veribench_svgs(report_path=rep_file, output_dirs=[out_dir])
            self.assertEqual(len(generated_svgs["written_svgs"]), 4)
            self.assertTrue(all(str(Path(p)).startswith(str(out_dir)) for p in generated_svgs["written_svgs"]))
            exported = export_benchmarks_directory(base_dir=Path(tmp) / "bench_isolated")
            self.assertEqual(exported["total_tasks"], 40)

    def test_windows_compiler_probing_rejects_broken_drivers(self) -> None:
        from verispec import ast_lock, sandbox

        with tempfile.TemporaryDirectory() as tmp:
            fake_clang = Path(tmp) / "clang++.exe"
            fake_gpp = Path(tmp) / "g++.exe"
            fake_clang.write_bytes(b"")
            fake_gpp.write_bytes(b"")
            sandbox._WIN_COMPILER_PROBE_CACHE.clear()
            ast_lock._WIN_CLANGXX_PROBE_CACHE.clear()
            with (
                mock.patch("verispec.sandbox.os.name", "nt"),
                mock.patch("verispec.sandbox.shutil.which", side_effect=[str(fake_clang), str(fake_gpp), None]),
                mock.patch("verispec.sandbox._probe_windows_compiler_ok", side_effect=[False, True]),
                mock.patch.dict(os.environ, {"VERISPEC_CPP_COMPILER": ""}, clear=False),
            ):
                self.assertEqual(sandbox.find_cpp_compiler(), str(fake_gpp))
            sandbox._WIN_COMPILER_PROBE_CACHE.clear()
            with (
                mock.patch("verispec.sandbox.os.name", "nt"),
                mock.patch("verispec.sandbox.shutil.which", side_effect=[str(fake_clang), None, None]),
                mock.patch("verispec.sandbox._probe_windows_compiler_ok", return_value=False),
                mock.patch.dict(os.environ, {"VERISPEC_CPP_COMPILER": ""}, clear=False),
            ):
                self.assertIsNone(sandbox.find_cpp_compiler())

            # find_clangxx also rejects unconfigured broken Windows clang++ when probe fails
            with (
                mock.patch("verispec.ast_lock.os.name", "nt"),
                mock.patch("verispec.ast_lock.shutil.which", return_value=str(fake_clang)),
                mock.patch("verispec.ast_lock._probe_windows_clangxx_ok", return_value=False),
                mock.patch.dict(os.environ, {"VERISPEC_CLANGXX": ""}, clear=False),
            ):
                self.assertIsNone(ast_lock.find_clangxx())

    def test_minimizer_avoids_zero_minus_one_oscillation_and_marks_budget_exhausted(self) -> None:
        from verispec.minimizer import minimize_test_case

        seen_args: list[int] = []

        def probe_nonzero_fails(case: dict[str, Any]) -> str | None:
            v = int(case["arguments"][0])
            seen_args.append(v)
            return "wrong_value" if v != 0 else None

        res = minimize_test_case(
            {"case_id": "osc", "arguments": [5], "expected": 0},
            probe_nonzero_fails,
            attempt_budget=40,
        )
        self.assertFalse(res["budget_exhausted"])
        self.assertEqual(res["status"], "REDUCED")
        self.assertEqual(res["reduced_case"]["arguments"], [1])
        self.assertLess(len(seen_args), 15)

        ex_res = minimize_test_case(
            {"case_id": "longvec", "arguments": [list(range(16))], "expected": 0},
            lambda _c: "wrong_value",
            attempt_budget=2,
        )
        self.assertTrue(ex_res["budget_exhausted"])
        self.assertEqual(ex_res["status"], "BUDGET_EXHAUSTED")
        self.assertIn("without minimality guarantee", ex_res["minimality"])

    def test_gguf_inference_ready_and_speculative_tokenizer_check(self) -> None:
        from verispec.gguf_meta import GGUF_MAGIC, inspect_gguf_file
        from verispec.inference import LlamaCppAdapter, ModelUnavailable

        def _pack_kv_str(k: str, v: str) -> bytes:
            kb, vb = k.encode("utf-8"), v.encode("utf-8")
            return (
                struct.pack("<Q", len(kb)) + kb
                + struct.pack("<I", 8)
                + struct.pack("<Q", len(vb)) + vb
            )

        def _pack_kv_u32(k: str, v: int) -> bytes:
            kb = k.encode("utf-8")
            return struct.pack("<Q", len(kb)) + kb + struct.pack("<II", 4, v)

        with tempfile.TemporaryDirectory() as tmp:
            g_incomplete = Path(tmp) / "no_tok.gguf"
            g_incomplete.write_bytes(GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1) + _pack_kv_str("general.name", "demo"))
            info_inc = inspect_gguf_file(g_incomplete)
            self.assertTrue(info_inc["compatible"])
            self.assertTrue(info_inc["format_valid"])
            self.assertFalse(info_inc["metadata_complete"])
            self.assertFalse(info_inc["inference_ready"])

            def _pack_kv_f32(k: str, v: float) -> bytes:
                kb = k.encode("utf-8")
                return struct.pack("<Q", len(kb)) + kb + struct.pack("<If", 6, v)

            g_ready = Path(tmp) / "ready.gguf"
            tname = b"blk.0.weight"
            ready_hdr = (
                GGUF_MAGIC
                + struct.pack("<IQQ", 3, 1, 9)
                + _pack_kv_str("general.name", "demo")
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_kv_u32("qwen2.context_length", 8192)
                + _pack_kv_u32("qwen2.embedding_length", 3584)
                + _pack_kv_u32("qwen2.block_count", 28)
                + _pack_kv_u32("qwen2.feed_forward_length", 18944)
                + _pack_kv_u32("qwen2.attention.head_count", 28)
                + _pack_kv_f32("qwen2.attention.layer_norm_rms_epsilon", 1e-6)
                + struct.pack("<Q", len(tname)) + tname
                + struct.pack("<IQ", 1, 1)
                + struct.pack("<IQ", 0, 0)
            )
            pad_len = (-len(ready_hdr)) % 32
            g_ready.write_bytes(ready_hdr + (b"\x00" * pad_len) + struct.pack("<f", 0.5))
            info_ready = inspect_gguf_file(g_ready)
            self.assertTrue(info_ready["metadata_complete"])
            self.assertTrue(info_ready["tensor_table_valid"])
            self.assertTrue(info_ready["inference_ready"])

            srv = Path(tmp) / ("llama-server.exe" if os.name == "nt" else "llama-server")
            srv.write_bytes(b"stub")
            adapter = LlamaCppAdapter(
                model_path=str(g_ready),
                server_path=str(srv),
                draft_model_path=str(g_incomplete),
                speculative_enabled=True,
                log_dir=tmp,
            )
            with self.assertRaises(ModelUnavailable):
                adapter.load_model()

    def test_inference_sse_delta_validation_and_token_validation(self) -> None:
        import time as _time
        from types import SimpleNamespace

        from verispec.inference import LlamaCppAdapter, ModelUnavailable

        self.assertIsNone(LlamaCppAdapter._validated_token_count(True))
        self.assertIsNone(LlamaCppAdapter._validated_token_count(-3))
        self.assertEqual(LlamaCppAdapter._validated_token_count(12), 12)

        with tempfile.TemporaryDirectory() as tmp:
            adapter = LlamaCppAdapter(model_path=str(Path(tmp) / "m.gguf"), server_path=str(Path(tmp) / "s"), log_dir=tmp)
            adapter.process = SimpleNamespace(poll=lambda: None)

            def _run_sse(raw_bytes: bytes) -> dict[str, Any]:
                class _FakeResp:
                    status = 200

                    def __init__(self) -> None:
                        self._data = raw_bytes

                    def read(self, _n: int = -1) -> bytes:
                        out, self._data = self._data, b""
                        return out

                    def close(self) -> None:
                        pass

                class _FakeConn:
                    def connect(self) -> None:
                        pass

                    def request(self, *_a, **_kw) -> None:
                        pass

                    def getresponse(self) -> _FakeResp:
                        return _FakeResp()

                    def close(self) -> None:
                        pass

                with (
                    mock.patch.object(adapter, "get_health", return_value={"status": "ok"}),
                    mock.patch.object(
                        adapter,
                        "estimate_context_usage",
                        return_value={
                            "estimated_prompt_tokens": 5,
                            "fits_configured_context": True,
                            "available_generation_tokens": 512,
                            "context_length": 2048,
                        },
                    ),
                    mock.patch("verispec.inference.http.client.HTTPConnection", return_value=_FakeConn()),
                ):
                    return adapter.generate_stream("hello", request_id="sse-test", timeout_seconds=5)

            for bad_payload, expected_msg in (
                (b'data: {"choices": [{"delta": "not-a-dict"}]}\n\ndata: [DONE]\n\n', "Malformed SSE delta"),
                (b'data: {"choices": [{"delta": []}]}\n\ndata: [DONE]\n\n', "Malformed SSE delta"),
                (b'data: {"choices": [{"delta": {"content": 123}}]}\n\ndata: [DONE]\n\n', "Malformed SSE content"),
                (b'data: {"choices": [{"delta": {"content": {}}}]}\n\ndata: [DONE]\n\n', "Malformed SSE content"),
            ):
                with self.assertRaises(ModelUnavailable) as ctx:
                    _run_sse(bad_payload)
                self.assertIn(expected_msg, str(ctx.exception))

            ok_res = _run_sse(
                b'data: {"choices": [{"delta": {"role": "assistant"}}]}\n\n'
                b'data: {"choices": [{"delta": {"content": "ok"}}]}\n\n'
                b'data: {"choices": [{"delta": {}, "finish_reason": "stop"}], "usage": {"completion_tokens": "5", "prompt_tokens": true}}\n\n'
                b'data: [DONE]\n\n'
            )
            self.assertEqual(ok_res["text"], "ok")
            self.assertIsNone(ok_res["generated_tokens"])
            self.assertIsNone(ok_res["prompt_tokens"])
            self.assertIsNone(ok_res["tokens_per_second"])

            # Tokenizer preflight consumes the entire budget -> fail before HTTP request starts
            def _slow_tok(_prompt: str, *, timeout_seconds: float | None = None) -> int | None:
                del timeout_seconds
                _time.sleep(0.08)
                return 4

            with (
                mock.patch.object(adapter, "count_tokens_exact", side_effect=_slow_tok),
                mock.patch("verispec.inference.http.client.HTTPConnection", side_effect=AssertionError("should not connect")),
            ):
                with self.assertRaises(ModelUnavailable) as p_ctx:
                    adapter.generate("hello", timeout_seconds=0.05)
                self.assertIn("deadline", str(p_ctx.exception).lower())

    def test_ast_lock_filtered_fallback_and_output_size_guards(self) -> None:
        from verispec import ast_lock

        with tempfile.TemporaryDirectory() as tmp:
            rc, _out_p, _err_p, tdir, oversized, timed_out, _note = ast_lock._run_bounded_ast_process(
                [sys.executable, "-c", "print('x' * 256)"],
                cwd=Path(tmp),
                timeout_seconds=5,
                max_stdout_bytes=64,
            )
            try:
                self.assertTrue(oversized)
                self.assertFalse(timed_out)
                self.assertNotEqual(rc, None)
            finally:
                tdir.cleanup()

            src_file = Path(tmp) / "sample.cpp"
            src_file.write_text("int my_fn(int x) { return x; }\n", encoding="utf-8")
            bad_out = Path(tmp) / "filtered_bad.json"
            bad_out.write_text("{malformed json", encoding="utf-8")
            empty_err = Path(tmp) / "empty.err"
            empty_err.write_text("", encoding="utf-8")

            def _fake_oversize_popen(cmd, stdout=None, **_kw):
                del cmd
                if stdout is not None:
                    stdout.write(b" " * 1_000_050)
                    stdout.flush()

                class _P:
                    pid = 99999
                    returncode = 0

                    def poll(self):
                        return 0

                    def wait(self, timeout=None):
                        del timeout
                        return 0

                return _P()

            with (
                mock.patch("verispec.ast_lock._bwrap_ast_available", return_value="/usr/bin/bwrap"),
                mock.patch("verispec.ast_lock.find_libtooling_binary", return_value=None),
                mock.patch("verispec.ast_lock.find_clangxx", return_value="clang++"),
                mock.patch("verispec.ast_lock.subprocess.Popen", side_effect=_fake_oversize_popen),
                mock.patch(
                    "verispec.ast_lock._run_bounded_ast_process",
                    return_value=(0, bad_out, empty_err, tempfile.TemporaryDirectory(), False, False, None),
                ),
            ):
                ast_res = ast_lock.index_translation_unit(src_file, max_ast_bytes=1_000_000)
            self.assertEqual(ast_res["status"], "INVALID_AST_OUTPUT")
            self.assertTrue(ast_res["partial_ast"])

    def test_repograph_macro_keyed_header_cache_and_oracletrust_negations(self) -> None:
        from verispec.oracletrust_engine import detect_claim_contradictions
        from verispec.repograph import _dependency_signature

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "a_only.hpp").write_text("constexpr int A_VAL = 1;\n", encoding="utf-8")
            (repo / "b_only.hpp").write_text("constexpr int B_VAL = 2;\n", encoding="utf-8")
            (repo / "config.hpp").write_text(
                '#ifdef USE_B\n#include "b_only.hpp"\n#else\n#include "a_only.hpp"\n#endif\n',
                encoding="utf-8",
            )
            src_a = repo / "a.cpp"
            src_b = repo / "b.cpp"
            src_a.write_text('#include "config.hpp"\nint fa() { return 1; }\n', encoding="utf-8")
            src_b.write_text('#include "config.hpp"\nint fb() { return 2; }\n', encoding="utf-8")

            repo_dep_state: dict[str, Any] = {}
            sig_a, deps_a, comp_a = _dependency_signature(
                repo, src_a, ["config.hpp"], ["-DUSE_A=1", "-UUSE_B"], "clang-test", repo_dep_state=repo_dep_state
            )
            sig_b, deps_b, comp_b = _dependency_signature(
                repo, src_b, ["config.hpp"], ["-DUSE_B=1", "-UUSE_A"], "clang-test", repo_dep_state=repo_dep_state
            )
            self.assertTrue(comp_a and comp_b)
            self.assertIn("a_only.hpp", deps_a)
            self.assertNotIn("b_only.hpp", deps_a)
            self.assertIn("b_only.hpp", deps_b)
            self.assertNotIn("a_only.hpp", deps_b)
            self.assertNotEqual(sig_a, sig_b)

        c1 = detect_claim_contradictions([
            {
                "node_id": "n1",
                "node_type": "CONTRACT",
                "validation_state": "VALIDATED",
                "content": "Return sorted vector without duplicates for f",
                "metadata": {"specification_id": "s1", "function_name": "f"},
            },
            {
                "node_id": "n2",
                "node_type": "REQUIREMENT",
                "validation_state": "UNREVIEWED",
                "content": "Keep duplicate entries in f",
                "metadata": {"specification_id": "s1", "function_name": "f"},
            },
        ])
        self.assertGreaterEqual(len(c1), 1)

        c2 = detect_claim_contradictions([
            {
                "node_id": "n3",
                "node_type": "CONTRACT",
                "validation_state": "VALIDATED",
                "content": "Negative inputs are disallowed in f; must not throw on 0",
                "metadata": {"specification_id": "s2", "function_name": "f"},
            },
            {
                "node_id": "n4",
                "node_type": "REQUIREMENT",
                "validation_state": "UNREVIEWED",
                "content": "f returns not only non-negative numbers but allows -1 and throws std::invalid_argument on 0",
                "metadata": {"specification_id": "s2", "function_name": "f"},
            },
        ])
        self.assertGreaterEqual(len(c2), 1)

    def test_expressions_testoracle_abi_cap_and_isolated_oracle_checks(self) -> None:
        from verispec.expressions import ExpressionError, eval_restricted_expression, parse_restricted_expression
        from verispec.job_pipeline import detect_contract_drift
        from verispec.testoracle import TestOracleError, _int_limits_for_abi, _literal, run_unit_suite

        with self.assertRaises(ExpressionError):
            parse_restricted_expression("True + 1", set())
        with self.assertRaises(ExpressionError):
            parse_restricted_expression("True < 2", set())
        self.assertTrue(eval_restricted_expression("result == arg0 + arg1 * 2", {"arg0": 3, "arg1": 4, "result": 11}))

        with mock.patch("platform.system", return_value="Windows"):
            win_limits = _int_limits_for_abi("host")
        with mock.patch("platform.system", return_value="Linux"):
            lin_limits = _int_limits_for_abi("host")
        self.assertEqual(win_limits["long"][1], 2**31 - 1)
        self.assertEqual(lin_limits["long"][1], 2**63 - 1)
        with self.assertRaises(TestOracleError):
            _int_limits_for_abi("unknown_abi")
        with self.assertRaises(TestOracleError):
            _literal([0] * 5000, "std::vector<int>")

        spec = {"function_name": "add_one", "parameter_types": ["int"], "return_type": "int"}
        cases = [{"case_id": "c1", "arguments": [1], "expected": 2}, {"case_id": "c2", "arguments": [2], "expected": 3}]
        with mock.patch(
            "verispec.testoracle.verify_cpp_isolated_worker",
            return_value={"status": "PASS", "stdout": "VSPEC_FORGED_PASS\n", "result_stream": "OK 0 i:2\n"},
        ):
            unit_partial = run_unit_suite(spec, "int add_one(int x) { return x + 1; }", cases)
        self.assertEqual(unit_partial["status"], "FAILED_RUNTIME")

        with mock.patch(
            "verispec.testoracle.verify_cpp_isolated_worker",
            return_value={"status": "PASS", "stdout": "", "result_stream": "OK 0 i:2\nOK 0 i:2\n"},
        ):
            unit_dup = run_unit_suite(spec, "int add_one(int x) { return x + 1; }", cases)
        self.assertEqual(unit_dup["status"], "FAILED_RUNTIME")

        approved = {
            "function_name": "f",
            "return_type": "int",
            "parameter_types": ["int"],
            "input_domain": "0 <= x <= 1'000",
            "output_contract": "ExactToken",
        }
        self.assertEqual(detect_contract_drift(approved, {**approved}), [])
        self.assertTrue(detect_contract_drift(approved, {**approved, "output_contract": "exacttoken"}))

    def test_api_body_limit_contradicts_symmetry_fault_spec_id_and_prlimit_hardware(self) -> None:
        from verispec.hardware import detect_hardware_capabilities

        with mock.patch("verispec.hardware.shutil.which", side_effect=lambda name: None if name == "prlimit" else f"/usr/bin/{name}"):
            hw = detect_hardware_capabilities()
        self.assertFalse(hw["capabilities"]["sandbox_execution_ready"])

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "api_guards.sqlite3")
            with TestClient(app) as client:
                oversize = client.post(
                    "/api/v1/specifications",
                    content=b"x" * (2 * 1024 * 1024 + 32),
                    headers={"Content-Type": "application/json"},
                )
                self.assertEqual(oversize.status_code, 413)

                s1 = client.post("/api/v1/specifications", json={
                    "title": "clamp_s", "description": "clamp", "function_name": "clamp_s",
                    "parameter_types": ["int"], "return_type": "int", "output_contract": "x < 0 ? 0 : x",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{s1['specification_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Approved clamp_s specification",
                })
                c_ev = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "CONTRACT", "content": "clamp_s(-1) == 0",
                    "source": "review", "origin": "human_review",
                    "metadata": {"specification_id": s1["specification_id"], "function_name": "clamp_s"},
                }).json()
                client.post(f"/api/v1/oracletrust/evidence/{c_ev['node_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Approved contract evidence",
                })
                other_ev = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "REQUIREMENT", "content": "clamp_s(-1) == -1",
                    "source": "doc", "origin": "llm_generated",
                    "metadata": {"specification_id": s1["specification_id"], "function_name": "clamp_s"},
                }).json()
                rel = client.post("/api/v1/oracletrust/relationships", json={
                    "source_node": other_ev["node_id"],
                    "target_node": c_ev["node_id"],
                    "relationship_type": "CONTRADICTS",
                    "justification": "Conflicting expectation on negative inputs.",
                }).json()
                client.post(f"/api/v1/oracletrust/relationships/{rel['relationship_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Confirmed reverse-direction contradiction",
                })

                missing_spec = client.post("/api/v1/oracletrust/fault-contamination", json={
                    "buggy_compile": True,
                    "corrected_compile": True,
                    "test_on_buggy": "PASS",
                    "test_on_corrected": "FAIL",
                    "exercises_relevant_behavior": True,
                    "independent_contract_node_id": c_ev["node_id"],
                })
                self.assertEqual(missing_spec.status_code, 422)

                sym_blocked = client.post("/api/v1/oracletrust/fault-contamination", json={
                    "specification_id": s1["specification_id"],
                    "buggy_compile": True,
                    "corrected_compile": True,
                    "test_on_buggy": "PASS",
                    "test_on_corrected": "FAIL",
                    "exercises_relevant_behavior": True,
                    "independent_contract_node_id": c_ev["node_id"],
                })
                self.assertEqual(sym_blocked.status_code, 200, sym_blocked.text)
                self.assertEqual(sym_blocked.json()["classification"], "SUSPECTED_FAULT_ENFORCING")


if __name__ == "__main__":
    unittest.main()
