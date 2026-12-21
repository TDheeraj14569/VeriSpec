from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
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
                    self.assertTrue(reviewed.json()["authenticated_identity"])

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
        _temp, eff_max, ctx_info = adapter._prepare_generation_params(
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

        def fake_boundary_run(src_arg: str, harness_arg: str, **_kw):
            del src_arg
            import re as _re
            m = _re.search(r"BOUNDARY_COMPLETE_([0-9a-f]+)", harness_arg)
            tok = m.group(1) if m else "missing"
            return {"status": "PASS", "stdout": f"BOUNDARY_EXC_{tok}_0\nBOUNDARY_COMPLETE_{tok}\n"}

        with mock.patch("verispec.testoracle.verify_cpp_translation_units", side_effect=fake_boundary_run):
            b_res = run_boundary_suite(spec_ok, "int id_val(int x) { return x; }")
        self.assertEqual(b_res["status"], "PASS")
        self.assertEqual(b_res["exceptions_thrown"], 1)
        self.assertEqual(b_res["exception_indices"], [0])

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


if __name__ == "__main__":
    unittest.main()
