"""Targeted regression tests covering deep engine, inference, sandbox, DB, pipeline, receipt, RepoGraph, OracleTrust, and packaging fixes."""
from __future__ import annotations

import contextlib
import hashlib
import http.server
import json
import os
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("VERISPEC_TESTING", "1")

from fastapi.testclient import TestClient
from pydantic import ValidationError

from verispec.api import create_app
from verispec.expressions import ExpressionError, to_cpp_expression
from verispec.gguf_meta import GGUF_MAGIC, inspect_gguf_file
from verispec.inference import GenerationCancelled, LlamaCppAdapter, ModelUnavailable
from verispec.job_pipeline import detect_contract_drift, evaluate_job_acceptance, execute_verification_pipeline
from verispec.oracletrust_engine import extract_claim_signature, run_fault_contamination_experiment
from verispec.proofcraft import check_integer_property
from verispec.receipt import build_proof_receipt, finalize_receipt_digest
from verispec.repograph import _scan_cpp_lexical, index_repository
from verispec.sandbox import _preflight_sandbox, bind_job_execution_controls, terminate_job_processes
from verispec.schemas import FuzzSuiteRequest, ProofCraftRequest, UnitTestCase
from verispec.testoracle import (
    TestOracleError,
    _literal,
    _string_literal,
    build_property_harness,
    build_unit_harness,
    generate_integer_examples,
    generate_mutations,
    generate_standard_boundary_inputs,
    run_generated_property_suite,
    run_mutation_suite,
    run_rapidcheck_suite,
)


class AuditDeepEngineRegressionTests(unittest.TestCase):
    def test_expressions_supports_int64_min_negation_only(self):
        expr = to_cpp_expression("-9223372036854775808 <= x and x <= 9223372036854775807", {"x"})
        self.assertIn("(-9223372036854775807LL - 1LL)", expr)
        with self.assertRaises(ExpressionError):
            to_cpp_expression("x <= 9223372036854775808", {"x"})

    def test_string_literal_preserves_embedded_nuls_and_utf8_byte_length(self):
        samples = [
            ("a\x00b", 3),
            ("\x00lead", 5),
            ("trail\x00", 6),
            ("a\x00b\x00c", 5),
            ("é\x00π", len("é\x00π".encode())),
        ]
        for text, expected_len in samples:
            lit = _string_literal(text)
            self.assertIn(f", {expected_len}ULL)", lit)
            self.assertIn("\\000", lit)
        spec = {
            "function_name": "echo_str",
            "parameter_types": ["std::string"],
            "return_type": "std::string",
        }
        harness, _ = build_unit_harness(
            spec,
            [{"case_id": "nul", "arguments": ["a\x00b"], "expected": "a\x00b"}],
        )
        self.assertIn("3ULL", harness)

    def test_float_limits_tolerances_and_vector_float_harness(self):
        with self.assertRaises(ValidationError):
            UnitTestCase(case_id="nan_tol", arguments=[1.0], expected=1.0, atol=float("nan"))
        with self.assertRaises(TestOracleError):
            _literal(4e38, "float")
        self.assertEqual(_literal(-9223372036854775808, "long long"), "(-9223372036854775807LL - 1LL)")
        spec = {
            "function_name": "scale_vec",
            "parameter_types": ["std::vector<float>"],
            "return_type": "std::vector<float>",
        }
        harness, _ = build_unit_harness(
            spec,
            [{"case_id": "vf", "arguments": [[1.0, -2.5]], "expected": [1.0, -2.5], "atol": 1e-4, "rtol": 1e-3}],
        )
        self.assertIn("std::fabs(a - e)", harness)
        self.assertIn("std::vector<float>", harness)

    def test_vector_boundary_generation_and_hypothesis_width_validation(self):
        for ptype in ("std::vector<bool>", "std::vector<std::string>", "std::vector<unsigned int>", "std::vector<double>"):
            spec = {"function_name": "f_test", "parameter_types": [ptype], "return_type": "int"}
            vectors = generate_standard_boundary_inputs(spec)
            self.assertGreater(len(vectors), 0)
            for args in vectors:
                _literal(args[0], ptype)

        with self.assertRaises(TestOracleError):
            generate_integer_examples([{"minimum": 0, "maximum": 2**31}], examples=5, seed=1, parameter_types=["int"])
        ok_u64 = generate_integer_examples(
            [{"minimum": 2**63, "maximum": 2**64 - 1}], examples=5, seed=1, parameter_types=["std::uint64_t"]
        )
        self.assertEqual(len(ok_u64), 5)

    def test_property_and_rapidcheck_reject_missing_stdout_markers_as_inconclusive(self):
        spec = {"function_name": "id_fn", "parameter_types": ["int"], "return_type": "int"}
        src = "int id_fn(int x) { return x; }"
        prop_harness, nonce = build_property_harness(spec, [(1,)], "arg0 == result")
        self.assertIn("vs_arg0_0", prop_harness)
        self.assertIn(nonce, prop_harness)

        fake_pass = {"status": "PASS", "stdout": "", "stderr": "", "result_stream": "", "elapsed_seconds": 0.01}
        with mock.patch("verispec.testoracle.verify_cpp_isolated_worker", return_value=fake_pass):
            prop_res = run_generated_property_suite(
                spec, src, [{"minimum": 0, "maximum": 10}], "result == arg0", examples=5
            )
        self.assertEqual(prop_res["status"], "INCONCLUSIVE")

        with mock.patch("verispec.testoracle.verify_cpp_rapidcheck", return_value=fake_pass):
            rc_res = run_rapidcheck_suite(
                spec, src, "result == arg0", justification="Linked to spec contract identity rule.", max_success=10
            )
        self.assertEqual(rc_res["status"], "INCONCLUSIVE")

    def test_mutation_lexer_and_timeout_kills_mutants(self):
        source = (
            "#include <vector>\n"
            "int mask_val(int* ptr, int x) {\n"
            "  int hexv = 0x10; int binv = 0b10; int sh = x << 1;\n"
            "  if (x > 0) return (hexv + binv + sh) / 2;\n"
            "  return 0;\n"
            "}\n"
        )
        mutants = generate_mutations(source, limit=30)
        self.assertTrue(len(mutants) > 0)
        body_open = source.index("{")
        self.assertTrue(all(m.start > body_open for m in mutants))
        self.assertTrue(any(m.operator in {"arithmetic", "relational"} for m in mutants))
        self.assertFalse(any(m.original == "*" and "ptr" in source[max(0, m.start - 5):m.end + 5] for m in mutants))

        spec = {"function_name": "add_one", "parameter_types": ["int"], "return_type": "int"}
        cases = [{"case_id": "c1", "arguments": [1], "expected": 2}]
        with mock.patch(
            "verispec.testoracle.run_unit_suite",
            side_effect=[
                {"status": "PASS", "stdout": "ok"},
                {"status": "TIMEOUT", "reason": "mutant hung", "execution": {"timed_out_stage": "runtime"}},
            ]
            + [{"status": "FAILED", "stdout": "fail"}] * 20,
        ):
            mut_res = run_mutation_suite(spec, "int add_one(int x) { return x + 1; }", cases, limit=2)
        self.assertGreaterEqual(mut_res["killed"], 1)
        self.assertEqual(mut_res["status"], "COMPLETED")

    def test_gguf_rejects_truncated_arrays(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Scalar array claiming 100 UINT32 elements (400 bytes) in a tiny file
            p1 = Path(tmp) / "trunc_scalar.gguf"
            key = b"a.b"
            payload1 = (
                GGUF_MAGIC
                + struct.pack("<IQQ", 3, 0, 1)
                + struct.pack("<Q", len(key)) + key
                + struct.pack("<IIQ", 9, 4, 100)  # ARRAY of UINT32, len=100, payload missing
            )
            p1.write_bytes(payload1)
            r1 = inspect_gguf_file(p1)
            self.assertFalse(r1["compatible"])

            # 2) String array claiming 5 strings, truncated after first
            p2 = Path(tmp) / "trunc_str.gguf"
            payload2 = (
                GGUF_MAGIC
                + struct.pack("<IQQ", 3, 0, 1)
                + struct.pack("<Q", len(key)) + key
                + struct.pack("<IIQ", 9, 8, 5)
                + struct.pack("<Q", 2) + b"hi"
            )
            p2.write_bytes(payload2)
            r2 = inspect_gguf_file(p2)
            self.assertFalse(r2["compatible"])

    def test_inference_enforces_wall_clock_deadline_on_slow_trickle(self):
        class _TrickleHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    _ = self.rfile.read(length)
                if self.path == "/tokenize":
                    tok_body = b'{"tokens":[1,2]}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(tok_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(tok_body)
                    self.wfile.flush()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    for i in range(15):
                        chunk = f'data: {json.dumps({"choices": [{"delta": {"content": str(i)}}]})}\n\n'.encode()
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        time.sleep(0.08)
                except OSError:
                    pass

            def log_message(self, *args):
                return

        class _TCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        server = _TCPServer(("127.0.0.1", 0), _TrickleHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            adapter = LlamaCppAdapter(port=server.server_address[1])
            adapter.process = SimpleNamespace(poll=lambda: None)
            with self.assertRaises(ModelUnavailable) as ctx:
                adapter.generate_stream("hello", timeout_seconds=0.32)
            self.assertIn("wall-clock deadline", str(ctx.exception))
            with self.assertRaises(ModelUnavailable):
                adapter.generate("hello", timeout_seconds=0.01)
        finally:
            server.shutdown()
            server.server_close()

    def test_contract_drift_catches_performance_and_existing_api_constraints(self):
        base = {
            "function_name": "f",
            "return_type": "int",
            "parameter_types": ["int"],
            "performance_requirements": "< 5ms p99",
            "existing_api_constraints": ["must keep header foo.hpp"],
        }
        changed_perf = detect_contract_drift(base, {**base, "performance_requirements": "< 50ms p99"})
        self.assertTrue(changed_perf)
        missing_perf = detect_contract_drift(base, {**base, "performance_requirements": None})
        self.assertTrue(missing_perf)

        changed_api = detect_contract_drift(base, {**base, "existing_api_constraints": ["drop foo.hpp"]})
        self.assertTrue(changed_api)
        missing_api = detect_contract_drift(base, {**base, "existing_api_constraints": []})
        self.assertTrue(missing_api)

    def test_acceptance_orders_failures_before_blocked_and_digest_covers_final_metadata(self):
        final_status, _outcomes = evaluate_job_acceptance(
            checks={"status": "BLOCKED", "reason": "sandbox blocked"},
            test_results={"extra": {"status": "NOT_RUN"}},
            static_result=None,
            sanitizer_results={},
            ast_lock_result={"status": "SIGNATURE_MISMATCH"},
            check_records=None,
            required_checks=["ast_lock", "compile"],
        )
        self.assertEqual(final_status, "FAILED")

        # execute_verification_pipeline excludes BLOCKED/TIMEOUT from executed_checks and finalizes receipt_sha256 AFTER extras
        spec_json = {
            "specification_id": "s-1",
            "function_name": "add_one",
            "parameter_types": ["int"],
            "return_type": "int",
            "output_contract": "Returns x + 1",
            "content_hash": hashlib.sha256(b"s1").hexdigest(),
        }
        spec_obj = SimpleNamespace(**spec_json, model_dump=lambda: spec_json)
        parsed = SimpleNamespace(
            specification=spec_obj,
            explanation="",
            assumptions=[],
            approach="",
            complexity="",
            source_code="int add_one(int x) { return x + 1; }",
            potential_risks=[],
            recommended_tests=[],
        )
        payload = SimpleNamespace(
            execute_plan=True,
            run_repair=False,
            require_ast_lock=False,
            time_budget_seconds=30,
            verification_cases=[],
            property_expression=None,
            parameter_ranges=[],
            differential_reference=None,
            formal_property=None,
        )
        with mock.patch(
            "verispec.job_pipeline.validate_generated_against_index",
            return_value={"status": "UNAVAILABLE", "reason": "no libtooling"},
        ), mock.patch(
            "verispec.job_pipeline.plan_verification",
            return_value={"actions": [{"name": "compile"}, {"name": "static"}, {"name": "boundary"}], "algorithm": "test", "plan_status": "PLANNED"},
        ):
            out = execute_verification_pipeline(
                job_id="job-digest-1",
                payload=payload,
                spec=spec_obj,
                specification_json=spec_json,
                spec_provenance={"explicit_user_requirements": [], "evidence_supported_requirements": []},
                evidence_analysis={"status": "NO_EVIDENCE", "classifications": [], "supported_claims": []},
                parsed=parsed,
                generated={"prompt_tokens": 5, "generated_tokens": 5, "elapsed_seconds": 0.1},
                schema_attempts=[{"schema_valid": True}],
                history=[],
                available_tools={"compile", "static", "boundary"},
                isolated=False,
                memory_available=4_000_000_000,
                job_deadline=time.monotonic() + 25.0,
                app_state=SimpleNamespace(
                    config=SimpleNamespace(verification=SimpleNamespace(max_repair_attempts=2)),
                    resources=SimpleNamespace(track=lambda _name: contextlib.nullcontext({})),
                ),
                model=SimpleNamespace(model_path=None, status=lambda: {"available": True}),
                cancelled_fn=lambda: False,
                on_repair_start_fn=lambda: None,
                prompt_version="verispec-gen-v2",
                decode_json_fn=json.loads,
                missing_entrypoint_fn=lambda _v: False,
                record_metric_fn=lambda *a: None,
                runners={
                    "verify_cpp": lambda src, **kw: {"status": "PASS", "source_sha256": hashlib.sha256(src.encode()).hexdigest()},
                    "run_cpp_static_analysis": lambda src, **kw: {"status": "TIMEOUT", "reason": "timed out"},
                    "verify_cpp_sanitized": lambda *a, **kw: {"sanitizers": {}},
                    "run_unit_suite": lambda *a, **kw: {"status": "PASS"},
                    "run_boundary_suite": lambda *a, **kw: {"mode": "boundary", "status": "BLOCKED"},
                    "run_generated_property_suite": lambda *a, **kw: {"status": "UNSUPPORTED"},
                    "run_mutation_suite": lambda *a, **kw: {"status": "UNSUPPORTED"},
                    "check_integer_property": lambda **kw: {"status": "UNSUPPORTED"},
                },
            )
        rcpt = out["receipt"]
        self.assertNotIn("static", rcpt["executed_checks"])
        self.assertNotIn("boundary", rcpt["executed_checks"])
        # Recompute canonical digest externally; must match finalized receipt_sha256 even after extras/metadata!
        recorded = rcpt["receipt_sha256"]
        copy_rcpt = dict(rcpt)
        finalize_receipt_digest(copy_rcpt)
        self.assertEqual(recorded, copy_rcpt["receipt_sha256"])

        base_rcpt = build_proof_receipt(job_id="j1", status="BLOCKED", scope="Blocked", specification_hash="0" * 64)
        self.assertNotIn("verified", base_rcpt["integrity_note"].lower())
        self.assertTrue(len(base_rcpt["receipt_sha256"]) == 64)

    def test_sandbox_prlimit_missing_fail_closed_and_process_cancellation(self):
        with mock.patch("platform.system", return_value="Linux"), \
             mock.patch("verispec.sandbox.find_cpp_compiler", return_value="/usr/bin/clang++"), \
             mock.patch("shutil.which", side_effect=lambda cmd: None if cmd == "prlimit" else f"/usr/bin/{cmd}"):
            _, _, err = _preflight_sandbox(context_label="Test", memory_scope=False)
        self.assertIsNotNone(err)
        self.assertEqual(err["status"], "BLOCKED")
        self.assertIn("prlimit", err["reason"])

        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            start_new_session=True,
        )
        try:
            procs: set = set()
            lock = threading.Lock()
            cancel_ev = threading.Event()
            with bind_job_execution_controls(cancel_ev, procs, lock):
                procs.add(proc)
                stopped = terminate_job_processes(procs, lock)
            self.assertEqual(stopped, 1)
            self.assertIsNotNone(proc.wait(timeout=3.0))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)

    def test_repograph_lexical_continuations_if0_and_incomplete_tracking(self):
        cpp = (
            "// comment line\\\n"
            "int hidden_in_comment() { return 1; }\n"
            "#if 0\n"
            "int disabled_fn() { return 2; }\n"
            "#else\n"
            "int enabled_else_fn() { return 3; }\n"
            "#endif\n"
            "int real_fn(int a) { return a + 1; }\n"
        )
        stripped, _ = _scan_cpp_lexical(cpp)
        self.assertNotIn("hidden_in_comment", stripped)
        self.assertNotIn("disabled_fn", stripped)
        self.assertIn("enabled_else_fn", stripped)
        self.assertIn("real_fn", stripped)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "ok.cpp").write_text("int ok_fn() { return 1; }\n", encoding="utf-8")
            (root / "huge.cpp").write_text("int big_fn() { return 2; }\n" * 40, encoding="utf-8")
            idx = index_repository(root, max_bytes=60)
            self.assertFalse(idx["index_complete"])
            self.assertGreaterEqual(idx["skipped_file_count"], 1)
            self.assertEqual(idx["skipped_files"][0]["reason"], "repository_max_bytes_exceeded")

    def test_oracletrust_negation_decimals_scope_and_fault_timeout(self):
        sig_no_throw = extract_claim_signature({
            "node_id": "n1",
            "node_type": "CONTRACT",
            "content": "std::max(1, 2); my_fn(1.5) == 2.25. This function does not throw exceptions.",
        })
        self.assertIn("no_throw", sig_no_throw.tags)
        self.assertNotIn("throws", sig_no_throw.tags)
        self.assertEqual(sig_no_throw.assertions[0][2], "2.25")
        self.assertEqual(sig_no_throw.subject, "my_fn")

        spec = {
            "specification_id": "sp-fc",
            "function_name": "id_v",
            "parameter_types": ["int"],
            "return_type": "int",
        }
        with mock.patch("verispec.testoracle.run_unit_suite", return_value={"status": "TIMEOUT", "reason": "timed out"}):
            fc = run_fault_contamination_experiment(
                specification=spec,
                buggy_source="int id_v(int x){while(1){}return x;}",
                corrected_source="int id_v(int x){return x;}",
                cases=[{"arguments": [1], "expected": 1}],
                independent_contract_reviewed=True,
            )
        self.assertEqual(fc["status"], "TIMEOUT")

    def test_build_review_zip_excludes_mypy_and_ruff_caches_and_root_manifest(self):
        import sys
        scripts_dir = str(Path(__file__).resolve().parents[1] / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import build_review_zip

        self.assertFalse(build_review_zip.should_include(".mypy_cache/3.12/verispec/api.data.json"))
        self.assertFalse(build_review_zip.should_include(".ruff_cache/0.9.0/123"))
        self.assertFalse(build_review_zip.should_include("FILE_MANIFEST.json"))
        self.assertTrue(build_review_zip.should_include("artifacts/veribench/summary.json"))
        self.assertTrue(build_review_zip.should_include("src/verispec/api.py"))

    def test_api_nested_proofcraft_mismatch_and_worker_exception_marks_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "api_v2.sqlite3")
            with TestClient(app) as client:
                s1 = client.post("/api/v1/specifications", json={
                    "title": "inc", "description": "inc", "function_name": "inc",
                    "parameter_types": ["int"], "return_type": "int", "output_contract": "returns x + 1",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{s1['specification_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Approved specification for inc.",
                })
                # 1) Worker exception before generation -> FAILED job (never stuck RUNNING/VALIDATING)
                audit_calls = 0

                def flaky_audit(*args, **kwargs):
                    nonlocal audit_calls
                    audit_calls += 1
                    if audit_calls == 2:
                        raise RuntimeError("boom-audit")

                with mock.patch.object(app.state.database, "audit", side_effect=flaky_audit):
                    resp_err = client.post("/api/v1/jobs", json={
                        "request": "Implement inc",
                        "specification_id": s1["specification_id"],
                    })
                self.assertEqual(resp_err.status_code, 202)
                j_err = client.get(f"/api/v1/jobs/{resp_err.json()['job_id']}").json()
                self.assertEqual(j_err["state"], "FAILED")
                self.assertEqual(j_err["result"]["receipt"]["status"], "FAILED")

                # 2) Nested formal_property specification_id mismatch blocked in job pipeline
                fp = ProofCraftRequest(
                    requirement="Bounds check",
                    property_expression="x >= 0",
                    variable_names=["x"],
                    specification_id="DIFFERENT-SPEC-ID",
                ).model_dump()
                gen_payload = {
                    "specification": {
                        "title": "inc", "description": "inc", "function_name": "inc",
                        "parameter_types": ["int"], "return_type": "int", "output_contract": "returns x + 1",
                    },
                    "source_code": "int inc(int x) { return x + 1; }",
                }
                with mock.patch.object(app.state.model, "status", return_value={"available": True}), \
                     mock.patch.object(app.state.model, "generate", return_value={"text": json.dumps(gen_payload), "model": "t"}), \
                     mock.patch("verispec.api.verify_cpp", return_value={"status": "PASS", "source_sha256": hashlib.sha256(gen_payload["source_code"].encode()).hexdigest()}), \
                     mock.patch("verispec.api.validate_generated_against_index", return_value={"status": "PASS"}):
                    resp_fp = client.post("/api/v1/jobs", json={
                        "request": "Implement inc",
                        "specification_id": s1["specification_id"],
                        "formal_property": fp,
                    })
                self.assertEqual(resp_fp.status_code, 202)
                j_fp = client.get(f"/api/v1/jobs/{resp_fp.json()['job_id']}").json()
                pf_rows = j_fp["result"]["receipt"].get("formal_verification_results") or []
                if pf_rows:
                    self.assertEqual(pf_rows[0]["status"], "INCONCLUSIVE")

    def test_sqlite_terminal_job_state_survives_concurrent_cancel_race(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "race.sqlite3")
            with TestClient(app) as client:
                s1 = client.post("/api/v1/specifications", json={
                    "title": "inc", "description": "inc", "function_name": "inc",
                    "parameter_types": ["int"], "return_type": "int", "output_contract": "returns x + 1",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{s1['specification_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Approved specification for inc.",
                })
                gen_payload = {
                    "specification": {
                        "title": "inc", "description": "inc", "function_name": "inc",
                        "parameter_types": ["int"], "return_type": "int", "output_contract": "returns x + 1",
                    },
                    "source_code": "int inc(int x) { return x + 1; }",
                }
                started = threading.Event()
                release = threading.Event()
                seen_job_id: dict[str, str] = {}

                def slow_generate(*args, **kwargs):
                    seen_job_id["id"] = str(kwargs.get("request_id") or "")
                    started.set()
                    release.wait(timeout=3.0)
                    return {"text": json.dumps(gen_payload), "model": "t"}

                def canceller():
                    if started.wait(timeout=3.0) and seen_job_id.get("id"):
                        client.post(f"/api/v1/jobs/{seen_job_id['id']}/cancel")
                        release.set()

                t = threading.Thread(target=canceller, daemon=True)
                t.start()
                with mock.patch.object(app.state.model, "status", return_value={"available": True}), \
                     mock.patch.object(app.state.model, "generate", side_effect=slow_generate):
                    resp = client.post("/api/v1/jobs", json={
                        "request": "Implement inc",
                        "specification_id": s1["specification_id"],
                    })
                t.join(timeout=3.0)
                self.assertEqual(resp.status_code, 202)
                final_job = client.get(f"/api/v1/jobs/{resp.json()['job_id']}").json()
                self.assertEqual(final_job["state"], "CANCELLED")
                self.assertEqual(final_job["result"]["receipt"]["status"], "CANCELLED")

    def test_pre_worker_created_job_cancel_transitions_to_cancelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "pre_cancel.sqlite3")
            with TestClient(app) as client:
                with app.state.database.connect() as conn:
                    conn.execute(
                        "INSERT INTO jobs(id, state, request_json, result_json, created_at, updated_at) VALUES(?,?,?,?,?,?)",
                        ("job-created-1", "CREATED", json.dumps({"request": "add"}), None, "2026-12-21T00:00:00Z", "2026-12-21T00:00:00Z"),
                    )
                res = client.post("/api/v1/jobs/job-created-1/cancel")
                self.assertEqual(res.status_code, 200, res.text)
                self.assertEqual(res.json()["state"], "CANCELLED")
                job = client.get("/api/v1/jobs/job-created-1").json()
                self.assertEqual(job["state"], "CANCELLED")
                self.assertEqual(job["result"]["receipt"]["status"], "CANCELLED")

    def test_mutation_excludes_inconclusive_and_compile_timeout_from_kills(self):
        spec = {"function_name": "add_one", "parameter_types": ["int"], "return_type": "int"}
        cases = [{"case_id": "c1", "arguments": [1], "expected": 2}]
        src = "int add_one(int x) { if (x > 0) return x + 1; return x + 1; }"
        with mock.patch(
            "verispec.testoracle.run_unit_suite",
            side_effect=[
                {"status": "PASS", "stdout": "ok"},
                {"status": "INCONCLUSIVE", "stdout": ""},
                {"status": "TIMEOUT", "reason": "compile hung", "execution": {"timed_out_stage": "compilation"}},
                {"status": "FAILED", "stdout": "fail"},
            ] + [{"status": "PASS", "stdout": "ok"}] * 20,
        ):
            mut_res = run_mutation_suite(spec, src, cases, limit=4)
        self.assertEqual(mut_res["unclassified"], 1)
        self.assertEqual(mut_res["timeout"], 1)
        self.assertEqual(mut_res["killed"], 1)
        self.assertEqual(mut_res["survived"], 1)
        self.assertEqual(mut_res["valid_mutants"], 2)
        self.assertEqual(mut_res["mutation_score"], 0.5)
        self.assertEqual(mut_res["status"], "PARTIAL")

    def test_rapidcheck_and_property_reject_tautologies_and_generate_bools(self):
        ex_bool = generate_integer_examples([{"minimum": 0, "maximum": 1}, {"minimum": 0, "maximum": 0}], examples=5, seed=1, parameter_types=["bool", "bool"])
        self.assertTrue(all(isinstance(a, bool) and b is False for a, b in ex_bool))
        spec = {"function_name": "id_fn", "parameter_types": ["int", "int", "int"], "return_type": "int"}
        uspec = {"function_name": "ufn", "parameter_types": ["unsigned int"], "return_type": "unsigned int"}
        src = "int id_fn(int a, int b, int c) { return a; }"
        for bad_expr in (
            "result >= 0 or result < 0",
            "result == result",
            "arg0 == arg0",
            "result >= 0 && result <= 10",
        ):
            with self.assertRaises(TestOracleError):
                run_rapidcheck_suite(spec, src, bad_expr)
            with self.assertRaises(TestOracleError):
                build_property_harness(spec, [(1, 2, 3)], bad_expr)
        with self.assertRaises(TestOracleError):
            run_rapidcheck_suite(uspec, "unsigned int ufn(unsigned int x) { return x; }", "result >= 0")
        harness, _ = build_property_harness(spec, [(1, 0, 5)], "result >= arg1 and result <= arg2")
        self.assertIn("vs_result_0", harness)

    def test_sse_requires_done_marker_dict_events_and_distinguishes_conn_failure_from_cancel(self):
        class _StreamHandler(http.server.BaseHTTPRequestHandler):
            mode = "missing_done"

            def log_message(self, format, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 0:
                    _ = self.rfile.read(length)
                if self.path == "/tokenize":
                    tok_body = b'{"tokens":[1]}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(tok_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(tok_body)
                    self.wfile.flush()
                    return
                if self.mode == "missing_done":
                    body = b'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n'
                elif self.mode == "non_dict":
                    body = b'data: ["unexpected","array"]\n\ndata: [DONE]\n\n'
                else:
                    body = b'data: {"choices":[{"delta":{"content":"ok"}}]}\n\ndata: [DONE]\n\n'
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()

        with socketserver.TCPServer(("127.0.0.1", 0), _StreamHandler) as httpd:
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                adapter = LlamaCppAdapter(port=port)
                adapter.process = SimpleNamespace(poll=lambda: None)
                _StreamHandler.mode = "missing_done"
                with self.assertRaises(ModelUnavailable):
                    adapter.generate_stream("hi", timeout_seconds=2)
                _StreamHandler.mode = "non_dict"
                with self.assertRaises(ModelUnavailable):
                    adapter.generate_stream("hi", timeout_seconds=2)
                _StreamHandler.mode = "ok"
                ok = adapter.generate_stream("hi", timeout_seconds=2)
                self.assertEqual(ok["text"], "ok")
            finally:
                httpd.shutdown()

        # Closed/unreachable port must raise ModelUnavailable, NEVER GenerationCancelled!
        dead_port_adapter = LlamaCppAdapter(port=1)
        dead_port_adapter.process = SimpleNamespace(poll=lambda: 1)
        try:
            dead_port_adapter._request_json({"messages": []}, 1.0, "req-crash", {}, 0.1)
            self.fail("Expected ModelUnavailable")
        except GenerationCancelled:
            self.fail("Connection refusal/crash must not be classified as GenerationCancelled")
        except ModelUnavailable:
            pass

    def test_gguf_reports_incomplete_kv_scan_and_yaml_config_is_wired(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "many_kv.gguf"
            entries = []
            for idx in range(260):
                k = f"custom.k{idx}".encode()
                entries.append(struct.pack("<Q", len(k)) + k + struct.pack("<II", 4, idx))
            p.write_bytes(GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 260) + b"".join(entries))
            res = inspect_gguf_file(p)
            self.assertFalse(res["compatible"])
            self.assertFalse(res["metadata_scan_complete"])
            self.assertEqual(res["inspected_kv_count"], 256)

            with mock.patch.dict(os.environ, {"VERISPEC_MODEL_CONTEXT": "4096", "VERISPEC_MODEL_THREADS": "3"}, clear=False):
                app = create_app(Path(tmp) / "cfg.sqlite3")
                self.assertEqual(app.state.model.context_size, 4096)
                self.assertEqual(app.state.model.threads, 3)

    def test_oracletrust_negation_contractions_and_proofcraft_fuzz_bounds(self):
        sig1 = extract_claim_signature({
            "node_id": "n1", "node_type": "REQUIREMENT", "source": "spec",
            "content": "Empty input is not invalid; empty input returns 0.",
            "metadata": {"specification_id": "s1", "function_name": "f"},
        })
        self.assertNotIn("empty_invalid", sig1.tags)
        self.assertIn("empty_zero", sig1.tags)

        sig2 = extract_claim_signature({
            "node_id": "n2", "node_type": "REQUIREMENT", "source": "spec",
            "content": "Empty input doesn\u2019t throw an exception.",
            "metadata": {"specification_id": "s1", "function_name": "f"},
        })
        self.assertNotIn("empty_throw", sig2.tags)
        self.assertIn("no_throw", sig2.tags)

        with self.assertRaises(ValidationError):
            FuzzSuiteRequest(source="int LLVMFuzzerTestOneInput() { return 0; }", max_input_length=4, seed_inputs_hex=["zzzz"])
        with self.assertRaises(ValidationError):
            FuzzSuiteRequest(source="int LLVMFuzzerTestOneInput() { return 0; }", max_input_length=2, seed_inputs_hex=["001122"])
        with self.assertRaises(ValidationError):
            ProofCraftRequest(
                requirement="bounds", property_expression="i >= 0", variable_names=["i"],
                array_bounds={f"a{k}": {"index": "i", "length": "n"} for k in range(17)},
            )
        direct_pc = check_integer_property(
            requirement="bounds", property_expression="i >= 0", variable_names=["i"],
            array_bounds={"buf": {"index": "i" * 300, "length": "n"}}, assumptions_validated=True,
        )
        self.assertEqual(direct_pc["status"], "INVALID_SPECIFICATION")

    def test_create_job_audit_failure_and_pre_worker_cancel_leave_no_orphans(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "pre_cancel.sqlite3")
            with TestClient(app) as client:
                s = client.post("/api/v1/specifications", json={
                    "title": "f", "description": "f", "function_name": "f",
                    "parameter_types": ["int"], "return_type": "int", "output_contract": "x",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{s['specification_id']}/validate", json={
                    "reviewer": "LeadQA", "review_note": "Approved specification for audit race check",
                })
                with mock.patch.object(app.state.database, "audit", side_effect=RuntimeError("disk full")):
                    with self.assertRaises(RuntimeError):
                        client.post("/api/v1/jobs", json={"request": "implement f", "specification_id": s["specification_id"]})
                jobs = client.get("/api/v1/jobs").json()["jobs"]
                self.assertEqual(len(jobs), 1)
                self.assertEqual(jobs[0]["state"], "FAILED")

    def test_mutation_generator_handles_long_ternary_returns_and_relational_inversions(self):
        from verispec.testoracle import generate_mutations

        clamp_src = "int clamp_value(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }\n"
        muts = generate_mutations(clamp_src, limit=12)
        pairs = {(m.operator, m.original, m.replacement) for m in muts}
        self.assertIn(("return_value", "v < lo ? lo : (v > hi ? hi : v)", "0"), pairs)
        self.assertIn(("relational", "<", "<="), pairs)
        self.assertIn(("relational", ">", ">="), pairs)
        self.assertIn(("relational", "<", ">"), pairs)
        self.assertIn(("relational", ">", "<"), pairs)
        limited = generate_mutations(clamp_src, limit=4)
        self.assertEqual([(m.operator, m.original, m.replacement) for m in limited[:3]], [
            ("return_value", "v < lo ? lo : (v > hi ? hi : v)", "0"),
            ("relational", "<", "<="),
            ("relational", ">", ">="),
        ])


if __name__ == "__main__":
    unittest.main()
