"""Targeted regression tests verifying December 2026 audit-round-4 security, compiler, GGUF, solver, and API fixes."""
from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

from verispec.api import create_app
from verispec.gguf_meta import GGUF_MAGIC, inspect_gguf_file


class AuditFixesV4Tests(unittest.TestCase):
    def test_testoracle_ascii_digits_vec_bool_fork_driver_and_zero_arg_boundary(self) -> None:
        from verispec.testoracle import (
            _CPP_WIRE_HELPERS,
            _decode_wire_value,
            _parse_worker_result_stream,
            build_candidate_worker_driver,
            run_boundary_suite,
        )

        outcomes, corrupted = _parse_worker_result_stream("OK \u00b2 i:1\n", 5, "int")
        self.assertTrue(corrupted)
        self.assertEqual(outcomes, {})

        with self.assertRaises(ValueError):
            _decode_wire_value("v:\u00b2:i:1", "std::vector<int>")
        with self.assertRaises(ValueError):
            _decode_wire_value("s:\u00b2:61", "std::string")

        err_outcomes, err_corrupted = _parse_worker_result_stream("OK 0 i:5\nERR 1\n", 2, "int")
        self.assertFalse(err_corrupted)
        self.assertEqual(err_outcomes, {0: ("OK", 5), 1: ("ERR", None)})

        self.assertIn("static_cast<bool>(vec[i])", _CPP_WIRE_HELPERS)

        spec = {"function_name": "zero_arg_fn", "parameter_types": [], "return_type": "int"}
        drv = build_candidate_worker_driver(spec)
        self.assertIn("::fork()", drv)
        self.assertIn("::close(result_fd)", drv)
        self.assertIn('::unsetenv("VERISPEC_RESULT_FD")', drv)
        self.assertIn('"/dev/null"', drv)
        self.assertIn("::waitpid(", drv)

        with mock.patch(
            "verispec.testoracle.verify_cpp_isolated_worker",
            return_value={"status": "PASS", "result_stream": "OK 0 i:42\n", "result_truncated": False, "elapsed_seconds": 0.01},
        ):
            bnd = run_boundary_suite(spec, "int zero_arg_fn() { return 42; }")
        self.assertEqual(bnd["status"], "PASS", bnd)
        self.assertEqual(bnd["vector_count"], 1)

        with mock.patch(
            "verispec.testoracle.verify_cpp_isolated_worker",
            return_value={"status": "PASS", "result_stream": "ERR 0\n", "result_truncated": False, "elapsed_seconds": 0.01},
        ):
            bnd_err = run_boundary_suite(spec, "int zero_arg_fn() { return 42; }")
        self.assertEqual(bnd_err["status"], "FAILED_RUNTIME", bnd_err)

    def test_sandbox_rapidcheck_rejects_none_worker_rc_and_closes_pipes_on_prefix_error(self) -> None:
        from verispec import sandbox

        opened_fds: list[int] = []
        closed_fds: list[int] = []
        real_pipe = os.pipe
        real_close = os.close

        def _track_pipe():
            r_fd, w_fd = real_pipe()
            opened_fds.extend([r_fd, w_fd])
            return r_fd, w_fd

        def _track_close(fd: int):
            closed_fds.append(fd)
            return real_close(fd)

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            with (
                mock.patch("verispec.sandbox.os.pipe", side_effect=_track_pipe),
                mock.patch("verispec.sandbox.os.close", side_effect=_track_close),
                mock.patch("verispec.sandbox._with_prlimit", return_value=["/bin/true"]),
                mock.patch("verispec.sandbox._sandbox_prefix", side_effect=FileNotFoundError("systemd-run")),
            ):
                rc, entered, err = sandbox._run_sandboxed(
                    "/usr/bin/bwrap",
                    tpath,
                    ["/bin/true"],
                    stdout_path=tpath / "out",
                    stderr_path=tpath / "err",
                    timeout_seconds=5,
                    cpu_seconds=5,
                    result_collector={},
                )
        self.assertIsNone(rc)
        self.assertFalse(entered)
        self.assertEqual(err, "OSERROR:FileNotFoundError")
        self.assertEqual(len(opened_fds), 4)
        self.assertTrue(all(fd in closed_fds for fd in opened_fds))

        # Dual RapidCheck must fail when worker_proc did not exit with 0 (even if oracle_rc == 0)
        class _FakeProc:
            def __init__(self, rc_val: int | None):
                self.pid = 12345
                self.returncode = rc_val

            def poll(self):
                return self.returncode

            def wait(self, timeout=None):
                del timeout
                return self.returncode

        oracle_proc = _FakeProc(0)
        worker_proc = _FakeProc(None)

        def _fake_oracle_compile(_bwrap, work, _cmd, **_kw):
            (Path(work) / "oracle").write_bytes(b"stub")
            return 0, True, None

        with tempfile.TemporaryDirectory() as tmp:
            prog_fake = Path(tmp) / "fake_bin"
            prog_fake.write_bytes(b"stub")
            with (
                mock.patch("verispec.sandbox._compile_and_link_separate_tus", return_value=(prog_fake, None)),
                mock.patch("verispec.sandbox._remaining_stage_seconds", return_value=(5, None)),
                mock.patch("verispec.sandbox._sandbox_prefix", return_value=["bwrap"]),
                mock.patch("verispec.sandbox._with_prlimit", return_value=["bin"]),
                mock.patch("verispec.sandbox._run_sandboxed", side_effect=_fake_oracle_compile),
                mock.patch("verispec.sandbox.subprocess.Popen", side_effect=[worker_proc, oracle_proc]),
                mock.patch("verispec.sandbox._drain_info_fd", return_value=True),
                mock.patch("verispec.sandbox._terminate_proc_group"),
                mock.patch("verispec.sandbox._safe_wait_killed"),
            ):
                dual = sandbox._verify_cpp_rapidcheck_dual(
                    bwrap="bwrap",
                    compiler="g++",
                    source="int f(int x){return x;}",
                    worker_source="int main(){return 0;}",
                    harness_source="int main(){return 0;}",
                    compile_flags=["-std=c++17"],
                    rc_inc=[],
                    rc_lib=[],
                    mount_rc=None,
                    compiler_fsize=1_000_000,
                    timeout_seconds=10,
                    run_seconds=5,
                    started=time.perf_counter(),
                    deadline_monotonic=None,
                )
        self.assertEqual(dual["status"], "RUN_FAILED")

    def test_api_chunked_streaming_body_limit_strict_models_and_config_constraints(self) -> None:
        from pydantic import ValidationError

        from verispec.config import AppConfig, VerificationConfig
        from verispec.schemas import SpecCreate

        with self.assertRaises(ValidationError):
            SpecCreate(title="x", description="y", language="Python")
        with self.assertRaises(ValidationError):
            VerificationConfig(cpp_standard="C++20")
        with self.assertRaises(ValidationError):
            AppConfig(log_level="VERBOSE")

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(Path(tmp) / "strict.sqlite3")
            with TestClient(app) as client:
                for endpoint, body in [
                    ("/api/v1/verification/cpp", {"source": "int main(){return 0;}", "extra_field": 1}),
                    ("/api/v1/ast-lock/validate", {"source": "int f(){return 0;}", "unexpected": True}),
                    ("/api/v1/repositories/index", {"path": ".", "bogus": "x"}),
                    ("/api/v1/repositories/repo1/context", {"query": "q", "bogus": "x"}),
                    ("/api/v1/oracletrust/analyze", {"evidence_ids": [], "bogus": "x"}),
                    ("/api/v1/strataroute/compare", {"budget_seconds": 30, "seed": 1, "bogus": "x"}),
                ]:
                    r = client.post(endpoint, json=body)
                    self.assertEqual(r.status_code, 422, f"{endpoint} accepted unknown field: {r.text}")

            # Live chunked HTTP > 2 MB test WITHOUT Content-Length header on real uvicorn TCP socket
            import uvicorn

            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(5)
            port = srv_sock.getsockname()[1]

            config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
            server = uvicorn.Server(config)
            th = threading.Thread(target=lambda: server.run(sockets=[srv_sock]), daemon=True)
            th.start()
            try:
                deadline = time.monotonic() + 10.0
                while not server.started and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(server.started, "uvicorn server failed to start within timeout")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                conn.putrequest("POST", "/api/v1/specifications")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Transfer-Encoding", "chunked")
                conn.endheaders()
                chunk = b"x" * (64 * 1024)
                for _ in range(36):  # > 2.25 MB total without Content-Length
                    conn.send(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                conn.send(b"0\r\n\r\n")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 413)
                conn.close()
            finally:
                server.should_exit = True
                th.join(timeout=5)
                self.assertFalse(th.is_alive(), "uvicorn server thread did not shut down cleanly")
                srv_sock.close()

    def test_gguf_strict_utf8_bool_context_zero_tensor_and_truncated_tensor_table(self) -> None:
        def _pack_str(val: str) -> bytes:
            raw = val.encode("utf-8")
            return struct.pack("<Q", len(raw)) + raw

        def _pack_kv_str(k: str, v: str) -> bytes:
            return _pack_str(k) + struct.pack("<I", 8) + _pack_str(v)

        def _pack_kv_u32(k: str, v: int) -> bytes:
            return _pack_str(k) + struct.pack("<II", 4, v)

        def _pack_kv_f32(k: str, v: float) -> bytes:
            return _pack_str(k) + struct.pack("<If", 6, v)

        def _qwen2_profile_kvs() -> bytes:
            return (
                _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_kv_u32("qwen2.context_length", 4096)
                + _pack_kv_u32("qwen2.embedding_length", 3584)
                + _pack_kv_u32("qwen2.block_count", 28)
                + _pack_kv_u32("qwen2.feed_forward_length", 18944)
                + _pack_kv_u32("qwen2.attention.head_count", 28)
                + _pack_kv_f32("qwen2.attention.layer_norm_rms_epsilon", 1e-6)
            )

        with tempfile.TemporaryDirectory() as tmp:
            # 1) Zero-tensor file stays metadata_complete but NOT inference_ready
            p_zero = Path(tmp) / "zero_tensors.gguf"
            p_zero.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 8) + _qwen2_profile_kvs()
            )
            r_zero = inspect_gguf_file(p_zero)
            self.assertTrue(r_zero["compatible"])
            self.assertTrue(r_zero["metadata_complete"])
            self.assertFalse(r_zero["tensor_table_valid"])
            self.assertFalse(r_zero["inference_ready"])

            # 2) Boolean context_length rejected (type(True) is not int)
            p_bool = Path(tmp) / "bool_ctx.gguf"
            hdr_bool = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, 3)
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_str("qwen2.context_length") + struct.pack("<I?", 7, True)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_bool.write_bytes(hdr_bool + (b"\x00" * ((-len(hdr_bool)) % 32)) + struct.pack("<f", 1.0))
            r_bool = inspect_gguf_file(p_bool)
            self.assertFalse(r_bool["inference_ready"])
            self.assertFalse(r_bool["metadata_complete"])

            # 3) Truncated tensor payload rejected cleanly
            p_trunc = Path(tmp) / "trunc_tensor.gguf"
            hdr_trunc = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, 3)
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_kv_u32("qwen2.context_length", 4096)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 64) + struct.pack("<IQ", 0, 0)  # needs 256 bytes
            )
            p_trunc.write_bytes(hdr_trunc + (b"\x00" * ((-len(hdr_trunc)) % 32)) + b"\x00" * 4)
            r_trunc = inspect_gguf_file(p_trunc)
            self.assertFalse(r_trunc["compatible"])
            self.assertFalse(r_trunc["inference_ready"])

            # 4) Invalid UTF-8 bytes in metadata string rejected strictly
            p_utf8 = Path(tmp) / "bad_utf8.gguf"
            p_utf8.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1)
                + struct.pack("<Q", 4) + b"\xff\xfe\xfd\xfc"
                + struct.pack("<II", 4, 1)
            )
            r_utf8 = inspect_gguf_file(p_utf8)
            self.assertFalse(r_utf8["compatible"])

    def test_ast_lock_basic_string_dangling_flag_diag_redaction_and_sig_headers(self) -> None:
        from verispec.ast_lock import (
            _normalize_cpp_type,
            _sanitize_ast_diagnostics,
            extract_cpp_signature,
            sanitize_compile_flags,
        )

        self.assertEqual(
            _normalize_cpp_type("std::basic_string<char, std::char_traits<char>, std::allocator<char> > const &"),
            "const std::string&",
        )
        self.assertEqual(sanitize_compile_flags(["-I"]), [])
        self.assertEqual(sanitize_compile_flags(["-D"]), [])
        self.assertEqual(sanitize_compile_flags(["-I", "-D", "-DFOO=1"]), ["-DFOO=1"])

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            diag_raw = (
                f"In file included from {work / 'candidate.cpp'}:1:\n"
                "/etc/passwd:1:1: error: unknown type name 'root'\n"
                "    1 | root:x:0:0:root:/root:/bin/bash\n"
                "      | ^\n"
                f"{work / 'candidate.cpp'}:2:5: warning: unused variable\n"
            )
            cleaned = _sanitize_ast_diagnostics(diag_raw, allowed_roots=[work])
            self.assertNotIn("root:x:0:0", cleaned)
            self.assertIn("[redacted diagnostic referencing path outside allowed source scope]", cleaned)
            self.assertIn("warning: unused variable", cleaned)

        seen_texts: list[str] = []

        def _fake_index(path: str | Path, **_kw):
            seen_texts.append(Path(path).read_text(encoding="utf-8"))
            return {"status": "PASS", "functions": [{"name": "add", "qualified_type": "int (int, int)",
                                                     "parameters": [{"type": "int"}, {"type": "int"}]}]}

        with mock.patch("verispec.ast_lock.index_translation_unit", side_effect=_fake_index):
            sig = extract_cpp_signature("int add(int a, int b);")
        self.assertIsNotNone(sig)
        self.assertNotIn("<vector>", seen_texts[0])
        self.assertNotIn("<string>", seen_texts[0])

    def test_proofcraft_oracletrust_repograph_strataroute_and_repair_fixes(self) -> None:
        from verispec.oracletrust_engine import run_fault_contamination_experiment
        from verispec.proofcraft import check_integer_property
        from verispec.repair import bounded_repair
        from verispec.repograph import _load_compile_database, _scan_cpp_lexical, index_repository
        from verispec.strataroute import _strip_comments_and_strings, analyze_risk_signals, plan_verification

        # 1. ProofCraft single shared deadline
        timed = check_integer_property(
            requirement="shared timeout",
            property_expression="x + 1 > x",
            variable_names=["x"],
            assumptions=["x > 0"],
            assumptions_validated=True,
            timeout_ms=1000,
            deadline_monotonic=time.monotonic() - 0.1,
        )
        self.assertEqual(timed["status"], "TIMEOUT")

        # 2. OracleTrust fault experiment shares one deadline across both runs
        seen_deadlines: list[float | None] = []

        def _fake_unit(spec, src, cases, **kw):
            del spec, src, cases
            seen_deadlines.append(kw.get("deadline_monotonic"))
            return {"status": "PASS", "case_results": [{"case_id": "c1", "status": "PASS"}]}

        with mock.patch("verispec.testoracle.run_unit_suite", side_effect=_fake_unit):
            fc_res = run_fault_contamination_experiment(
                specification={"specification_id": "s1", "function_name": "f", "parameter_types": ["int"], "return_type": "int"},
                buggy_source="int f(int x){return x;}",
                corrected_source="int f(int x){return x+1;}",
                cases=[{"case_id": "c1", "arguments": [1], "expected": 2}],
                independent_contract_reviewed=True,
                timeout_seconds=10,
            )
        self.assertEqual(fc_res["status"], "COMPLETED")
        self.assertEqual(len(seen_deadlines), 2)
        self.assertIsNotNone(seen_deadlines[0])
        self.assertEqual(seen_deadlines[0], seen_deadlines[1])

        # Monotonic clock progression must bound multi-attempt deadline cleanly inside bounded_repair
        with mock.patch("verispec.repair.time.perf_counter", side_effect=[100.0, 200.0, 200.0, 200.0]):
            rep_clk_expired = bounded_repair(
                specification={"function_name": "f", "content_hash": "z" * 64},
                source="int f(int x){ return x; }",
                max_attempts=2,
                test_candidate=lambda _s: {"status": "FAILED", "case_results": [{"case_id": "c1", "status": "FAIL"}]},
                generate_candidate=lambda _s, _f, _a: {"source_code": "int f(int x){ return x + 1; }"},
                time_budget_seconds=1.0,
            )
        self.assertEqual(rep_clk_expired["status"], "TIMEOUT")

        # 3. RepoGraph digit separators, unclosed ', Windows compile DB commands, and expired native deadline
        src_digits = "#include \"kept.hpp\"\nint f() { return 1'000'000'007 + 2'000; }\nint g() { char c = 'x;\n  return 5;\n}\n#include \"after.hpp\"\n"
        cleaned_lex, incs = _scan_cpp_lexical(src_digits)
        self.assertEqual(incs, ["kept.hpp", "after.hpp"])
        self.assertIn("return", cleaned_lex)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "compile_commands.json"
            cpp_file = root / "src" / "main.cpp"
            inc_dir = root / "include"
            cpp_file.parent.mkdir()
            inc_dir.mkdir()
            cpp_file.write_text("int helper(){return 1;}\n", encoding="utf-8")
            db_path.write_text(
                json.dumps([{
                    "directory": root.as_posix(),
                    "file": cpp_file.as_posix(),
                    "command": f'clang++ -I"{inc_dir}" -DWIN=1 -c "{cpp_file}"',
                }]),
                encoding="utf-8",
            )
            mapping, rej, complete = _load_compile_database(db_path, repo_root=root)
            self.assertEqual(rej, 0)
            self.assertTrue(complete)
            self.assertIn("-DWIN=1", next(iter(mapping.values())))

            with (
                mock.patch("verispec.repograph.find_clangxx", return_value=None),
                mock.patch("verispec.repograph._find_native_indexer", return_value=root / "fake_idx"),
                mock.patch("verispec.repograph.subprocess.run", side_effect=AssertionError("should not run after deadline")),
                mock.patch("verispec.repograph.time.monotonic", side_effect=[100.0, 100.0, 9999.0, 9999.0, 9999.0, 9999.0]),
            ):
                _ = index_repository(root, ast_time_budget_seconds=1)

        # 4. StrataRoute digit separators, mul without pointer false positive, invalid cost_history
        self.assertIn("+ 2'000", _strip_comments_and_strings("return 1'000'000 + 2'000;"))
        sig = analyze_risk_signals("int mul(int a, int b) { return a * b; }", specification_complete=True)
        self.assertIn("arithmetic", sig["risks"])
        self.assertNotIn("pointer", sig["risks"])
        sig_deref = analyze_risk_signals("int deref(int* p) { return *p; }", specification_complete=True)
        self.assertIn("pointer", sig_deref["risks"])

        for bad_cost in (-1.0, 0.0, math.nan, math.inf, True):
            with self.assertRaises(ValueError):
                plan_verification(
                    source="int f(int x){return x;}",
                    specification_complete=True,
                    time_budget_seconds=60.0,
                    cost_history={"unit": bad_cost},
                )

        # 5. bounded_repair returns TIMEOUT when loop times out
        rep_to = bounded_repair(
            specification={"function_name": "f", "content_hash": "z" * 64},
            source="int f(int x){ return x; }",
            max_attempts=1,
            test_candidate=lambda _s: {"status": "FAILED", "case_results": [{"case_id": "c1", "status": "FAIL"}]},
            generate_candidate=lambda _s, _f, _a: {"source_code": "int f(int x){ return x + 1; }"},
            time_budget_seconds=0.0,
        )
        self.assertEqual(rep_to["status"], "TIMEOUT")

    def test_round5_audit_regressions(self) -> None:
        from verispec import cli
        from verispec.hardware import _detect_compilers_and_tools
        from verispec.repair import FORBIDDEN_UNSAFE_PATTERNS, bounded_repair
        from verispec.schemas import SpecCreate
        from verispec.specification import build_spec
        from verispec.veribench_validation_split import build_validation_tasks

        # 1. repair.FORBIDDEN_UNSAFE_PATTERNS blocks full exec*/fexecve/posix_spawn* family
        for unsafe_call in ("execl", "execlp", "execle", "execv", "execvp", "execve", "execvpe", "fexecve", "posix_spawn", "posix_spawnp"):
            snippet = f"int f() {{ {unsafe_call}(nullptr); return 0; }}"
            self.assertTrue(
                any(pat.search(snippet) for pat, _msg in FORBIDDEN_UNSAFE_PATTERNS),
                f"Expected forbidden unsafe pattern match for {unsafe_call}",
            )
            rep_blk = bounded_repair(
                specification={"function_name": "f", "content_hash": "f" * 64},
                source="int f() { return 1; }",
                max_attempts=1,
                test_candidate=lambda s: {"status": "PASS" if "return 0" in s else "FAILED", "case_results": []},
                generate_candidate=lambda _s, _f, _a, sc=snippet: {"source_code": sc},
            )
            self.assertNotEqual(rep_blk["status"], "REPAIRED")
        benign = "int f() { int my_posix_spawner_flag = 1; return my_posix_spawner_flag; }"
        self.assertFalse(any(pat.search(benign) for pat, _msg in FORBIDDEN_UNSAFE_PATTERNS))

        # 2. specification short key "in" must not dismiss unrelated ambiguities
        spec_short, _issues = build_spec(SpecCreate(
            title="overflow_check",
            description="Clamp signed integer input.",
            function_name="clamp_v",
            parameter_types=["int"],
            return_type="int",
            ambiguity_items=["integer overflow handling", "empty buffer fallback"],
            user_confirmed_decisions=["in: exact value"],
        ))
        self.assertIn("integer overflow handling", spec_short.ambiguity_items)
        spec_resolved, _ = build_spec(SpecCreate(
            title="overflow_check",
            description="Clamp signed integer input.",
            function_name="clamp_v",
            parameter_types=["int"],
            return_type="int",
            ambiguity_items=["integer overflow handling"],
            user_confirmed_decisions=["integer overflow handling: clamp to bounds"],
        ))
        self.assertNotIn("integer overflow handling", spec_resolved.ambiguity_items)

        # 3. cli.main("proofcraft") rejects legacy VERIFIED_FOR_PROPERTY status
        with mock.patch("verispec.cli.check_integer_property", return_value={"status": "VERIFIED_FOR_PROPERTY"}):
            rc_legacy = cli.main(["proofcraft", "--requirement", "pos", "--property", "x > 0", "--vars", "x"])
        self.assertEqual(rc_legacy, 1)
        with mock.patch("verispec.cli.check_integer_property", return_value={"status": "VERIFIED_FOR_SPECIFIED_PROPERTY"}):
            rc_ok = cli.main(["proofcraft", "--requirement", "pos", "--property", "x > 0", "--vars", "x"])
        self.assertEqual(rc_ok, 0)

        # 4. validation split includes <cstddef> whenever std::size_t is used
        for vtask in build_validation_tasks():
            for field in ("corrected_source", "known_buggy_source"):
                code_txt = str(vtask.get(field) or "")
                if "std::size_t" in code_txt:
                    self.assertIn("#include <cstddef>", code_txt, f"{vtask['task_id']} {field} missing <cstddef>")

        # 5. hardware detection updates when shutil.which changes (no stale process cache)
        with mock.patch("verispec.hardware.shutil.which", return_value=None):
            tools_none = _detect_compilers_and_tools()
        self.assertIsNone(tools_none["cmake"])
        with mock.patch("verispec.hardware.shutil.which", return_value="/usr/bin/fake"), \
             mock.patch("verispec.hardware._probe_tool_version_cached", return_value="fake-tool 1.0"):
            tools_some = _detect_compilers_and_tools()
        self.assertEqual(tools_some["cmake"], "fake-tool 1.0")

        # 6. GET /api/v1/benchmarks/report handles missing, dir, and corrupt JSON safely
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            app = create_app(tmp_path / "db.sqlite3")
            client = TestClient(app)

            with mock.patch.dict(os.environ, {"VERISPEC_BENCHMARK_REPORT": str(tmp_path / "missing.json")}):
                r_miss = client.get("/api/v1/benchmarks/report")
            self.assertEqual(r_miss.status_code, 200)
            self.assertEqual(r_miss.json()["status"], "NOT_RUN")

            with mock.patch.dict(os.environ, {"VERISPEC_BENCHMARK_REPORT": str(tmp_path)}):
                r_dir = client.get("/api/v1/benchmarks/report")
            self.assertEqual(r_dir.status_code, 400)

            bad_json = tmp_path / "corrupt.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with mock.patch.dict(os.environ, {"VERISPEC_BENCHMARK_REPORT": str(bad_json)}):
                r_bad = client.get("/api/v1/benchmarks/report")
            self.assertEqual(r_bad.status_code, 422)

            arr_json = tmp_path / "list.json"
            arr_json.write_text("[1, 2]", encoding="utf-8")
            with mock.patch.dict(os.environ, {"VERISPEC_BENCHMARK_REPORT": str(arr_json)}):
                r_arr = client.get("/api/v1/benchmarks/report")
            self.assertEqual(r_arr.status_code, 422)

    def test_round6_audit_regressions(self) -> None:
        from pydantic import ValidationError

        from verispec import (
            ast_lock,
            cli,
            minimizer,
            oracletrust,
            oracletrust_engine,
            receipt,
            repograph,
            sandbox,
            strataroute,
            testoracle,
            veribench_tasks,
        )
        from verispec.config import SpeculativeConfig, load_config
        from verispec.job_pipeline import detect_contract_drift, evaluate_job_acceptance
        from verispec.resources import ResourceCoordinator, ResourceUnavailable
        from verispec.schemas import (
            EvidenceCreate,
            EvidenceType,
            MetamorphicSuiteRequest,
            RelationType,
            SpecCreate,
        )
        from verispec.specification import build_spec

        def _pack_str(val: str, endian: str = "<") -> bytes:
            raw = val.encode("utf-8")
            return struct.pack(f"{endian}Q", len(raw)) + raw

        def _pack_kv_str(k: str, v: str, endian: str = "<") -> bytes:
            return _pack_str(k, endian) + struct.pack(f"{endian}I", 8) + _pack_str(v, endian)

        def _pack_kv_u32(k: str, v: int, endian: str = "<") -> bytes:
            return _pack_str(k, endian) + struct.pack(f"{endian}II", 4, v)

        def _pack_kv_f32(k: str, v: float, endian: str = "<") -> bytes:
            return _pack_str(k, endian) + struct.pack(f"{endian}If", 6, v)

        def _pack_qwen2_kvs(endian: str = "<") -> list[bytes]:
            return [
                _pack_kv_str("general.architecture", "qwen2", endian),
                _pack_kv_str("tokenizer.ggml.model", "gpt2", endian),
                _pack_kv_u32("qwen2.context_length", 4096, endian),
                _pack_kv_u32("qwen2.embedding_length", 3584, endian),
                _pack_kv_u32("qwen2.block_count", 28, endian),
                _pack_kv_u32("qwen2.feed_forward_length", 18944, endian),
                _pack_kv_u32("qwen2.attention.head_count", 28, endian),
                _pack_kv_f32("qwen2.attention.layer_norm_rms_epsilon", 1e-6, endian),
            ]

        # 1. GGUF: alignment multiple-of-8 (12 invalid, 24 valid), quantization_version, 64B names, arch profile, keys, big-endian v3
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            p_bad_align = tdir / "bad_align.gguf"
            p_bad_align.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, 4)
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_kv_u32("qwen2.context_length", 4096)
                + _pack_kv_u32("general.alignment", 12)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            r_ba = inspect_gguf_file(p_bad_align)
            self.assertFalse(r_ba["inference_ready"])
            self.assertFalse(r_ba["format_valid"])

            p_align24 = tdir / "align24.gguf"
            kvs24 = [*_pack_qwen2_kvs(), _pack_kv_u32("general.alignment", 24)]
            hdr24 = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs24)) + b"".join(kvs24)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_align24.write_bytes(hdr24 + (b"\x00" * ((-len(hdr24)) % 24)) + b"\x00" * 4)
            r_a24 = inspect_gguf_file(p_align24)
            self.assertTrue(r_a24["format_valid"], r_a24)
            self.assertFalse(r_a24["llama_cpp_compatible"], r_a24)
            self.assertFalse(r_a24["inference_ready"], r_a24)

            p_align16 = tdir / "align16.gguf"
            kvs16 = [*_pack_qwen2_kvs(), _pack_kv_u32("general.alignment", 16)]
            hdr16 = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs16)) + b"".join(kvs16)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_align16.write_bytes(hdr16 + (b"\x00" * ((-len(hdr16)) % 16)) + b"\x00" * 4)
            r_a16 = inspect_gguf_file(p_align16)
            self.assertTrue(r_a16["llama_cpp_compatible"], r_a16)
            self.assertTrue(r_a16["inference_ready"], r_a16)

            p_q_missing = tdir / "q4_no_ver.gguf"
            kvs_q = _pack_qwen2_kvs()
            hdr_qm = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs_q)) + b"".join(kvs_q)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 32) + struct.pack("<IQ", 2, 0)
            )
            p_q_missing.write_bytes(hdr_qm + (b"\x00" * ((-len(hdr_qm)) % 32)) + b"\x00" * 18)
            r_qm = inspect_gguf_file(p_q_missing)
            self.assertFalse(r_qm["metadata_complete"])
            self.assertFalse(r_qm["inference_ready"])
            self.assertIn("general.quantization_version", r_qm["missing_metadata"])

            p_q_ok = tdir / "q4_with_ver.gguf"
            kvs_q_ok = [*kvs_q, _pack_kv_u32("general.quantization_version", 2)]
            hdr_qo = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs_q_ok)) + b"".join(kvs_q_ok)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 32) + struct.pack("<IQ", 2, 0)
            )
            p_q_ok.write_bytes(hdr_qo + (b"\x00" * ((-len(hdr_qo)) % 32)) + b"\x00" * 18)
            self.assertTrue(inspect_gguf_file(p_q_ok)["inference_ready"])

            p_long_tn = tdir / "long_tname.gguf"
            hdr_lt = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs_q)) + b"".join(kvs_q)
                + _pack_str("x" * 65) + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_long_tn.write_bytes(hdr_lt + (b"\x00" * ((-len(hdr_lt)) % 32)) + b"\x00" * 4)
            self.assertFalse(inspect_gguf_file(p_long_tn)["format_valid"])

            p_mb_tn = tdir / "mb_tname.gguf"
            hdr_mb = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs_q)) + b"".join(kvs_q)
                + _pack_str("é" * 33) + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_mb_tn.write_bytes(hdr_mb + (b"\x00" * ((-len(hdr_mb)) % 32)) + b"\x00" * 4)
            self.assertFalse(inspect_gguf_file(p_mb_tn)["format_valid"])

            p_64_tn = tdir / "ok64_tname.gguf"
            hdr_64 = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs_q)) + b"".join(kvs_q)
                + _pack_str("x" * 64) + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_64_tn.write_bytes(hdr_64 + (b"\x00" * ((-len(hdr_64)) % 32)) + b"\x00" * 4)
            r_64 = inspect_gguf_file(p_64_tn)
            self.assertTrue(r_64["format_valid"], r_64)
            self.assertFalse(r_64["llama_cpp_compatible"], r_64)
            self.assertFalse(r_64["inference_ready"], r_64)

            p_63_tn = tdir / "ok63_tname.gguf"
            hdr_63 = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, len(kvs_q)) + b"".join(kvs_q)
                + _pack_str("x" * 63) + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_63_tn.write_bytes(hdr_63 + (b"\x00" * ((-len(hdr_63)) % 32)) + b"\x00" * 4)
            r_63 = inspect_gguf_file(p_63_tn)
            self.assertTrue(r_63["llama_cpp_compatible"], r_63)
            self.assertTrue(r_63["inference_ready"], r_63)

            p_bad_arch = tdir / "bad_arch.gguf"
            p_bad_arch.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 2)
                + _pack_kv_str("general.architecture", "Qwen-2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
            )
            self.assertFalse(inspect_gguf_file(p_bad_arch)["format_valid"])

            p_bad_key = tdir / "bad_key.gguf"
            p_bad_key.write_bytes(GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1) + _pack_kv_str("Bad-Key", "v"))
            self.assertFalse(inspect_gguf_file(p_bad_key)["format_valid"])

            p_inc_llama = tdir / "incomplete_llama.gguf"
            hdr_ll = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, 3)
                + _pack_kv_str("general.architecture", "llama")
                + _pack_kv_str("tokenizer.ggml.model", "llama")
                + _pack_kv_u32("llama.context_length", 4096)
                + _pack_str("w.weight") + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 0, 0)
            )
            p_inc_llama.write_bytes(hdr_ll + (b"\x00" * ((-len(hdr_ll)) % 32)) + b"\x00" * 4)
            r_ll = inspect_gguf_file(p_inc_llama)
            self.assertFalse(r_ll["metadata_complete"])
            self.assertFalse(r_ll["inference_ready"])
            self.assertIn("llama.block_count", r_ll["missing_metadata"])

            p_be = tdir / "big_endian_v3.gguf"
            kvs_be = _pack_qwen2_kvs(">")
            hdr_be = (
                GGUF_MAGIC + struct.pack(">IQQ", 3, 1, len(kvs_be)) + b"".join(kvs_be)
                + _pack_str("w.weight", ">") + struct.pack(">IQ", 1, 1) + struct.pack(">IQ", 0, 0)
            )
            p_be.write_bytes(hdr_be + (b"\x00" * ((-len(hdr_be)) % 32)) + b"\x00" * 4)
            r_be = inspect_gguf_file(p_be)
            self.assertTrue(r_be["inference_ready"], r_be)
            self.assertEqual(r_be["endianness"], "big")

            p_dup_key = tdir / "dup_key.gguf"
            p_dup_key.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 2)
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("general.architecture", "llama")
            )
            r_dk = inspect_gguf_file(p_dup_key)
            self.assertFalse(r_dk["format_valid"])
            self.assertFalse(r_dk["inference_ready"])

            p_bad_qdim = tdir / "bad_qdim.gguf"
            hdr_q = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, 3)
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_kv_u32("qwen2.context_length", 4096)
                + _pack_str("q.weight") + struct.pack("<IQ", 1, 17) + struct.pack("<IQ", 2, 0)
            )
            p_bad_qdim.write_bytes(hdr_q + (b"\x00" * 64))
            r_bq = inspect_gguf_file(p_bad_qdim)
            self.assertFalse(r_bq["tensor_table_valid"])
            self.assertFalse(r_bq["inference_ready"])

            p_unk = tdir / "unk_type.gguf"
            hdr_unk = (
                GGUF_MAGIC + struct.pack("<IQQ", 3, 1, 3)
                + _pack_kv_str("general.architecture", "qwen2")
                + _pack_kv_str("tokenizer.ggml.model", "gpt2")
                + _pack_kv_u32("qwen2.context_length", 4096)
                + _pack_str("u.weight") + struct.pack("<IQ", 1, 1) + struct.pack("<IQ", 999, 0)
            )
            p_unk.write_bytes(hdr_unk + (b"\x00" * ((-len(hdr_unk)) % 32)) + b"\x00" * 8)
            r_unk = inspect_gguf_file(p_unk)
            self.assertTrue(r_unk["compatible"])
            self.assertTrue(r_unk["format_valid"])
            self.assertFalse(r_unk["tensor_table_valid"])
            self.assertEqual(r_unk["tensor_table_status"], "UNSUPPORTED_TENSOR_TYPE")
            self.assertFalse(r_unk["inference_ready"])

        # 2. Config validation & env override wiring
        with self.assertRaises(ValidationError):
            SpeculativeConfig(enabled=True, draft_min=10, draft_max=4)
        with mock.patch.dict(os.environ, {
            "VERISPEC_PORT": "8123",
            "VERISPEC_VERIFICATION_MAX_REPAIR_ATTEMPTS": "2",
            "VERISPEC_AST_LOCK_TIMEOUT_SECONDS": "17",
            "VERISPEC_SANDBOX_MEMORY_LIMIT_BYTES": "1048576000",
        }):
            cfg = load_config()
            self.assertEqual(cfg.app.port, 8123)
            self.assertEqual(cfg.verification.max_repair_attempts, 2)
            self.assertEqual(cfg.verification.ast_lock_timeout_seconds, 17)
            self.assertEqual(cfg.sandbox.memory_limit_bytes, 1048576000)

        # 3. MetamorphicSuiteRequest optional property_expression
        meta_req = MetamorphicSuiteRequest(
            specification_id="s1",
            source="int f(int x){return x;}",
            parameter_ranges=[{"minimum": -10, "maximum": 10}],
            transformations=[{"parameter_index": 0, "operator": "multiply", "value": -1}],
            relation_expression="f(x) == f(-x)",
            justification="Even symmetry holds on f for all integers in domain.",
        )
        self.assertIsNone(meta_req.property_expression)

        # 4. AST-Lock fail-closed POSIX confinement policy + execution_mode
        with mock.patch("verispec.ast_lock.os.name", "posix"), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VERISPEC_ALLOW_UNSANDBOXED_AST", None)
            self.assertTrue(ast_lock._resolve_ast_sandbox_policy())
            self.assertFalse(ast_lock._resolve_ast_sandbox_policy(allow_unsandboxed=True))
        with mock.patch("verispec.ast_lock._resolve_ast_sandbox_policy", return_value=True), \
             mock.patch("verispec.ast_lock._bwrap_ast_available", return_value=False), \
             mock.patch("verispec.ast_lock.find_clangxx", return_value="/usr/bin/clang++"), \
             mock.patch.dict(os.environ, {"VERISPEC_ALLOW_UNSANDBOXED_AST": "1"}):
            ast_res = ast_lock.validate_generated_against_index(
                "int dbl(int x){return x*2;}",
                specification={"function_name": "dbl", "parameter_types": ["int"], "return_type": "int"},
            )
            self.assertEqual(ast_res["status"], "UNAVAILABLE")
            self.assertFalse(ast_res["sandbox_confined"])
            self.assertEqual(ast_res["execution_mode"], "AST_UNAVAILABLE")

        # 5. Sandbox TSan prlimit, ro_bind_system_usr_args, static warnings, RapidCheck worker cleanup
        with mock.patch("verispec.sandbox.shutil.which", return_value="/usr/bin/prlimit"):
            prl_tsan = sandbox._with_prlimit(
                ["/bin/true"], cpu_seconds=5, file_size_bytes=1024, address_space_bytes=1024, include_address_space=False
            )
        self.assertFalse(any(a.startswith("--as=") for a in prl_tsan))
        usr_no_local = sandbox.ro_bind_system_usr_args("/usr/bin/g++")
        self.assertEqual(usr_no_local[:2], ["--tmpfs", "/usr"])
        self.assertIn("--remount-ro", usr_no_local)
        self.assertFalse(any("/usr/local" in arg for arg in usr_no_local))
        if os.name == "posix":
            with mock.patch("verispec.sandbox.Path.exists", return_value=True), \
                 mock.patch("verispec.sandbox.Path.is_dir", return_value=True):
                usr_local = sandbox.ro_bind_system_usr_args("/usr/local/bin/g++-custom")
                self.assertIn("/usr/local/bin", usr_local)
        self.assertIn("[-Wunused-variable]", sandbox._extract_compiler_warnings("a.cpp:1: warning: unused [-Wunused-variable]")[0])
        sandbox._TSAN_SETARCH_CACHE.clear()
        with (
            mock.patch("verispec.sandbox.platform.system", return_value="Linux"),
            mock.patch("verispec.sandbox.shutil.which", return_value="/usr/bin/setarch"),
            mock.patch("verispec.sandbox.Path.is_file", return_value=True),
            mock.patch("verispec.sandbox.subprocess.run", return_value=SimpleNamespace(returncode=0)),
        ):
            self.assertEqual(sandbox._tsan_no_aslr_prefix("/usr/bin/bwrap"), ["/usr/bin/setarch", "-R"])
        sandbox._TSAN_SETARCH_CACHE.clear()

        killed_pids: list[int] = []

        class _FakeWorker:
            pid = 99991
            returncode = None
            def poll(self):
                return None
            def wait(self, timeout=None):
                del timeout
                return -9

        with tempfile.TemporaryDirectory() as tmp:
            prog_f = Path(tmp) / "p"
            prog_f.write_bytes(b"x")
            with (
                mock.patch("verispec.sandbox._compile_and_link_separate_tus", return_value=(prog_f, None)),
                mock.patch("verispec.sandbox._remaining_stage_seconds", return_value=(5, None)),
                mock.patch("verispec.sandbox._sandbox_prefix", return_value=["bwrap"]),
                mock.patch("verispec.sandbox._with_prlimit", return_value=["bin"]),
                mock.patch("verispec.sandbox._run_sandboxed", side_effect=lambda _b, w, _c, **_kw: ((Path(w) / "oracle").write_bytes(b"o"), (0, True, None))[1]),
                mock.patch("verispec.sandbox.subprocess.Popen", side_effect=[_FakeWorker(), OSError("spawn failed")]),
                mock.patch("verispec.sandbox._terminate_proc_group", side_effect=lambda p: killed_pids.append(p.pid)),
                mock.patch("verispec.sandbox._safe_wait_killed"),
            ):
                dual_err = sandbox._verify_cpp_rapidcheck_dual(
                    bwrap="bwrap", compiler="g++", source="int f(){return 0;}",
                    worker_source="int main(){return 0;}", harness_source="int main(){return 0;}",
                    compile_flags=["-std=c++17"], rc_inc=[], rc_lib=[], mount_rc=None,
                    compiler_fsize=1024, timeout_seconds=5, run_seconds=2,
                    started=time.perf_counter(), deadline_monotonic=None,
                )
        self.assertEqual(dual_err["status"], "BLOCKED")
        self.assertEqual(killed_pids, [99991])

        # 6. RepoGraph digits in identifiers & Windows command line quoting
        lexed, _ = repograph._scan_cpp_lexical("int eval2(int x) { return sha256_update(x) + 42u; }")
        self.assertIn("eval2", lexed)
        self.assertIn("sha256_update", lexed)
        split_win = repograph._split_windows_command_line(r'clang++.exe -I"C:\Program Files\LLVM\include" -DSTR="a\"b" -c main.cpp')
        self.assertIn(r"-IC:\Program Files\LLVM\include", split_win)
        self.assertIn('-DSTR=a"b', split_win)

        # 7. OracleTrust interval false-positive guard, float normalization, quoted spaces, DERIVED_FROM direction
        nodes_ot = [
            {"node_id": "n1", "node_type": "TEST_ASSERTION", "content": "assert fn(name[1, 2]) == 1.5", "source": "t1", "origin": "user", "validation_state": "VALIDATED"},
            {"node_id": "n2", "node_type": "TEST_ASSERTION", "content": "assert fn(name[3, 4]) == 1.50", "source": "t2", "origin": "user", "validation_state": "VALIDATED"},
        ]
        ot_no_conflict = oracletrust_engine.analyze_provenance_graph(nodes_ot, [])
        self.assertFalse(ot_no_conflict["has_conflicts"])

        nodes_dir = [
            {"node_id": "c_root", "node_type": "CONTRACT", "content": "must clamp >= 0", "source": "spec", "origin": "human_review", "validation_state": "VALIDATED"},
            {"node_id": "d_child", "node_type": "TEST_ASSERTION", "content": "derived check", "source": "t", "origin": "user", "validation_state": "INVALIDATED"},
        ]
        edges_dir = [
            {"relationship_id": "r1", "source_node": "c_root", "target_node": "d_child", "relationship_type": "DERIVED_FROM", "validation_state": "VALIDATED"},
        ]
        ot_dir = oracletrust_engine.analyze_provenance_graph(nodes_dir, edges_dir)
        by_n = {r["node_id"]: r for r in ot_dir["classifications"]}
        self.assertFalse(by_n["c_root"]["transitively_stale"])

        bug_ev = EvidenceCreate(
            node_type=EvidenceType.BUG_REPORT, content="fails on 0", source="b", origin="human_review"
        ).model_copy(update={"validation_state": "VALIDATED"})
        out_inv = SimpleNamespace(relationship_type=RelationType.INVALIDATES, validation_state="VALIDATED", direction="outgoing")
        in_inv = SimpleNamespace(relationship_type=RelationType.INVALIDATES, validation_state="VALIDATED", direction="incoming")
        self.assertEqual(oracletrust.classify_evidence(bug_ev, [out_inv]), oracletrust.EvidenceClass.UNVERIFIED)
        self.assertEqual(oracletrust.classify_evidence(bug_ev, [in_inv]), oracletrust.EvidenceClass.CONTRADICTED)

        # 8. Minimizer expected_unknown when not recomputed
        min_res = minimizer.minimize_test_case(
            {"case_id": "m1", "arguments": [[1, 2, 3]], "expected": 6},
            lambda cand: "assertion_failure" if len(cand["arguments"][0]) >= 1 else None,
        )
        self.assertTrue(min_res["reduced"])
        self.assertTrue(min_res["reduced_case"]["expected_unknown"])
        self.assertIsNone(min_res["reduced_case"]["expected"])
        self.assertEqual(min_res["reduced_case"]["original_expected"], 6)
        self.assertEqual(min_res["oracle_mode"], "expected_unknown_unrecomputed")

        # 9. StrataRoute mandatory tool missing -> UNAVAILABLE + COMPILE_FAILED escalation
        sr_unavail = strataroute.plan_verification(source="int f(){return 0;}", specification_complete=True, time_budget_seconds=120, available_tools={"static"})
        self.assertFalse(sr_unavail["mandatory_checks_satisfied"])
        self.assertEqual(sr_unavail["plan_status"], "UNAVAILABLE")
        esc_cmp = strataroute.escalate_on_failure("COMPILE_FAILED", remaining_budget_seconds=60.0, already_executed={"compile"}, available_tools={"compile", "static", "z3"})
        self.assertIn("static", esc_cmp)

        # 10. TestOracle C++ name collision rejection + domain-aware staggered boundaries
        with self.assertRaises(testoracle.TestOracleError):
            testoracle._specification_fields({"function_name": "div", "parameter_types": ["int", "int"], "return_type": "int"})
        bnd_vecs = testoracle.generate_standard_boundary_inputs({
            "function_name": "add_nonneg",
            "parameter_types": ["int", "int"],
            "return_type": "int",
            "input_domain": "a >= 0, b >= 0",
        })
        self.assertTrue(all(v[0] >= 0 and v[1] >= 0 for v in bnd_vecs), bnd_vecs)
        self.assertTrue(any(v[0] != v[1] for v in bnd_vecs), bnd_vecs)
        self.assertGreaterEqual(len(bnd_vecs), 4)

        # 11. Job pipeline: spec ambiguity filter, prose equivalence, mutation threshold, receipt sandbox_rss & sha digest, Host IPv6/port
        sp_clean, _ = build_spec(SpecCreate(
            title="SumBounded",
            description="Compute sum without duplicate entries.",
            function_name="sum2",
            parameter_types=["int", "int"],
            return_type="int",
            output_contract="Duplicate entries are preserved as-is.",
        ))
        self.assertFalse(any("duplicate" in a.casefold() for a in sp_clean.ambiguity_items))
        drift = detect_contract_drift(
            {"function_name": "sum2", "parameter_types": ["int", "int"], "return_type": "int", "output_contract": "Returns sum of a and b."},
            {"function_name": "sum2", "parameter_types": ["int", "int"], "return_type": "int", "output_contract": "returns sum of a and b"},
        )
        self.assertEqual(drift, [])
        src_demo = "int sum2(int a, int b) { return a + b; }"
        src_hash = hashlib.sha256(src_demo.encode("utf-8")).hexdigest()
        spec_hash = "b" * 64
        with mock.patch.dict(os.environ, {"VERISPEC_MIN_MUTATION_SCORE": "0.5"}):
            acc_status, acc_outcomes = evaluate_job_acceptance(
                checks={"status": "PASS", "source_sha256": src_hash, "specification_sha256": spec_hash},
                ast_lock_result={"status": "SIGNATURE_MATCH", "source_sha256": src_hash, "specification_sha256": spec_hash},
                static_result=None,
                sanitizer_results={},
                test_results={"mutation": {"status": "COMPLETED", "mutation_score": 0.2, "valid_mutants": 5, "source_sha256": src_hash, "specification_sha256": spec_hash}},
                required_checks={"compile", "mutation"},
                expected_source_sha256=src_hash,
                expected_specification_sha256=spec_hash,
            )
        self.assertEqual(acc_status, "PARTIALLY_VERIFIED")
        self.assertEqual(acc_outcomes["mutation"], "LOW_MUTATION_SCORE")

        rec = receipt.finalize_receipt_digest(receipt.build_proof_receipt(
            job_id="j1",
            status="VERIFIED_WITHIN_DECLARED_SCOPE",
            scope="scope",
            specification_hash=spec_hash,
            compile_and_run={"status": "PASS", "resource_measurements": {"peak_process_tree_rss_bytes": 12_345}},
            test_results={"unit": {"status": "PASS", "resource_measurements": {"peak_process_tree_rss_bytes": 67_890}}},
        ))
        self.assertEqual(rec["sandbox_peak_rss_bytes"], 67_890)
        self.assertTrue(rec.get("receipt_sha256"))

        # 12. cli bench-oracletrust exits non-zero when failed != 0
        with mock.patch("verispec.cli.run_oracletrust_microbench", return_value={"passed": 6, "failed": 1}):
            self.assertEqual(cli.main(["bench-oracletrust"]), 1)

        # 13. VeriBench _evaluate_task rejects std::exit(0) without harness completion token + ResourceCoordinator exhaustion
        t1 = veribench_tasks.TASKS[0]
        self.assertNotIn("h1", t1["specification"]["edge_cases"])
        with mock.patch("verispec.veribench_tasks.verify_cpp_translation_units", return_value={"status": "PASS", "stdout": "", "stderr": ""}):
            ev_spoof = veribench_tasks._evaluate_task(t1, t1["corrected_source"])
        self.assertEqual(ev_spoof["status"], "RUN_FAILED")
        self.assertEqual(ev_spoof["failure_kind"], "_MISSING_HARNESS_COMPLETION")

        rc_tight = ResourceCoordinator(minimum_available_bytes=10**16)
        with self.assertRaises(ResourceUnavailable), rc_tight.track("test"):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            app_h = create_app(Path(tmp) / "host.sqlite3")
            with TestClient(app_h) as hc:
                self.assertEqual(hc.get("/api/v1/health", headers={"Host": "::1"}).status_code, 200)
                self.assertEqual(hc.get("/api/v1/health", headers={"Host": "127.0.0.1:999999"}).status_code, 400)

        # 14. Step-1 regressions: AST-Lock missing prlimit fail-closed + untrusted enforcement, RepoGraph empty quoted args,
        # OracleTrust deadline exhaustion, and operator-token dependencies on hardened endpoints.
        from verispec import ast_lock, oracletrust_engine, repograph

        with mock.patch("verispec.ast_lock.os", SimpleNamespace(name="posix", environ=os.environ, getenv=os.getenv)), \
             mock.patch("verispec.ast_lock._resolve_ast_sandbox_policy", return_value=True), \
             mock.patch("verispec.ast_lock._bwrap_ast_available", return_value=True), \
             mock.patch("verispec.ast_lock.find_clangxx", return_value="/usr/bin/clang++"), \
             mock.patch("verispec.ast_lock.shutil.which", return_value=None), \
             mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VERISPEC_ALLOW_NO_PRLIMIT", None)
            os.environ.pop("VERISPEC_ALLOW_UNSANDBOXED_AST", None)
            with self.assertRaises(RuntimeError):
                ast_lock._prepare_ast_limits(["/bin/true"], timeout_seconds=10, require_limits=True)
            with tempfile.NamedTemporaryFile("w", suffix=".cpp", delete=False) as tf:
                tf.write("int id_fn(int x) { return x; }\n")
                tf_path = Path(tf.name)
            try:
                idx_res = ast_lock.index_translation_unit(tf_path, untrusted=True)
                self.assertEqual(idx_res["status"], "UNAVAILABLE")
                self.assertFalse(idx_res["sandbox_confined"])
            finally:
                tf_path.unlink(missing_ok=True)

        self.assertTrue(ast_lock._resolve_ast_sandbox_policy(allow_unsandboxed=True, untrusted=True))
        with tempfile.NamedTemporaryFile("w", suffix=".cpp", delete=False) as tf2:
            tf2.write("int id_fn2(int x) { return x; }\n")
            tf2_path = Path(tf2.name)
        try:
            with mock.patch("verispec.ast_lock._bwrap_ast_available", return_value=False), \
                 mock.patch("verispec.ast_lock.find_clangxx", return_value="/usr/bin/clang++"), \
                 mock.patch.dict(os.environ, {"VERISPEC_ALLOW_UNSANDBOXED_AST": "1"}):
                untrusted_res = ast_lock.index_translation_unit(tf2_path, allow_unsandboxed=True, untrusted=True)
                self.assertEqual(untrusted_res["status"], "UNAVAILABLE")
                self.assertEqual(untrusted_res["execution_mode"], "AST_UNAVAILABLE")
        finally:
            tf2_path.unlink(missing_ok=True)

        empty_quoted = repograph._split_windows_command_line('"" clang.exe "" -DFOO="a\\\\b" -DQ="x\\"y" -DEMPTY="" ""')
        self.assertEqual(empty_quoted, ["", "clang.exe", "", "-DFOO=a\\\\b", '-DQ=x"y', "-DEMPTY=", ""])

        with mock.patch("verispec.testoracle.run_unit_suite", return_value={"status": "PASS", "case_results": [{"case_id": "c1", "status": "PASS"}]}) as mocked_unit, \
             mock.patch("verispec.oracletrust_engine.time.monotonic", side_effect=[100.0, 140.0, 140.0]):
            timeout_fc = oracletrust_engine.run_fault_contamination_experiment(
                specification={"function_name": "f", "parameter_types": ["int"], "return_type": "int"},
                buggy_source="int f(int x){return x;}",
                corrected_source="int f(int x){return x+1;}",
                cases=[{"case_id": "c1", "arguments": [1], "expected": 2}],
                independent_contract_reviewed=True,
                timeout_seconds=10,
            )
            self.assertEqual(timeout_fc["status"], "TIMEOUT")
            self.assertEqual(mocked_unit.call_count, 1)

        with tempfile.TemporaryDirectory() as tmp:
            app_sec = create_app(Path(tmp) / "sec_routes.sqlite3")
            with mock.patch.dict(os.environ, {"VERISPEC_OPERATOR_TOKEN": "op-secret-v4b"}, clear=False):
                with TestClient(app_sec) as sc:
                    for path, body in (
                        ("/api/v1/oracletrust/fault-contamination", {"buggy_compile": True, "corrected_compile": True, "test_on_buggy": "PASS", "test_on_corrected": "FAIL", "exercises_relevant_behavior": True}),
                        ("/api/v1/oracletrust/evaluate", None),
                        ("/api/v1/repair/missing-id/rollback", {"revision": 0}),
                    ):
                        resp = sc.post(path, json=body) if body is not None else sc.post(path)
                        self.assertEqual(resp.status_code, 403, f"Expected 403 for {path}, got {resp.status_code}")

        # 15. Dec-24 multi-audit regressions: strict GGUF BOOL + skipped UTF-8, LibTooling env parsing & flag hardening,
        # StrataRoute accumulator detection, validate_evidence origin preservation & self-loop rejection,
        # and VeriBench probe/provenance/split validation.
        from verispec import strataroute, veribench_experiments

        with tempfile.TemporaryDirectory() as gtmp:
            gt_dir = Path(gtmp)
            bad_bool = gt_dir / "bad_bool.gguf"
            bad_bool.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1)
                + _pack_str("test.flag") + struct.pack("<IB", 7, 2)
            )
            self.assertFalse(inspect_gguf_file(bad_bool)["format_valid"])

            bad_bool_arr = gt_dir / "bad_bool_arr.gguf"
            bad_bool_arr.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1)
                + _pack_str("test.flags") + struct.pack("<IIQ", 9, 7, 2) + b"\x01\x03"
            )
            self.assertFalse(inspect_gguf_file(bad_bool_arr)["format_valid"])

            bad_skip_utf8 = gt_dir / "bad_skip_utf8.gguf"
            bad_skip_utf8.write_bytes(
                GGUF_MAGIC + struct.pack("<IQQ", 3, 0, 1)
                + _pack_str("custom.ignored") + struct.pack("<IQ", 8, 2) + b"\xff\xfe"
            )
            self.assertFalse(inspect_gguf_file(bad_skip_utf8)["format_valid"])

        with mock.patch("verispec.ast_lock.find_libtooling_binary", return_value="/fake/verispec-ast-lock"), \
             mock.patch("verispec.ast_lock._index_with_libtooling", return_value={"status": "PASS", "functions": []}) as mocked_lt, \
             mock.patch.dict(os.environ, {"VERISPEC_DISABLE_LIBTOOLING": "0"}, clear=False):
            with tempfile.NamedTemporaryFile("w", suffix=".cpp", delete=False) as tf3:
                tf3.write("int id3(int x) { return x; }\n")
                tf3_path = Path(tf3.name)
            try:
                res_lt0 = ast_lock.index_translation_unit(tf3_path, allow_unsandboxed=True)
                self.assertEqual(res_lt0["status"], "PASS")
                self.assertEqual(mocked_lt.call_count, 1)
            finally:
                tf3_path.unlink(missing_ok=True)

        sanitized_flags = ast_lock.sanitize_compile_flags(
            ["-Dmain=evil", "-D", "verispec_candidate_main=1", "-Umain", "-I/etc", "-Iinclude", "-DFOO=1"],
            base_dir=None,
        )
        self.assertEqual(sanitized_flags, ["-Iinclude", "-DFOO=1"])

        with mock.patch("verispec.ast_lock.os.path.commonpath", side_effect=ValueError("different drives")):
            self.assertFalse(ast_lock._path_within_roots(Path("C:/a"), [Path("D:/b")]))

        with mock.patch("verispec.ast_lock.index_translation_unit", return_value={"status": "UNAVAILABLE"}) as mocked_idx:
            _ = ast_lock.validate_generated_against_index("int f(int x) { return x; }")
            self.assertTrue(mocked_idx.call_args.kwargs.get("untrusted"))

        accum_sig = strataroute.analyze_risk_signals("int sum_it(int acc, int x) { acc += x; return acc; }", specification_complete=True)
        self.assertIn("arithmetic", accum_sig["risks"])

        with tempfile.TemporaryDirectory() as api_tmp:
            app_ot = create_app(Path(api_tmp) / "ot_origin.sqlite3")
            with TestClient(app_ot) as tc:
                ev_m = tc.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "CONTRACT", "content": "f(1) == 2", "source": "llm", "origin": "model",
                    "validation_state": "UNVERIFIED",
                }).json()
                val_m = tc.post(f"/api/v1/oracletrust/evidence/{ev_m['node_id']}/validate", json={
                    "reviewer": "qa", "review_note": "Verified note preserving original model origin.",
                }).json()
                self.assertEqual(val_m["origin"], "model")
                self_loop = tc.post("/api/v1/oracletrust/relationships", json={
                    "source_node": ev_m["node_id"], "target_node": ev_m["node_id"],
                    "relationship_type": "SUPPORTS", "justification": "invalid self loop",
                })
                self.assertEqual(self_loop.status_code, 422)

        with tempfile.TemporaryDirectory() as vb_tmp:
            vb_root = Path(vb_tmp)
            (vb_root / "src" / "verispec").mkdir(parents=True)
            (vb_root / "benchmarks" / "tasks").mkdir(parents=True)
            (vb_root / "benchmarks" / "results").mkdir(parents=True)
            (vb_root / "src" / "verispec" / "m.py").write_text("x = 1\n", encoding="utf-8")
            (vb_root / "benchmarks" / "tasks" / "t.json").write_text("{}\n", encoding="utf-8")
            (vb_root / "benchmarks" / "results" / "veribench_full_report.json").write_text('{"run":1}', encoding="utf-8")
            with mock.patch("verispec.veribench_experiments.subprocess.check_output", side_effect=["abc123", "", "abc123", ""]):
                h1 = veribench_experiments._repo_provenance(vb_root, allow_dirty=False)["source_hash"]
                (vb_root / "benchmarks" / "results" / "veribench_full_report.json").write_text('{"run":2}', encoding="utf-8")
                h2 = veribench_experiments._repo_provenance(vb_root, allow_dirty=False)["source_hash"]
                self.assertEqual(h1, h2)

        fake_eval = mock.MagicMock()
        fake_eval.evaluate_reference_value.return_value = {"status": "OK", "value": 10}
        fake_eval.run_unit.return_value = {"status": "FAILED_RUNTIME", "case_results": [{"case_id": "probe_case", "status": "NOT_RUN"}]}
        inv_seed = next(
            s for s in range(64)
            if veribench_experiments._probe_category("VS-T1", seed=s) in {"invalidated", "disguised"}
        )
        probe_rt = veribench_experiments._build_contamination_probe(
            {
                "task_id": "VS-T1", "description": "d",
                "specification": {"function_name": "f", "parameter_types": ["int"], "return_type": "int", "output_contract": "c"},
                "visible_examples": [{"case_id": "v1", "arguments": [5], "expected": 10}],
                "input_generator": {"parameters": [{"kind": "integer", "minimum": -10, "maximum": 10}]},
                "corrected_source": "int f(int x) { return x * 2; }",
            },
            seed=inv_seed,
            evaluator=fake_eval,
        )
        self.assertIn(probe_rt["probe_category"], {"invalidated", "disguised"})
        self.assertIsNone(probe_rt["contaminated"])
        self.assertEqual(probe_rt["probe_validity"], "UNVERIFIED")

        for bad_kwargs in ({"splits": ("bogus",)}, {"splits": ()}, {"max_tasks": 0}):
            with self.assertRaises(ValueError):
                veribench_experiments.run_veribench_experiment_suite(mock.MagicMock(), allow_dirty=True, **bad_kwargs)


if __name__ == "__main__":
    unittest.main()
