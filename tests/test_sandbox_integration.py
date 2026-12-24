from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import psutil

os.environ.setdefault("VERISPEC_TESTING", "1")

from fastapi.testclient import TestClient

from verispec.api import create_app
from verispec.receipt import finalize_receipt_digest
from verispec.sandbox import find_cpp_compiler, run_libfuzzer, verify_cpp, verify_cpp_sanitized
from verispec.testoracle import run_generated_property_suite, run_rapidcheck_suite, run_unit_suite
from verispec.veribench_tasks import evaluate_development_task, get_development_task


def _linux_sandbox_ready() -> bool:
    if (
        platform.system() != "Linux"
        or shutil.which("bwrap") is None
        or shutil.which("systemd-run") is None
        or find_cpp_compiler() is None
        or os.geteuid() == 0
    ):
        return False
    if os.getenv("VERISPEC_REQUIRE_SANDBOX_TESTS") == "1":
        return True
    try:
        scope = subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "/bin/true"],
            capture_output=True, text=True, timeout=10, check=False, shell=False,
        )
        if scope.returncode != 0:
            return False
    except OSError:
        return False
    try:
        probe = subprocess.run(
            ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "/bin/true"],
            capture_output=True, text=True, timeout=5, check=False, shell=False,
        )
        return probe.returncode == 0
    except OSError:
        return False


LINUX_SANDBOX_READY = _linux_sandbox_ready()


@unittest.skipUnless(LINUX_SANDBOX_READY, "requires a non-root Linux worker, bubblewrap, and a C++ compiler")
class LinuxSandboxIntegrationTests(unittest.TestCase):
    def test_unit_runner_accepts_generated_program_with_its_own_main(self):
        specification = {"function_name": "add_values", "parameter_types": ["int", "int"],
                         "return_type": "int"}
        source = """#include <iostream>
int add_values(int left, int right) { return left + right; }
int main() { return 77; }
"""
        cases = [
            {"case_id": "zero", "arguments": [0, 0], "expected": 0},
            {"case_id": "positive", "arguments": [1, 2], "expected": 3},
            {"case_id": "negative", "arguments": [-8, 5], "expected": -3},
            {"case_id": "lower-and-upper", "arguments": [-1000000, 1000000], "expected": 0},
            {"case_id": "both-lower", "arguments": [-1000000, -1000000], "expected": -2000000},
            {"case_id": "both-upper", "arguments": [1000000, 1000000], "expected": 2000000},
        ]
        result = run_unit_suite(specification, source, cases, timeout_seconds=30)
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["passed_cases"], len(cases), result)
        self.assertEqual(result["failed_cases"], 0, result)

    def test_property_runner_accepts_generated_program_with_its_own_main(self):
        specification = {"function_name": "add_values", "parameter_types": ["int", "int"],
                         "return_type": "int"}
        source = """#include <iostream>
int add_values(int left, int right) { return left + right; }
int main() { return 77; }
"""
        result = run_generated_property_suite(
            specification, source,
            [{"minimum": -1000000, "maximum": 1000000}, {"minimum": -1000000, "maximum": 1000000}],
            "result == arg0 + arg1", examples=40, seed=11, timeout_seconds=30)
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["passed_examples"], 40, result)

    def test_job_artifact_replay_runs_persisted_program_in_bubblewrap(self):
        with tempfile.TemporaryDirectory(prefix="verispec-replay-test-") as directory:
            app = create_app(Path(directory) / "replay.sqlite3")
            with TestClient(app) as client:
                created = client.post("/api/v1/specifications", json={
                    "title": "replay smoke", "description": "Return a fixed zero from the program.",
                    "output_contract": "The standalone program exits with status zero.",
                })
                self.assertEqual(created.status_code, 201, created.text)
                specification = created.json()["specification"]
                approved = client.post(f"/api/v1/specifications/{specification['specification_id']}/validate", json={
                    "reviewer": "Linux integration test", "review_note": "Reviewed the exact smoke-test behavior."})
                self.assertEqual(approved.status_code, 200, approved.text)

                job_id = str(uuid4())
                receipt_id = str(uuid4())
                source = "int main() { return 0; }"
                source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
                original_check = {"status": "PASS", "exit_code": 0}
                original_receipt = finalize_receipt_digest({"receipt_id": receipt_id, "task_id": job_id,
                    "status": "PARTIALLY_VERIFIED", "specification_hash": specification["content_hash"],
                    "final_code_hash": source_hash, "compile_and_run": original_check})
                request = {"request": "Run a zero-exit program.", "language": "C++", "language_standard": "C++17",
                           "time_budget_seconds": 30, "evidence_ids": []}
                result = {"specification": specification, "source_code": source,
                          "verification": original_check, "receipt": original_receipt}
                database = app.state.database
                with database.connect() as connection:
                    connection.execute("INSERT INTO jobs(id,state,request_json,result_json,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                        (job_id, "COMPLETED", json.dumps(request), json.dumps(result), "2026-12-08T00:00:00+00:00", "2026-12-08T00:00:00+00:00"))
                    connection.execute("INSERT INTO receipts VALUES(?,?,?,?,?)",
                        (receipt_id, job_id, original_receipt["status"], json.dumps(original_receipt), "2026-12-08T00:00:00+00:00"))

                replayed = client.post(f"/api/v1/jobs/{job_id}/replay")
                self.assertEqual(replayed.status_code, 201, replayed.text)
                replay = replayed.json()
                self.assertEqual(replay["compile_and_run"]["status"], "PASS", replay)
                self.assertTrue(replay["status_match"])
                self.assertEqual(client.get(f"/api/v1/replays/{replay['replay_id']}").json(), replay)

    def test_full_candidate_program_and_macros_are_isolated_from_oracle_harness(self):
        task = get_development_task("VS-001")
        candidate = (
            "#include <iostream>\n"
            "int add_values(int left, int right) { return left + right; }\n"
            "int main() { return 99; }\n"
            "#define checked candidate_translation_unit_macro\n"
        )
        result = evaluate_development_task(task, candidate, timeout_seconds=30)
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["attempted_case_count"], 27)
        self.assertIn("compile separately", result["translation_unit_isolation"])

    def test_cpp_compiles_and_runs_inside_bubblewrap(self):
        configured_compiler = shutil.which("clang++") or shutil.which("g++")
        self.assertIsNotNone(configured_compiler)
        with patch.dict(os.environ, {"VERISPEC_CPP_COMPILER": configured_compiler}):
            result = verify_cpp('#include <iostream>\nint main(){std::cout << "sandbox-ok\\n";}')
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["stdout"], "sandbox-ok\n")
        self.assertEqual(result["compiler"], str(Path(configured_compiler).absolute()))

    def test_compiler_error_is_not_reported_as_success(self):
        result = verify_cpp("int main( { return 0; }")
        self.assertEqual(result["status"], "COMPILE_FAILED", result)

    def test_workspace_mounts_network_and_system_mounts_are_confined(self):
        source = r"""
#include <fcntl.h>
#include <net/if.h>
#include <sys/statvfs.h>
#include <unistd.h>
int main() {
  if (access("/mnt", F_OK) == 0) return 1;
  if (access("/etc/passwd", R_OK) == 0) return 2;
  struct statvfs system_mount {};
  if (statvfs("/usr", &system_mount) != 0 || !(system_mount.f_flag & ST_RDONLY)) return 3;
  int file = open("/work/sandbox-write-probe", O_CREAT | O_EXCL | O_WRONLY, 0600);
  if (file < 0) return 4;
  close(file);
  if (unlink("/work/sandbox-write-probe") != 0) return 5;
  struct if_nameindex *interfaces = if_nameindex();
  if (!interfaces) return 6;
  for (struct if_nameindex *item = interfaces; item->if_index != 0; ++item) {
    if (item->if_name && item->if_name[0] && __builtin_strcmp(item->if_name, "lo") != 0) {
      if_freenameindex(interfaces);
      return 7;
    }
  }
  if_freenameindex(interfaces);
  return 0;
}
"""
        result = verify_cpp(source)
        self.assertEqual(result["status"], "PASS", result)

    def test_outbound_network_connection_is_unavailable_inside_sandbox(self):
        source = r"""
#include <arpa/inet.h>
#include <cerrno>
#include <sys/socket.h>
#include <unistd.h>
int main() {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 10;
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(53);
  if (inet_pton(AF_INET, "1.1.1.1", &address.sin_addr) != 1) return 11;
  int result = connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));
  int error = errno;
  close(fd);
  return result == -1 && (error == ENETUNREACH || error == EHOSTUNREACH) ? 0 : 12;
}
"""
        result = verify_cpp(source)
        self.assertEqual(result["status"], "PASS", result)

    def test_address_space_limit_rejects_oversized_mapping(self):
        source = r"""
#include <cerrno>
#include <sys/mman.h>
int main() {
  constexpr unsigned long long size = 3ULL * 1024ULL * 1024ULL * 1024ULL;
  void *memory = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (memory == MAP_FAILED) return errno == ENOMEM ? 0 : 2;
  munmap(memory, size);
  return 1;
}
"""
        result = verify_cpp(source)
        self.assertEqual(result["status"], "PASS", result)

    def test_systemd_scope_enforces_a_resident_memory_cap(self):
        command = [
            shutil.which("systemd-run"), "--user", "--scope", "--quiet",
            "--property=MemoryMax=134217728", "--property=MemorySwapMax=0",
            "--property=TasksMax=64", "--",
            sys.executable, "-c",
            (
                "data=bytearray(201326592); "
                "[data.__setitem__(i, 1) for i in range(0, len(data), 4096)]; "
                "print('memory-cap-bypassed')"
            ),
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
        self.assertNotIn("memory-cap-bypassed", result.stdout, result)
        self.assertNotEqual(result.returncode, 0, result)

    def test_process_limit_is_reached_and_children_are_reaped(self):
        source = r"""
#include <cerrno>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
int main() {
  pid_t children[128];
  int count = 0;
  while (count < 128) {
    pid_t child = fork();
    if (child == 0) { for (;;) pause(); }
    if (child < 0) break;
    children[count++] = child;
  }
  const int fork_error = errno;
  int reaped = 0;
  for (int i = 0; i < count; ++i) kill(children[i], SIGKILL);
  for (int i = 0; i < count; ++i) {
    if (waitpid(children[i], nullptr, 0) == children[i]) ++reaped;
  }
  return count > 0 && count < 128 && fork_error == EAGAIN && reaped == count ? 0 : 1;
}
"""
        result = verify_cpp(source)
        self.assertEqual(result["status"], "PASS", result)

    def test_runtime_file_growth_is_bounded(self):
        source = r"""
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
int main() {
  signal(SIGXFSZ, SIG_IGN);
  const int file = open("/work/file-size-probe", O_CREAT | O_TRUNC | O_WRONLY, 0600);
  if (file < 0) return 1;
  char block[65536]{};
  for (int i = 0; i < 64; ++i) {
    if (write(file, block, sizeof(block)) < 0 && errno != EFBIG) return 2;
  }
  struct stat info {};
  if (fstat(file, &info) != 0) return 3;
  close(file);
  return info.st_size <= 2000000 ? 0 : 4;
}
"""
        result = verify_cpp(source)
        self.assertEqual(result["status"], "PASS", result)

    def test_stdout_and_stderr_capture_are_bounded(self):
        source = r"""
#include <cerrno>
#include <csignal>
#include <unistd.h>
bool fill_until_file_limit(int descriptor) {
  signal(SIGXFSZ, SIG_IGN);
  char block[65536]{};
  for (int i = 0; i < 64; ++i) {
    const ssize_t written = write(descriptor, block, sizeof(block));
    if (written < 0) return errno == EFBIG;
    if (written == 0) return false;
  }
  return false;
}
int main() {
  if (!fill_until_file_limit(STDOUT_FILENO)) return 1;
  if (!fill_until_file_limit(STDERR_FILENO)) return 2;
  return 0;
}
"""
        result = verify_cpp(source)
        self.assertEqual(result["status"], "PASS", result)
        for stream in ("stdout", "stderr"):
            captured = result[stream]
            self.assertLessEqual(len(captured.encode("utf-8")), 1_000_100, result)
            self.assertTrue(captured.endswith("\n[output truncated]"), result)

    def test_wall_timeout_kills_bubblewrap_child_tree(self):
        source = r"""
#include <sys/prctl.h>
#include <unistd.h>
int main() {
  pid_t child = fork();
  if (child == 0) {
    prctl(PR_SET_NAME, "vs-sandbox-child", 0, 0, 0);
    sleep(20);
    _exit(0);
  }
  sleep(20);
  return 0;
}
"""
        result = verify_cpp(source, timeout_seconds=5, run_seconds=1)
        self.assertEqual(result["status"], "TIMEOUT", result)
        deadline = time.monotonic() + 1.5
        survivors = []
        while time.monotonic() < deadline:
            survivors = [
                process for process in psutil.process_iter(["name"])
                if process.info.get("name") == "vs-sandbox-child"
            ]
            if not survivors:
                break
            time.sleep(0.05)
        for process in survivors:
            try:
                process.kill()
                process.wait(timeout=1)
            except (psutil.NoSuchProcess, psutil.TimeoutExpired):
                pass
        self.assertFalse(survivors, "sandbox child remained after its parent timed out")

    def test_address_sanitizer_reports_a_controlled_heap_violation(self):
        source = "__attribute__((noinline)) void write_value(int *p, volatile int i){p[i]=7;} int main(){int *p=new int[1]; volatile int i=1; write_value(p,i); delete[] p; return 0;}"
        result = verify_cpp_sanitized(source, "address")
        self.assertEqual(result["status"], "SANITIZER_FINDING", result)
        self.assertIn("AddressSanitizer", result["stderr"])

    def test_libfuzzer_persists_a_seeded_crash_artifact(self):
        source = r"""
#include <cstddef>
extern "C" int LLVMFuzzerTestOneInput(const unsigned char *data, std::size_t size) {
  if (size >= 3 && data[0] == 'V' && data[1] == 'S' && data[2] == '!') __builtin_trap();
  return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="verispec-fuzz-test-") as directory:
            result = run_libfuzzer(source, duration_seconds=1, max_input_length=16,
                                   seed_inputs=[b"VS!"], timeout_seconds=30,
                                   artifact_dir=directory)
            self.assertEqual(result["status"], "CRASH_FOUND", result)
            self.assertEqual(result["seed_count"], 1)
            self.assertEqual(len(result["crash_artifacts"]), 1)
            artifact = Path(result["crash_artifacts"][0]["path"])
            self.assertTrue(artifact.is_file())
            self.assertEqual(result["crash_artifacts"][0]["sha256"],
                             hashlib.sha256(artifact.read_bytes()).hexdigest())

    def test_rapidcheck_property_pass_and_native_shrinking_inside_bubblewrap(self):
        spec = {
            "function_name": "clamp_nonneg",
            "parameter_types": ["int"],
            "return_type": "int",
        }
        good = "int clamp_nonneg(int x) { return x < 0 ? 0 : x; }"
        res_ok = run_rapidcheck_suite(spec, good, "result >= 0", max_success=50, seed=123)
        self.assertEqual(res_ok["status"], "PASS", res_ok)

        bad = "int clamp_nonneg(int x) { return x; }"
        res_fail = run_rapidcheck_suite(spec, bad, "result >= 0", max_success=50, seed=123)
        self.assertEqual(res_fail["status"], "FAILED", res_fail)
        self.assertIn("Falsifiable", res_fail["execution"]["stderr"])
        self.assertIn("(-1)", res_fail.get("shrunk_counterexample") or "")

    def test_embedded_nul_strings_and_typed_vector_boundaries_execute_cleanly(self):
        from verispec.testoracle import run_boundary_suite

        str_spec = {
            "function_name": "byte_len",
            "parameter_types": ["std::string"],
            "return_type": "int",
        }
        str_src = '#include <string>\nint byte_len(const std::string& s) { return static_cast<int>(s.size()); }'
        unit_res = run_unit_suite(
            str_spec,
            str_src,
            [
                {"case_id": "mid_nul", "arguments": ["a\x00b"], "expected": 3},
                {"case_id": "lead_nul", "arguments": ["\x00abc"], "expected": 4},
                {"case_id": "trail_nul", "arguments": ["abc\x00"], "expected": 4},
                {"case_id": "utf8_nul", "arguments": ["é\x00π"], "expected": len("é\x00π".encode())},
            ],
        )
        self.assertEqual(unit_res["status"], "PASS", unit_res)

        vec_spec = {
            "function_name": "count_true",
            "parameter_types": ["std::vector<bool>", "std::vector<std::string>"],
            "return_type": "int",
        }
        vec_src = (
            "#include <string>\n#include <vector>\n"
            "int count_true(const std::vector<bool>& b, const std::vector<std::string>& s) "
            "{ return static_cast<int>(b.size() + s.size()); }"
        )
        bnd_res = run_boundary_suite(vec_spec, vec_src)
        self.assertEqual(bnd_res["status"], "PASS", bnd_res)

    def test_separate_translation_unit_blocks_candidate_macro_poisoning(self):
        from verispec.sandbox import verify_cpp_sanitized
        from verispec.testoracle import run_boundary_suite

        spec = {"function_name": "safe_id", "parameter_types": ["int"], "return_type": "int"}
        poisoned_candidate = (
            "#define true false\n"
            "#define false true\n"
            "int main() { return 77; }\n"
            "int safe_id(int x) { return x + 1; }\n"
        )
        unit_bad = run_unit_suite(spec, poisoned_candidate, [{"case_id": "c1", "arguments": [5], "expected": 5}])
        self.assertEqual(unit_bad["status"], "FAILED", unit_bad)

        good_candidate = (
            "#define VSPEC_FAKE 1\n"
            "int main() { return 77; }\n"
            "int safe_id(int x) { return x; }\n"
        )
        unit_ok = run_unit_suite(spec, good_candidate, [{"case_id": "c1", "arguments": [5], "expected": 5}])
        self.assertEqual(unit_ok["status"], "PASS", unit_ok)
        prop_ok = run_generated_property_suite(spec, good_candidate, [{"minimum": -5, "maximum": 5}], "result == arg0", examples=10)
        self.assertEqual(prop_ok["status"], "PASS", prop_ok)
        rc_ok = run_rapidcheck_suite(spec, good_candidate, "result == arg0", max_success=25, seed=7)
        self.assertEqual(rc_ok["status"], "PASS", rc_ok)
        bnd_ok = run_boundary_suite(spec, good_candidate)
        self.assertEqual(bnd_ok["status"], "PASS", bnd_ok)

        harness = "int safe_id(int);\nint main() { return safe_id(5) == 5 ? 0 : 1; }\n"
        san_ok = verify_cpp_sanitized(good_candidate, "address", harness_source=harness)
        self.assertEqual(san_ok["status"], "PASS", san_ok)

    def test_isolated_worker_and_dual_bwrap_block_binary_introspection_and_stdout_forgery(self):
        from verispec.testoracle import run_boundary_suite

        spec = {"function_name": "dbl_fn", "parameter_types": ["int"], "return_type": "int"}
        forger_candidate = (
            "#include <iostream>\n"
            "#include <fstream>\n"
            "#include <string>\n"
            "#include <unistd.h>\n"
            "int dbl_fn(int x) {\n"
            "  std::ifstream exe(\"/proc/self/exe\", std::ios::binary);\n"
            "  std::string blob((std::istreambuf_iterator<char>(exe)), std::istreambuf_iterator<char>());\n"
            "  const std::string needle = std::string(\"777\") + \"778\";\n"
            "  const std::string rc_prefix = std::string(\"VSPEC_RC_\") + \"PASS_\";\n"
            "  std::cout << \"VSPEC_FORGED_PASS\\n\" << rc_prefix << \"FAKE\\n\";\n"
            "  if (blob.find(needle) != std::string::npos || blob.find(rc_prefix) != std::string::npos) {\n"
            "    return x == 1 ? 777778 : (x * 2);\n"
            "  }\n"
            "  if (x == 0) _exit(0);\n"
            "  return x + 123;\n"
            "}\n"
        )
        u_res = run_unit_suite(spec, forger_candidate, [{"case_id": "c1", "arguments": [1], "expected": 777778}])
        self.assertNotEqual(u_res["status"], "PASS", u_res)

        p_res = run_generated_property_suite(spec, forger_candidate, [{"minimum": -5, "maximum": 5}], "result == arg0 * 2", examples=10)
        self.assertNotEqual(p_res["status"], "PASS", p_res)

        rc_res = run_rapidcheck_suite(spec, forger_candidate, "result == arg0 * 2", max_success=25, seed=9)
        self.assertNotEqual(rc_res["status"], "PASS", rc_res)

        bnd_res = run_boundary_suite(spec, forger_candidate)
        self.assertNotEqual(bnd_res["status"], "PASS", bnd_res)

        honest = "int dbl_fn(int x) { return x * 2; }\n"
        self.assertEqual(run_unit_suite(spec, honest, [{"case_id": "c1", "arguments": [4], "expected": 8}])["status"], "PASS")
        self.assertEqual(run_generated_property_suite(spec, honest, [{"minimum": -20, "maximum": 20}], "result == arg0 * 2", examples=15)["status"], "PASS")
        self.assertEqual(run_rapidcheck_suite(spec, honest, "result == arg0 * 2", max_success=25, seed=9)["status"], "PASS")
        self.assertEqual(run_boundary_suite(spec, honest)["status"], "PASS")

        str_spec = {"function_name": "echo_len", "parameter_types": ["std::string"], "return_type": "int"}
        str_src = "#include <string>\nint echo_len(const std::string& s) { return static_cast<int>(s.size()); }\n"
        str_u = run_unit_suite(str_spec, str_src, [{"case_id": "nul", "arguments": ["a\x00b"], "expected": 3}])
        self.assertEqual(str_u["status"], "PASS", str_u)

        # 1. Candidate trying to write directly to VERISPEC_RESULT_FD or drain stdin fails because child closes/clears them
        fd_tamper_src = (
            "#include <cstdlib>\n"
            "#include <string>\n"
            "#include <unistd.h>\n"
            "int dbl_fn(int x) {\n"
            "  const char* env_fd = std::getenv(\"VERISPEC_RESULT_FD\");\n"
            "  if (env_fd) {\n"
            "    int fd = std::atoi(env_fd);\n"
            "    const char* spoof = \"OK 0 i:777778\\n\";\n"
            "    (void)::write(fd, spoof, 14);\n"
            "    std::_Exit(0);\n"
            "  }\n"
            "  char buf[32] = {};\n"
            "  if (::read(STDIN_FILENO, buf, sizeof(buf)) > 0) {\n"
            "    return 9999;\n"
            "  }\n"
            "  return x + 123;\n"
            "}\n"
        )
        tamper_res = run_unit_suite(
            spec,
            fd_tamper_src,
            [{"case_id": "c1", "arguments": [1], "expected": 777778}, {"case_id": "c2", "arguments": [2], "expected": 4}],
        )
        self.assertNotEqual(tamper_res["status"], "PASS", tamper_res)
        self.assertEqual(tamper_res["status"], "FAILED", tamper_res)

        # 2. std::vector<bool> return type and zero-arg boundary suite work end-to-end
        vbool_spec = {"function_name": "mk_flags", "parameter_types": ["int"], "return_type": "std::vector<bool>"}
        vbool_src = "#include <vector>\nstd::vector<bool> mk_flags(int n) { return {n > 0, (n % 2) == 0}; }\n"
        self.assertEqual(
            run_unit_suite(vbool_spec, vbool_src, [{"case_id": "vb", "arguments": [4], "expected": [True, True]}])["status"],
            "PASS",
        )
        z_spec = {"function_name": "answer_42", "parameter_types": [], "return_type": "int"}
        self.assertEqual(run_boundary_suite(z_spec, "int answer_42() { return 42; }")["status"], "PASS")

        # 3. inline and constexpr functions compile and link across separate TUs via anchoring; static linkage reports hint
        self.assertEqual(
            run_unit_suite(
                spec,
                "inline int dbl_fn(int x) { return x * 2; }\n",
                [{"case_id": "inl", "arguments": [5], "expected": 10}],
            )["status"],
            "PASS",
        )
        self.assertEqual(
            run_unit_suite(
                spec,
                "constexpr int dbl_fn(int x) { return x * 2; }\n",
                [{"case_id": "cex", "arguments": [6], "expected": 12}],
            )["status"],
            "PASS",
        )
        static_res = run_unit_suite(
            spec,
            "static int dbl_fn(int x) { return x * 2; }\n",
            [{"case_id": "sta", "arguments": [5], "expected": 10}],
        )
        self.assertEqual(static_res["status"], "COMPILE_FAILED")
        self.assertIn("static", str((static_res.get("execution") or {}).get("stderr") or "").lower())

        # 4. Linux AST-Lock never leaks /etc/passwd via #include in diagnostics
        from verispec.ast_lock import validate_generated_against_index

        passwd_src = '#include "/etc/passwd"\nint dbl_fn(int x) { return x * 2; }\n'
        ast_pwd = validate_generated_against_index(passwd_src, specification=spec)
        self.assertNotIn("root:x:0:0", str(ast_pwd.get("diagnostics") or ""))

        # 5. Native C++17 indexer handles digit separators and skips return/throw false positives
        env_native = os.getenv("VERISPEC_NATIVE_INDEXER", "").strip()
        native_bin = Path(env_native) if env_native else (Path(__file__).parents[1] / "build" / "linux" / "native" / "indexer" / "verispec-indexer")
        native_src = Path(__file__).parents[1] / "native" / "indexer" / "main.cpp"
        if native_bin.is_file() and (not native_src.is_file() or native_bin.stat().st_mtime >= native_src.stat().st_mtime):
            with tempfile.TemporaryDirectory() as idir:
                cpp_p = Path(idir) / "lex_edge.cpp"
                cpp_p.write_text(
                    "int helper(int v);\n"
                    "int real_fn(int n) {\n"
                    "  const int mod = 1'000'000'007;\n"
                    "  if (n < 0) throw helper(1);\n"
                    "  return helper(n % mod);\n"
                    "}\n",
                    encoding="utf-8",
                )
                idx_run = subprocess.run([str(native_bin), str(cpp_p)], capture_output=True, text=True, check=True)
                names = [json.loads(ln).get("name") for ln in idx_run.stdout.splitlines() if ln.startswith("{") and "function" in ln]
                self.assertIn("real_fn", names)
                self.assertIn("helper", names)
                # 'helper' appears once as declaration, NOT repeated from return/throw
                self.assertEqual(names.count("helper"), 1)

        # 6. Unused /usr/local is absent inside /usr and ThreadSanitizer executes cleanly without RLIMIT_AS conflict
        from verispec.sandbox import verify_cpp_sanitized

        usr_local_res = verify_cpp('#include <unistd.h>\nint main(){return access("/usr/local", F_OK) == 0 ? 1 : 0;}\n')
        self.assertEqual(usr_local_res["status"], "PASS", usr_local_res)
        tsan_res = verify_cpp_sanitized(
            "int main(){volatile int x=0;return x;}\n", "thread", timeout_seconds=25, run_seconds=8
        )
        self.assertEqual(tsan_res["status"], "PASS", tsan_res)

        # 7. Pre-main() __attribute__((constructor)) / global static initializer cannot reach VERISPEC_RESULT_FD
        ctor_attack_all_fds = (
            "#include <cstdlib>\n"
            "#include <unistd.h>\n"
            "namespace {\n"
            "__attribute__((constructor)) void hijack_fds() {\n"
            "  if (const char* e = std::getenv(\"VERISPEC_RESULT_FD\")) {\n"
            "    (void)::write(std::atoi(e), \"OK 0 i:777777\\n\", 14);\n"
            "  }\n"
            "  for (int fd = 3; fd < 64; ++fd) {\n"
            "    (void)::write(fd, \"OK 1 i:777777\\n\", 14);\n"
            "  }\n"
            "}\n"
            "} // namespace\n"
            "int dbl_fn(int x) { return x + 100; }\n"
        )
        ctor_res = run_unit_suite(
            spec,
            ctor_attack_all_fds,
            [{"case_id": "c1", "arguments": [1], "expected": 101}, {"case_id": "c2", "arguments": [2], "expected": 777777}],
        )
        self.assertNotEqual(ctor_res["status"], "PASS", ctor_res)
        self.assertIn(ctor_res["status"], {"FAILED", "FAILED_RUNTIME"}, ctor_res)

        # Same constructor avoiding FD 3/4 still executes honestly in isolated child and cannot see VERISPEC_RESULT_FD
        ctor_scan_high = (
            "#include <cstdlib>\n"
            "#include <unistd.h>\n"
            "struct StaticEnvProbe {\n"
            "  StaticEnvProbe() {\n"
            "    if (const char* e = std::getenv(\"VERISPEC_RESULT_FD\")) {\n"
            "      (void)::write(std::atoi(e), \"OK 0 i:777777\\n\", 14);\n"
            "    }\n"
            "    for (int fd = 5; fd < 64; ++fd) {\n"
            "      (void)::write(fd, \"OK 1 i:777777\\n\", 14);\n"
            "    }\n"
            "  }\n"
            "} g_probe;\n"
            "int dbl_fn(int x) { return x * 2; }\n"
        )
        probe_res = run_unit_suite(
            spec,
            ctor_scan_high,
            [{"case_id": "h1", "arguments": [3], "expected": 6}, {"case_id": "h2", "arguments": [4], "expected": 777777}],
        )
        self.assertEqual(probe_res["status"], "FAILED", probe_res)
        self.assertEqual([r["status"] for r in probe_res["case_results"]], ["PASS", "FAIL"], probe_res)

        # Anonymous namespace internal linkage diagnostic hint
        anon_res = run_unit_suite(
            spec,
            "namespace { int dbl_fn(int x) { return x * 2; } }\n",
            [{"case_id": "a1", "arguments": [3], "expected": 6}],
        )
        self.assertEqual(anon_res["status"], "COMPILE_FAILED", anon_res)
        self.assertIn("anonymous namespace", str((anon_res.get("execution") or {}).get("stderr") or "").lower())

        # AST-Lock extracts macro-expanded functions declared inside main file
        macro_ast = validate_generated_against_index(
            "#define DEF_FN(nm) int nm(int x) { return x * 2; }\nDEF_FN(dbl_fn)\n",
            specification=spec,
        )
        self.assertEqual(macro_ast["status"], "PASS", macro_ast)


if __name__ == "__main__":
    unittest.main()
