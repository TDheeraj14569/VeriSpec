from __future__ import annotations

import os
import platform
import shutil
import hashlib
import subprocess
import tempfile
import time
from dataclasses import dataclass, asdict
from pathlib import Path


COMPILER_FILE_SIZE_LIMIT = 64 * 1024 * 1024
RUNTIME_FILE_SIZE_LIMIT = 2_000_000
SANDBOX_MEMORY_LIMIT = 2_000_000_000
SANITIZER_ADDRESS_SPACE_LIMIT = 64 * 1024**4


@dataclass
class RunResult:
    status: str
    reason: str
    return_code: int | None = None
    elapsed_seconds: float | None = None
    stdout: str = ""
    stderr: str = ""
    compiler: str | None = None
    compile_flags: list[str] | None = None
    sanitizer: str | None = None


def _read_limited(path: Path, limit: int = 1_000_000) -> str:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    suffix = "\n[output truncated]" if len(data) > limit else ""
    return data[:limit].decode("utf-8", errors="replace") + suffix


def _is_bubblewrap_error(path: Path) -> bool:
    try:
        return any(line.lstrip().startswith("bwrap:") for line in path.read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return False


def _limits(cpu_seconds: int, file_size_bytes: int = RUNTIME_FILE_SIZE_LIMIT,
            address_space_bytes: int = SANDBOX_MEMORY_LIMIT):
    def apply() -> None:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
        resource.setrlimit(resource.RLIMIT_AS, (address_space_bytes, address_space_bytes))
        # RLIMIT_NPROC is UID-wide on Linux and can prevent bubblewrap itself
        # from starting when other worker processes already use that UID.
        # TasksMax below supplies a per-invocation process limit instead.
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_size_bytes, file_size_bytes))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return apply


def _sandbox_prefix(bwrap: str, work: Path, *, memory_scope: bool = True,
                    rapidcheck_root: Path | None = None) -> list[str]:
    args = [bwrap, "--die-with-parent", "--unshare-all", "--new-session", "--ro-bind", "/usr", "/usr"]
    for system_path in ("/bin", "/lib", "/lib64"):
        if Path(system_path).exists():
            args += ["--ro-bind", system_path, system_path]
    if rapidcheck_root and rapidcheck_root.is_dir():
        args += ["--ro-bind", str(rapidcheck_root), "/opt/rapidcheck"]
    sandbox = args + ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
                      "--bind", str(work), "/work", "--chdir", "/work", "--clearenv",
                      "--setenv", "PATH", "/usr/bin:/bin"]
    if not memory_scope:
        return sandbox
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        raise FileNotFoundError("systemd-run is required to cap sanitizer/fuzzer memory")
    return [systemd_run, "--user", "--scope", "--quiet",
            f"--property=MemoryMax={SANDBOX_MEMORY_LIMIT}", "--property=MemorySwapMax=0",
            "--property=TasksMax=64",
            "--", *sandbox]


def _is_resource_scope_error(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        return any(marker in text for marker in (
            "Failed to connect to bus", "Failed to create transient scope",
            "Failed to set unit properties", "systemd-run: error:",
            "Failed to start transient scope unit",
        ))
    except OSError:
        return False


def _sanitizer_initialization_failed(stderr: str) -> bool:
    return any(marker in stderr for marker in (
        "AddressSanitizer failed to allocate", "ReserveShadowMemoryRange failed",
        "Shadow memory range interleaves", "FATAL: ThreadSanitizer: unexpected memory mapping",
    ))


def find_cpp_compiler() -> str | None:
    """Return the configured compiler or the first supported compiler on PATH."""
    configured = os.getenv("VERISPEC_CPP_COMPILER", "").strip()
    if configured:
        path = Path(configured).expanduser()
        # Keep the compiler-driver name (notably clang++ vs clang). These are
        # often symlinks to one binary, and Clang selects C++ standard-library
        # linking from argv[0]. Resolving the symlink silently changes drivers.
        return str(path.absolute()) if path.is_file() else None
    return shutil.which("clang++") or shutil.which("g++") or shutil.which("c++")


def verify_cpp(source: str, *, timeout_seconds: int = 15, run_seconds: int = 3) -> dict:
    """Compile in a private temp directory; run only inside Linux bubblewrap and non-root."""
    configured = os.getenv("VERISPEC_CPP_COMPILER", "").strip()
    compiler = find_cpp_compiler()
    if not compiler:
        reason = ("VERISPEC_CPP_COMPILER points to a missing file." if configured
                  else "No C++ compiler is installed or available on PATH.")
        return asdict(RunResult("BLOCKED", reason))
    if platform.system() != "Linux":
        return asdict(RunResult("BLOCKED", "Execution is fail-closed: VeriSpec currently requires Linux bubblewrap isolation; Windows/WSL isolation is not configured."))
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return asdict(RunResult("BLOCKED", "Execution is fail-closed: bubblewrap is not installed."))
    if not shutil.which("systemd-run"):
        return asdict(RunResult("BLOCKED", "Execution is fail-closed without a systemd user scope for per-run memory and process limits."))
    if os.geteuid() == 0:
        return asdict(RunResult("BLOCKED", "Execution is fail-closed when the sandbox worker runs as root."))
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="verispec-") as temp:
        work = Path(temp)
        source_path = work / "main.cpp"
        out_path, err_path = work / "stdout.log", work / "stderr.log"
        compile_out, compile_err = work / "compile.stdout", work / "compile.stderr"
        source_path.write_text(source, encoding="utf-8")
        compile_args = [compiler, "-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0",
                        "/work/main.cpp", "-o", "/work/program"]
        try:
            with compile_out.open("wb") as out, compile_err.open("wb") as err:
                compiled = subprocess.run(_sandbox_prefix(bwrap, work) + compile_args, cwd=work,
                                           stdout=out, stderr=err, timeout=timeout_seconds,
                                           check=False, shell=False,
                                           preexec_fn=_limits(timeout_seconds, COMPILER_FILE_SIZE_LIMIT))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Compilation exceeded its timeout.", compiler=compiler))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed compiler could not start ({type(exc).__name__}).", compiler=compiler))
        if compiled.returncode and _is_resource_scope_error(compile_err):
            return asdict(RunResult("BLOCKED", "systemd could not establish the sandbox resource scope.",
                                    compiled.returncode, time.perf_counter()-started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler))
        if compiled.returncode and _is_bubblewrap_error(compile_err):
            return asdict(RunResult("BLOCKED", "bubblewrap could not establish the requested isolation.",
                                    compiled.returncode, time.perf_counter()-started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler))
        if compiled.returncode:
            return asdict(RunResult("COMPILE_FAILED", "Compiler rejected the source.", compiled.returncode,
                                    time.perf_counter()-started, _read_limited(compile_out),
                                    _read_limited(compile_err), compiler))
        try:
            with out_path.open("wb") as out, err_path.open("wb") as err:
                run = subprocess.run(_sandbox_prefix(bwrap, work) + ["/work/program"], cwd=work,
                                     stdout=out, stderr=err, timeout=run_seconds, check=False,
                                     shell=False, preexec_fn=_limits(run_seconds))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Sandboxed program exceeded its runtime limit.", elapsed_seconds=time.perf_counter()-started, compiler=compiler))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed program could not start ({type(exc).__name__}).",
                                    elapsed_seconds=time.perf_counter()-started, compiler=compiler))
        if run.returncode and _is_resource_scope_error(err_path):
            return asdict(RunResult("BLOCKED", "systemd could not establish the sandbox resource scope.",
                                    run.returncode, time.perf_counter()-started,
                                    _read_limited(out_path), _read_limited(err_path), compiler))
        if run.returncode and _is_bubblewrap_error(err_path):
            return asdict(RunResult("BLOCKED", "bubblewrap could not establish the requested isolation.",
                                    run.returncode, time.perf_counter()-started,
                                    _read_limited(out_path), _read_limited(err_path), compiler))
        return asdict(RunResult("PASS" if run.returncode == 0 else "RUN_FAILED",
                                "Sandboxed process exited." if run.returncode == 0 else "Sandboxed process returned nonzero.",
                                run.returncode, time.perf_counter()-started,
                                _read_limited(out_path), _read_limited(err_path), compiler,
                                ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0"]))


def verify_cpp_translation_units(candidate_source: str, harness_source: str, *,
                                 timeout_seconds: int = 30, run_seconds: int = 10) -> dict:
    """Build a candidate and its oracle/test harness as separate sandboxed translation units."""
    configured = os.getenv("VERISPEC_CPP_COMPILER", "").strip()
    compiler = find_cpp_compiler()
    if not compiler:
        reason = ("VERISPEC_CPP_COMPILER points to a missing file." if configured
                  else "No C++ compiler is installed or available on PATH.")
        return asdict(RunResult("BLOCKED", reason))
    if platform.system() != "Linux":
        return asdict(RunResult("BLOCKED", "Execution is fail-closed: Linux bubblewrap isolation is required."))
    bwrap = shutil.which("bwrap")
    if not bwrap or os.geteuid() == 0:
        return asdict(RunResult("BLOCKED", "Execution is fail-closed without non-root bubblewrap."))
    if not shutil.which("systemd-run"):
        return asdict(RunResult("BLOCKED", "Execution is fail-closed without a systemd user scope for per-run limits."))
    if not 1 <= timeout_seconds <= 120 or not 1 <= run_seconds <= 30:
        raise ValueError("Translation-unit verification timeout is outside the allowed range.")

    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="verispec-task-") as temporary:
        work = Path(temporary)
        (work / "candidate.cpp").write_text(candidate_source, encoding="utf-8")
        (work / "harness.cpp").write_text(harness_source, encoding="utf-8")
        steps = [
            ("candidate compilation", [compiler, "-std=c++17", "-Wall", "-Wextra", "-Wpedantic",
                                        "-O0", "-Dmain=verispec_candidate_main", "-c",
                                        "/work/candidate.cpp", "-o", "/work/candidate.o"]),
            ("oracle and harness compilation", [compiler, "-std=c++17", "-Wall", "-Wextra",
                                                 "-Wpedantic", "-O0", "-c", "/work/harness.cpp",
                                                 "-o", "/work/harness.o"]),
            ("link", [compiler, "-std=c++17", "/work/candidate.o", "/work/harness.o",
                      "-o", "/work/program"]),
        ]
        for index, (stage, command) in enumerate(steps):
            stdout_path, stderr_path = work / f"step-{index}.stdout", work / f"step-{index}.stderr"
            try:
                with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
                    completed = subprocess.run(
                        _sandbox_prefix(bwrap, work) + command, cwd=work,
                        stdout=stdout, stderr=stderr, timeout=timeout_seconds,
                        check=False, shell=False,
                        preexec_fn=_limits(timeout_seconds, COMPILER_FILE_SIZE_LIMIT),
                    )
            except subprocess.TimeoutExpired:
                return asdict(RunResult("TIMEOUT", f"{stage} exceeded its time limit.",
                                        elapsed_seconds=time.perf_counter() - started,
                                        compiler=compiler))
            except OSError as exc:
                return asdict(RunResult("BLOCKED", f"Sandboxed {stage} could not start ({type(exc).__name__}).",
                                        elapsed_seconds=time.perf_counter() - started,
                                        compiler=compiler))
            if completed.returncode:
                if _is_resource_scope_error(stderr_path):
                    status, reason = "BLOCKED", "systemd could not establish the sandbox resource scope."
                elif _is_bubblewrap_error(stderr_path):
                    status, reason = "BLOCKED", "bubblewrap could not establish the requested isolation."
                else:
                    status, reason = "COMPILE_FAILED", f"{stage.capitalize()} rejected the task candidate."
                return asdict(RunResult(status, reason, completed.returncode,
                    time.perf_counter() - started, _read_limited(stdout_path),
                    f"[{stage}]\n" + _read_limited(stderr_path), compiler))

        stdout_path, stderr_path = work / "run.stdout", work / "run.stderr"
        try:
            with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
                run = subprocess.run(_sandbox_prefix(bwrap, work) + ["/work/program"], cwd=work,
                    stdout=stdout, stderr=stderr, timeout=run_seconds, check=False, shell=False,
                    preexec_fn=_limits(run_seconds))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Sandboxed development-task candidate exceeded its runtime limit.",
                                    elapsed_seconds=time.perf_counter() - started, compiler=compiler))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed task candidate could not start ({type(exc).__name__}).",
                                    elapsed_seconds=time.perf_counter() - started, compiler=compiler))
        if run.returncode and _is_resource_scope_error(stderr_path):
            return asdict(RunResult("BLOCKED", "systemd could not establish the sandbox resource scope.",
                                    run.returncode, time.perf_counter() - started,
                                    _read_limited(stdout_path), _read_limited(stderr_path), compiler))
        if run.returncode and _is_bubblewrap_error(stderr_path):
            return asdict(RunResult("BLOCKED", "bubblewrap could not establish the requested isolation.",
                                    run.returncode, time.perf_counter() - started,
                                    _read_limited(stdout_path), _read_limited(stderr_path), compiler))
        return asdict(RunResult("PASS" if run.returncode == 0 else "RUN_FAILED",
            "Sandboxed development-task harness passed." if run.returncode == 0 else
            "Sandboxed development-task harness rejected the candidate.",
            run.returncode, time.perf_counter() - started,
            _read_limited(stdout_path), _read_limited(stderr_path), compiler,
            ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0"]))


def verify_cpp_sanitized(source: str, sanitizer: str, *, timeout_seconds: int = 30,
                         run_seconds: int = 10) -> dict:
    """Run the same fail-closed pipeline with one fixed compiler sanitizer."""
    if sanitizer not in {"address", "undefined", "thread"}:
        raise ValueError("Unsupported sanitizer")
    compiler = find_cpp_compiler()
    if not compiler:
        return asdict(RunResult("BLOCKED", "No C++ compiler is installed or available on PATH."))
    if platform.system() != "Linux":
        return asdict(RunResult("BLOCKED", "Sanitizer execution is fail-closed: Linux bubblewrap isolation is required."))
    bwrap = shutil.which("bwrap")
    if not bwrap or os.geteuid() == 0:
        return asdict(RunResult("BLOCKED", "Sanitizer execution is fail-closed without non-root bubblewrap."))
    if not shutil.which("systemd-run"):
        return asdict(RunResult("BLOCKED", "Sanitizer execution requires a systemd user scope for its resident-memory limit."))
    # Sanitizer modes and flags are a fixed allow-list, never caller-provided compiler options.
    flags = ["-fsanitize=" + sanitizer, "-fno-omit-frame-pointer", "-O1"]
    # Reuse the verified execution path by compiling an instrumented translation unit.
    # This is implemented in a separate function to keep the basic verification contract stable.
    return _verify_cpp_with_flags(source, flags, compiler, bwrap, timeout_seconds, run_seconds, sanitizer)


def run_cpp_static_analysis(source: str, *, timeout_seconds: int = 30) -> dict:
    compiler = find_cpp_compiler()
    if not compiler:
        return asdict(RunResult("BLOCKED", "No C++ compiler is installed or available on PATH."))
    if platform.system() != "Linux":
        return asdict(RunResult("BLOCKED", "Static compiler diagnostics are fail-closed: Linux bubblewrap isolation is required."))
    bwrap = shutil.which("bwrap")
    if not bwrap or os.geteuid() == 0:
        return asdict(RunResult("BLOCKED", "Static compiler diagnostics are fail-closed without non-root bubblewrap."))
    if not shutil.which("systemd-run"):
        return asdict(RunResult("BLOCKED", "Static compiler diagnostics require a systemd user scope for per-run limits."))
    flags = ["-fsyntax-only", "-Wconversion", "-Wshadow"]
    return _verify_cpp_with_flags(source, flags, compiler, bwrap, timeout_seconds, 1,
                                  compile_only=True)


def verify_cpp_rapidcheck(source: str, *, timeout_seconds: int = 30, run_seconds: int = 10) -> dict:
    """Compile and run a C++17 RapidCheck property harness inside Linux bubblewrap."""
    compiler = find_cpp_compiler()
    if not compiler:
        return asdict(RunResult("BLOCKED", "No C++ compiler is installed or available on PATH."))
    if platform.system() != "Linux":
        return asdict(RunResult("BLOCKED", "RapidCheck execution is fail-closed: Linux bubblewrap isolation is required."))
    bwrap = shutil.which("bwrap")
    if not bwrap or os.geteuid() == 0:
        return asdict(RunResult("BLOCKED", "RapidCheck execution is fail-closed without non-root bubblewrap."))
    if not shutil.which("systemd-run"):
        return asdict(RunResult("BLOCKED", "RapidCheck execution requires a systemd user scope."))
    rapidcheck_root = Path(__file__).resolve().parents[2] / "third_party" / "rapidcheck"
    has_bundled = (rapidcheck_root / "include" / "rapidcheck.h").is_file() and (
        rapidcheck_root / "lib" / "librapidcheck.a"
    ).is_file()
    has_system = Path("/usr/include/rapidcheck.h").is_file()
    if not has_bundled and not has_system:
        return asdict(RunResult("UNSUPPORTED", "C++ RapidCheck headers/library are not staged in third_party/rapidcheck or /usr/include."))
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="verispec-rc-") as temp:
        work = Path(temp)
        (work / "main.cpp").write_text(source, encoding="utf-8")
        compile_out, compile_err = work / "compile.stdout", work / "compile.stderr"
        out_path, err_path = work / "stdout.log", work / "stderr.log"
        compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-O1"]
        if has_bundled:
            compile_flags += ["-I/opt/rapidcheck/include", "/work/main.cpp", "/opt/rapidcheck/lib/librapidcheck.a", "-o", "/work/program"]
        else:
            compile_flags += ["/work/main.cpp", "-lrapidcheck", "-o", "/work/program"]
        mount_rc = rapidcheck_root if has_bundled else None
        try:
            with compile_out.open("wb") as out, compile_err.open("wb") as err:
                compiled = subprocess.run(
                    _sandbox_prefix(bwrap, work, rapidcheck_root=mount_rc) + [compiler, *compile_flags],
                    cwd=work, stdout=out, stderr=err, timeout=timeout_seconds, check=False, shell=False,
                    preexec_fn=_limits(timeout_seconds, COMPILER_FILE_SIZE_LIMIT),
                )
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "RapidCheck compilation exceeded its timeout.", compiler=compiler))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed RapidCheck compiler could not start ({type(exc).__name__}).", compiler=compiler))
        if compiled.returncode and _is_resource_scope_error(compile_err):
            return asdict(RunResult("BLOCKED", "systemd could not establish the RapidCheck compile scope.",
                                    compiled.returncode, time.perf_counter() - started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler))
        if compiled.returncode and _is_bubblewrap_error(compile_err):
            return asdict(RunResult("BLOCKED", "bubblewrap could not establish isolation.",
                                    compiled.returncode, time.perf_counter() - started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler))
        if compiled.returncode:
            return asdict(RunResult("COMPILE_FAILED", "RapidCheck compiler rejected the source.",
                                    compiled.returncode, time.perf_counter() - started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler, compile_flags))
        try:
            with out_path.open("wb") as out, err_path.open("wb") as err:
                run = subprocess.run(
                    _sandbox_prefix(bwrap, work, rapidcheck_root=mount_rc) + ["/work/program"],
                    cwd=work, stdout=out, stderr=err, timeout=run_seconds, check=False, shell=False,
                    preexec_fn=_limits(run_seconds),
                )
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "RapidCheck run exceeded its runtime limit.",
                                    elapsed_seconds=time.perf_counter() - started, compiler=compiler))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed RapidCheck could not start ({type(exc).__name__}).",
                                    elapsed_seconds=time.perf_counter() - started, compiler=compiler))
        return asdict(RunResult(
            "PASS" if run.returncode == 0 else "RUN_FAILED",
            "RapidCheck C++17 properties passed." if run.returncode == 0 else "RapidCheck found a property counterexample or exited nonzero.",
            run.returncode, time.perf_counter() - started,
            _read_limited(out_path), _read_limited(err_path), compiler, compile_flags,
        ))


def _verify_cpp_with_flags(source: str, extra_flags: list[str], compiler: str, bwrap: str,
                           timeout_seconds: int, run_seconds: int, sanitizer: str | None = None,
                           compile_only: bool = False) -> dict:
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="verispec-") as temp:
        work = Path(temp)
        (work / "main.cpp").write_text(source, encoding="utf-8")
        compile_out, compile_err = work / "compile.stdout", work / "compile.stderr"
        out_path, err_path = work / "stdout.log", work / "stderr.log"
        compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", *extra_flags]
        compile_args = [compiler, *compile_flags, "/work/main.cpp"]
        if not compile_only:
            compile_args += ["-o", "/work/program"]
        try:
            with compile_out.open("wb") as out, compile_err.open("wb") as err:
                compiled = subprocess.run(_sandbox_prefix(bwrap, work) + compile_args, cwd=work,
                    stdout=out, stderr=err, timeout=timeout_seconds, check=False, shell=False,
                    preexec_fn=_limits(timeout_seconds, COMPILER_FILE_SIZE_LIMIT))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Sanitized compilation exceeded its timeout.", compiler=compiler,
                                    compile_flags=compile_flags, sanitizer=sanitizer))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed compiler could not start ({type(exc).__name__}).",
                                    compiler=compiler, compile_flags=compile_flags, sanitizer=sanitizer))
        if compiled.returncode and _is_resource_scope_error(compile_err):
            return asdict(RunResult("BLOCKED", "systemd could not establish the sanitizer compile resource scope.",
                                    compiled.returncode, time.perf_counter()-started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler,
                                    compile_flags, sanitizer))
        if compiled.returncode and _is_bubblewrap_error(compile_err):
            return asdict(RunResult("BLOCKED", "bubblewrap could not establish the requested isolation.",
                                    compiled.returncode, time.perf_counter()-started, _read_limited(compile_out),
                                    _read_limited(compile_err), compiler, compile_flags, sanitizer))
        if compiled.returncode:
            return asdict(RunResult("COMPILE_FAILED", "Sanitized compiler rejected the source.",
                compiled.returncode, time.perf_counter()-started, _read_limited(compile_out),
                _read_limited(compile_err), compiler, compile_flags, sanitizer))
        if compile_only:
            return asdict(RunResult("STATIC_PASS", "Configured compiler diagnostics completed; source was not executed.",
                0, time.perf_counter()-started, _read_limited(compile_out), _read_limited(compile_err),
                compiler, compile_flags, sanitizer))
        try:
            with out_path.open("wb") as out, err_path.open("wb") as err:
                memory_scope = sanitizer is not None
                run = subprocess.run(_sandbox_prefix(bwrap, work, memory_scope=memory_scope) + ["/work/program"], cwd=work,
                    stdout=out, stderr=err, timeout=run_seconds, check=False, shell=False,
                    preexec_fn=_limits(run_seconds,
                                       address_space_bytes=SANITIZER_ADDRESS_SPACE_LIMIT if memory_scope
                                       else SANDBOX_MEMORY_LIMIT))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Sanitized program exceeded its runtime limit.",
                                    elapsed_seconds=time.perf_counter()-started, compiler=compiler,
                                    compile_flags=compile_flags, sanitizer=sanitizer))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sanitized program could not start ({type(exc).__name__}).",
                                    elapsed_seconds=time.perf_counter()-started, compiler=compiler,
                                    compile_flags=compile_flags, sanitizer=sanitizer))
        if run.returncode and _is_resource_scope_error(err_path):
            return asdict(RunResult("BLOCKED", "systemd could not apply the sanitizer memory scope.",
                                    run.returncode, time.perf_counter()-started, _read_limited(out_path),
                                    _read_limited(err_path), compiler, compile_flags, sanitizer))
        runtime_stderr = _read_limited(err_path)
        sanitizer_unavailable = _sanitizer_initialization_failed(runtime_stderr)
        sanitizer_reported = ("ERROR: AddressSanitizer:" in runtime_stderr or
                              "AddressSanitizer:DEADLYSIGNAL" in runtime_stderr or
                              "runtime error:" in runtime_stderr or
                              "WARNING: ThreadSanitizer:" in runtime_stderr)
        status = ("BLOCKED" if sanitizer_unavailable else "SANITIZER_FINDING" if sanitizer_reported
                  else "PASS" if run.returncode == 0 else "RUN_FAILED")
        reason = ("Sanitizer runtime could not initialize." if sanitizer_unavailable else
                  "Sanitizer diagnostics were emitted." if sanitizer_reported else
                  "Sanitized process exited." if run.returncode == 0 else
                  "Sanitized process returned nonzero.")
        return asdict(RunResult(status, reason,
            run.returncode, time.perf_counter()-started, _read_limited(out_path), runtime_stderr,
            compiler, compile_flags, sanitizer))


def run_libfuzzer(source: str, *, duration_seconds: int, max_input_length: int,
                  seed_inputs: list[bytes] | None = None, timeout_seconds: int = 360,
                  artifact_dir: str | Path | None = None) -> dict:
    """Build and run a libFuzzer-compatible C++ harness inside Linux bubblewrap."""
    compiler = os.getenv("VERISPEC_CLANGXX", "").strip() or shutil.which("clang++")
    if not compiler or not Path(compiler).is_file():
        return asdict(RunResult("BLOCKED", "A local Clang++ compiler with libFuzzer support is unavailable."))
    if platform.system() != "Linux":
        return asdict(RunResult("BLOCKED", "Coverage-guided fuzzing is fail-closed: Linux bubblewrap isolation is required."))
    bwrap = shutil.which("bwrap")
    if not bwrap or os.geteuid() == 0:
        return asdict(RunResult("BLOCKED", "Fuzzing is fail-closed without non-root bubblewrap."))
    if not shutil.which("systemd-run"):
        return asdict(RunResult("BLOCKED", "Fuzzing requires a systemd user scope for its resident-memory limit."))
    if not 1 <= duration_seconds <= 300 or not 1 <= max_input_length <= 4096:
        raise ValueError("Fuzzing duration or maximum input length exceeds its configured bound.")
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="verispec-fuzz-") as temp:
        work = Path(temp)
        (work / "fuzz_target.cpp").write_text(source, encoding="utf-8")
        corpus = work / "corpus"
        corpus.mkdir()
        for index, payload in enumerate(seed_inputs or []):
            if len(payload) > max_input_length:
                raise ValueError("A fuzz seed exceeds max_input_length.")
            (corpus / f"seed-{index:04d}").write_bytes(payload)
        corpus_hash = hashlib.sha256()
        for seed_path in sorted(corpus.iterdir()):
            corpus_hash.update(seed_path.name.encode("utf-8"))
            corpus_hash.update(seed_path.read_bytes())
        artifacts = work / "artifacts"
        artifacts.mkdir()
        compile_out, compile_err = work / "compile.stdout", work / "compile.stderr"
        out_path, err_path = work / "fuzz.stdout", work / "fuzz.stderr"
        compile_flags = ["-std=c++17", "-O1", "-g", "-fsanitize=fuzzer,address", "-fno-omit-frame-pointer"]
        try:
            with compile_out.open("wb") as out, compile_err.open("wb") as err:
                compiled = subprocess.run(_sandbox_prefix(bwrap, work) + [compiler, *compile_flags,
                    "/work/fuzz_target.cpp", "-o", "/work/fuzz_target"], cwd=work,
                    stdout=out, stderr=err, timeout=min(timeout_seconds, 180), check=False,
                    shell=False, preexec_fn=_limits(min(timeout_seconds, 180), COMPILER_FILE_SIZE_LIMIT))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Fuzzer compilation exceeded its timeout.", compiler=compiler,
                                    compile_flags=compile_flags, sanitizer="fuzzer,address"))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed fuzzer compiler could not start ({type(exc).__name__}).",
                                    compiler=compiler, compile_flags=compile_flags, sanitizer="fuzzer,address"))
        if compiled.returncode and _is_resource_scope_error(compile_err):
            return asdict(RunResult("BLOCKED", "systemd could not establish the fuzzer compile resource scope.",
                                    compiled.returncode, time.perf_counter()-started,
                                    _read_limited(compile_out), _read_limited(compile_err), compiler,
                                    compile_flags, "fuzzer,address"))
        if compiled.returncode and _is_bubblewrap_error(compile_err):
            return asdict(RunResult("BLOCKED", "bubblewrap could not establish the requested isolation.",
                                    compiled.returncode, time.perf_counter()-started, _read_limited(compile_out),
                                    _read_limited(compile_err), compiler, compile_flags, "fuzzer,address"))
        if compiled.returncode:
            return asdict(RunResult("UNSUPPORTED", "Clang rejected the libFuzzer harness or runtime flags.",
                compiled.returncode, time.perf_counter()-started, _read_limited(compile_out),
                _read_limited(compile_err), compiler, compile_flags, "fuzzer,address"))
        args = ["/work/fuzz_target", f"-max_total_time={duration_seconds}",
                f"-max_len={max_input_length}", "-rss_limit_mb=2048", "-jobs=1", "-workers=1",
                "-artifact_prefix=/work/artifacts/", "/work/corpus"]
        try:
            with out_path.open("wb") as out, err_path.open("wb") as err:
                run = subprocess.run(_sandbox_prefix(bwrap, work, memory_scope=True) + args, cwd=work,
                    stdout=out, stderr=err, timeout=duration_seconds + 10, check=False,
                    shell=False, preexec_fn=_limits(duration_seconds + 10,
                                                     address_space_bytes=SANITIZER_ADDRESS_SPACE_LIMIT))
        except subprocess.TimeoutExpired:
            return asdict(RunResult("TIMEOUT", "Fuzzer exceeded its wall-clock limit.",
                                    elapsed_seconds=time.perf_counter()-started, compiler=compiler,
                                    compile_flags=compile_flags, sanitizer="fuzzer,address"))
        except OSError as exc:
            return asdict(RunResult("BLOCKED", f"Sandboxed fuzzer could not start ({type(exc).__name__}).",
                                    elapsed_seconds=time.perf_counter()-started, compiler=compiler,
                                    compile_flags=compile_flags, sanitizer="fuzzer,address"))
        output = _read_limited(err_path)
        if run.returncode and _is_resource_scope_error(err_path):
            return asdict(RunResult("BLOCKED", "systemd could not apply the fuzzer memory scope.",
                                    run.returncode, time.perf_counter()-started, _read_limited(out_path),
                                    output, compiler, compile_flags, "fuzzer,address"))
        crash_files = [path for path in artifacts.iterdir() if path.is_file() and not path.is_symlink()]
        crash_records = []
        persistent = Path(artifact_dir).resolve() if artifact_dir is not None else None
        if persistent is not None:
            persistent.mkdir(parents=True, exist_ok=True)
        for path in crash_files:
            record = {"name": path.name, "path": None,
                      "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            if persistent is not None:
                destination = persistent / path.name
                shutil.copyfile(path, destination)
                record["path"] = str(destination)
            crash_records.append(record)
        has_crashes = bool(crash_files)
        return {**asdict(RunResult("CRASH_FOUND" if has_crashes else "COMPLETED" if run.returncode == 0 else "FAILED",
            "Fuzzer found a reproducible crash artifact." if has_crashes else "Fuzzer completed its bounded run." if run.returncode == 0 else "Fuzzer returned nonzero.",
            run.returncode, time.perf_counter()-started, _read_limited(out_path), output, compiler,
            compile_flags, "fuzzer,address")),
            "crash_artifacts": crash_records, "seed_count": len(seed_inputs or []),
            "seed_corpus_sha256": corpus_hash.hexdigest(),
            "duration_seconds": duration_seconds, "max_input_length": max_input_length}
