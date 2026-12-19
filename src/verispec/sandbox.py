from __future__ import annotations

import hashlib
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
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
    if not path.is_file():
        return ""
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    suffix = "\n[output truncated]" if len(data) > limit else ""
    return data[:limit].decode("utf-8", errors="replace") + suffix


def _is_bubblewrap_error(path: Path) -> bool:
    try:
        return any(
            line.lstrip().startswith("bwrap:")
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        )
    except OSError:
        return False


def _is_resource_scope_error(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        return any(
            marker in text
            for marker in (
                "Failed to connect to bus",
                "Failed to create transient scope",
                "Failed to set unit properties",
                "systemd-run: error:",
                "Failed to start transient scope unit",
            )
        )
    except OSError:
        return False


def _sanitizer_initialization_failed(stderr: str) -> bool:
    return any(
        marker in stderr
        for marker in (
            "AddressSanitizer failed to allocate",
            "ReserveShadowMemoryRange failed",
            "Shadow memory range interleaves",
            "FATAL: ThreadSanitizer: unexpected memory mapping",
            "limited virtual address space",
            "ThreadSanitizer setrlimit() failed",
        )
    )


def find_cpp_compiler() -> str | None:
    """Return the configured compiler or the first supported compiler on PATH."""
    configured = os.getenv("VERISPEC_CPP_COMPILER", "").strip()
    if configured:
        path = Path(configured).expanduser()
        # Keep driver symlink name (clang++ vs clang) so C++ stdlib linking is preserved.
        return str(path.absolute()) if path.is_file() else None
    return shutil.which("clang++") or shutil.which("g++") or shutil.which("c++")


def _preflight_sandbox(
    *,
    require_clangxx: bool = False,
    context_label: str = "Execution",
    memory_scope: bool = True,
) -> tuple[str | None, str | None, dict | None]:
    """Enforce fail-closed Linux non-root bubblewrap + systemd-run + C++ compiler checks."""
    if require_clangxx:
        compiler = os.getenv("VERISPEC_CLANGXX", "").strip() or shutil.which("clang++")
        if not compiler or not Path(compiler).is_file():
            return None, None, asdict(RunResult("BLOCKED", "A local Clang++ compiler with libFuzzer support is unavailable."))
    else:
        configured = os.getenv("VERISPEC_CPP_COMPILER", "").strip()
        compiler = find_cpp_compiler()
        if not compiler:
            reason = (
                "VERISPEC_CPP_COMPILER points to a missing file."
                if configured
                else "No C++ compiler is installed or available on PATH."
            )
            return None, None, asdict(RunResult("BLOCKED", reason))
    if platform.system() != "Linux":
        return None, None, asdict(RunResult(
            "BLOCKED",
            f"{context_label} is fail-closed: VeriSpec currently requires Linux bubblewrap isolation.",
        ))
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return None, None, asdict(RunResult(
            "BLOCKED",
            f"{context_label} is fail-closed: bubblewrap is not installed.",
        ))
    if memory_scope and not shutil.which("systemd-run"):
        return None, None, asdict(RunResult(
            "BLOCKED",
            f"{context_label} is fail-closed without a systemd user scope for per-run limits.",
        ))
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        return None, None, asdict(RunResult(
            "BLOCKED",
            f"{context_label} is fail-closed when the sandbox worker runs as root.",
        ))
    return compiler, bwrap, None


def _sandbox_prefix(
    bwrap: str,
    work: Path,
    *,
    memory_scope: bool = True,
    rapidcheck_root: Path | None = None,
    info_fd: int | None = None,
    read_only_work: bool = False,
) -> list[str]:
    args = [
        bwrap,
        "--die-with-parent",
        "--unshare-all",
        "--cap-drop",
        "ALL",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    if info_fd is not None:
        args += ["--info-fd", str(info_fd)]
    for system_path in ("/bin", "/lib", "/lib64"):
        if Path(system_path).exists():
            args += ["--ro-bind", system_path, system_path]
    if rapidcheck_root and rapidcheck_root.is_dir():
        args += ["--ro-bind", str(rapidcheck_root), "/opt/rapidcheck"]
    work_flag = "--ro-bind" if read_only_work else "--bind"
    sandbox = args + [
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        work_flag,
        str(work),
        "/work",
        "--chdir",
        "/work",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
    ]
    if not memory_scope:
        return sandbox
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        raise FileNotFoundError("systemd-run is required to cap sanitizer/fuzzer memory")
    return [
        systemd_run,
        "--user",
        "--scope",
        "--quiet",
        f"--property=MemoryMax={SANDBOX_MEMORY_LIMIT}",
        "--property=MemorySwapMax=0",
        "--property=TasksMax=64",
        "--",
        *sandbox,
    ]


def _with_prlimit(
    command: list[str],
    *,
    cpu_seconds: int,
    file_size_bytes: int,
    address_space_bytes: int,
) -> list[str]:
    """Apply per-process OS resource limits inside the sandbox without unsafe preexec_fn."""
    prlimit = shutil.which("prlimit")
    if not prlimit:
        return command
    return [
        prlimit,
        f"--cpu={max(1, cpu_seconds)}:{max(2, cpu_seconds + 1)}",
        f"--as={address_space_bytes}:{address_space_bytes}",
        f"--fsize={file_size_bytes}:{file_size_bytes}",
        "--nofile=64:64",
        "--core=0:0",
        "--",
        *command,
    ]


def _run_sandboxed(
    bwrap: str,
    work: Path,
    command: list[str],
    *,
    stdout_path: Path,
    stderr_path: Path,
    timeout_seconds: int,
    cpu_seconds: int,
    file_size_bytes: int = RUNTIME_FILE_SIZE_LIMIT,
    address_space_bytes: int = SANDBOX_MEMORY_LIMIT,
    memory_scope: bool = True,
    rapidcheck_root: Path | None = None,
    read_only_work: bool = False,
) -> tuple[int | None, bool, str | None]:
    """Execute command inside bwrap + systemd-run with unspoofable --info-fd verification.

    Returns (returncode, sandbox_entered, error_kind) where error_kind is None | 'TIMEOUT' | 'OSERROR'.
    """
    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    limited_cmd = _with_prlimit(
        command,
        cpu_seconds=cpu_seconds,
        file_size_bytes=file_size_bytes,
        address_space_bytes=address_space_bytes,
    )
    full_cmd = _sandbox_prefix(
        bwrap,
        work,
        memory_scope=memory_scope,
        rapidcheck_root=rapidcheck_root,
        info_fd=w_fd,
        read_only_work=read_only_work,
    ) + limited_cmd

    proc: subprocess.Popen | None = None
    try:
        with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
            proc = subprocess.Popen(
                full_cmd,
                cwd=work,
                stdout=out,
                stderr=err,
                shell=False,
                pass_fds=(w_fd,),
                start_new_session=True,
            )
            os.close(w_fd)
            w_fd = -1
            try:
                rc = proc.wait(timeout=timeout_seconds)
            except subprocess.TimeoutExpired:
                if sys.platform != "win32":
                    try:
                        killpg = getattr(os, "killpg", None)
                        sigkill = getattr(signal, "SIGKILL", None)
                        if killpg is not None and sigkill is not None:
                            killpg(proc.pid, sigkill)
                        else:
                            proc.kill()
                    except OSError:
                        proc.kill()
                else:
                    proc.kill()
                proc.wait(timeout=5)
                return None, False, "TIMEOUT"
    except OSError as exc:
        return None, False, f"OSERROR:{type(exc).__name__}"
    finally:
        if w_fd >= 0:
            try:
                os.close(w_fd)
            except OSError:
                pass
        try:
            chunks: list[bytes] = []
            while True:
                part = os.read(r_fd, 4096)
                if not part:
                    break
                chunks.append(part)
            info_text = b"".join(chunks).decode("utf-8", errors="replace")
        except OSError:
            info_text = ""
        try:
            os.close(r_fd)
        except OSError:
            pass

    sandbox_entered = '"child-pid"' in info_text
    return rc, sandbox_entered, None


def _classify_infra_failure(
    rc: int | None,
    sandbox_entered: bool,
    err_kind: str | None,
    stdout_path: Path,
    stderr_path: Path,
    started: float,
    compiler: str,
    stage_label: str,
    compile_flags: list[str] | None = None,
    sanitizer: str | None = None,
) -> dict | None:
    """Detect timeouts, startup failures, or pre-exec bwrap/systemd blocks (cannot be spoofed)."""
    elapsed = time.perf_counter() - started
    if err_kind == "TIMEOUT":
        return asdict(RunResult(
            "TIMEOUT", f"{stage_label} exceeded its time limit.",
            elapsed_seconds=elapsed, compiler=compiler,
            compile_flags=compile_flags, sanitizer=sanitizer,
        ))
    if err_kind and err_kind.startswith("OSERROR:"):
        exc_name = err_kind.split(":", 1)[1]
        return asdict(RunResult(
            "BLOCKED", f"{stage_label} could not start ({exc_name}).",
            elapsed_seconds=elapsed, compiler=compiler,
            compile_flags=compile_flags, sanitizer=sanitizer,
        ))
    if rc and not sandbox_entered:
        if _is_resource_scope_error(stderr_path):
            return asdict(RunResult(
                "BLOCKED", f"systemd could not establish the {stage_label.lower()} resource scope.",
                rc, elapsed, _read_limited(stdout_path), _read_limited(stderr_path),
                compiler, compile_flags, sanitizer,
            ))
        if _is_bubblewrap_error(stderr_path):
            return asdict(RunResult(
                "BLOCKED", "bubblewrap could not establish the requested isolation.",
                rc, elapsed, _read_limited(stdout_path), _read_limited(stderr_path),
                compiler, compile_flags, sanitizer,
            ))
    return None


def verify_cpp(source: str, *, timeout_seconds: int = 15, run_seconds: int = 3) -> dict:
    """Compile in a private temp directory; run in isolated runtime dir inside Linux bubblewrap."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Execution")
    if blocked:
        return blocked
    assert compiler and bwrap
    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0"]
    with tempfile.TemporaryDirectory(prefix="verispec-") as temp:
        root = Path(temp)
        build_dir = root / "build"
        run_dir = root / "run"
        build_dir.mkdir()
        run_dir.mkdir()
        (build_dir / "main.cpp").write_text(source, encoding="utf-8")
        compile_out, compile_err = build_dir / "compile.stdout", build_dir / "compile.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            build_dir,
            [compiler, *compile_flags, "/work/main.cpp", "-o", "/work/program"],
            stdout_path=compile_out,
            stderr_path=compile_err,
            timeout_seconds=timeout_seconds,
            cpu_seconds=timeout_seconds,
            file_size_bytes=COMPILER_FILE_SIZE_LIMIT,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, compile_out, compile_err, started, compiler, "Compilation", compile_flags
        )
        if infra:
            return infra
        if rc:
            return asdict(RunResult(
                "COMPILE_FAILED", "Compiler rejected the source.", rc,
                time.perf_counter() - started, _read_limited(compile_out), _read_limited(compile_err),
                compiler, compile_flags,
            ))
        shutil.copy2(build_dir / "program", run_dir / "program")
        os.chmod(run_dir / "program", 0o755)
        out_path, err_path = root / "run.stdout", root / "run.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=run_seconds,
            cpu_seconds=run_seconds,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler, "Sandboxed program", compile_flags
        )
        if infra:
            return infra
        return asdict(RunResult(
            "PASS" if rc == 0 else "RUN_FAILED",
            "Sandboxed process exited." if rc == 0 else "Sandboxed process returned nonzero.",
            rc, time.perf_counter() - started, _read_limited(out_path), _read_limited(err_path),
            compiler, compile_flags,
        ))


def verify_cpp_translation_units(
    candidate_source: str,
    harness_source: str,
    *,
    timeout_seconds: int = 30,
    run_seconds: int = 10,
) -> dict:
    """Build candidate and oracle harness separately; run ONLY the linked binary in isolated read-only /work."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Execution")
    if blocked:
        return blocked
    assert compiler and bwrap
    if not 1 <= timeout_seconds <= 120 or not 1 <= run_seconds <= 30:
        raise ValueError("Translation-unit verification timeout is outside the allowed range.")

    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0"]
    with tempfile.TemporaryDirectory(prefix="verispec-task-") as temporary:
        root = Path(temporary)
        build_dir = root / "build"
        run_dir = root / "run"
        build_dir.mkdir()
        run_dir.mkdir()
        (build_dir / "candidate.cpp").write_text(candidate_source, encoding="utf-8")
        (build_dir / "harness.cpp").write_text(harness_source, encoding="utf-8")
        steps = [
            ("candidate compilation", [compiler, *compile_flags, "-Dmain=verispec_candidate_main", "-c", "/work/candidate.cpp", "-o", "/work/candidate.o"]),
            ("oracle and harness compilation", [compiler, *compile_flags, "-c", "/work/harness.cpp", "-o", "/work/harness.o"]),
            ("link", [compiler, "-std=c++17", "/work/candidate.o", "/work/harness.o", "-o", "/work/program"]),
        ]
        for index, (stage, command) in enumerate(steps):
            stdout_path, stderr_path = build_dir / f"step-{index}.stdout", build_dir / f"step-{index}.stderr"
            rc, entered, err_kind = _run_sandboxed(
                bwrap,
                build_dir,
                command,
                stdout_path=stdout_path,
                stderr_path=stderr_path,
                timeout_seconds=timeout_seconds,
                cpu_seconds=timeout_seconds,
                file_size_bytes=COMPILER_FILE_SIZE_LIMIT,
            )
            infra = _classify_infra_failure(
                rc, entered, err_kind, stdout_path, stderr_path, started, compiler, stage.capitalize(), compile_flags
            )
            if infra:
                return infra
            if rc:
                return asdict(RunResult(
                    "COMPILE_FAILED", f"{stage.capitalize()} rejected the task candidate.",
                    rc, time.perf_counter() - started, _read_limited(stdout_path),
                    f"[{stage}]\n" + _read_limited(stderr_path), compiler, compile_flags,
                ))

        # Copy ONLY the linked binary into a fresh read-only run dir so harness.cpp is completely invisible at runtime.
        shutil.copy2(build_dir / "program", run_dir / "program")
        os.chmod(run_dir / "program", 0o755)
        stdout_path, stderr_path = root / "run.stdout", root / "run.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            timeout_seconds=run_seconds,
            cpu_seconds=run_seconds,
            read_only_work=True,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, stdout_path, stderr_path, started, compiler,
            "Sandboxed development-task candidate", compile_flags,
        )
        if infra:
            return infra
        return asdict(RunResult(
            "PASS" if rc == 0 else "RUN_FAILED",
            "Sandboxed development-task harness passed." if rc == 0 else "Sandboxed development-task harness rejected the candidate.",
            rc, time.perf_counter() - started, _read_limited(stdout_path), _read_limited(stderr_path),
            compiler, compile_flags,
        ))


def verify_cpp_sanitized(source: str, sanitizer: str, *, timeout_seconds: int = 30, run_seconds: int = 10) -> dict:
    """Run the same fail-closed pipeline with one fixed compiler sanitizer."""
    if sanitizer not in {"address", "undefined", "thread"}:
        raise ValueError("Unsupported sanitizer")
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Sanitizer execution")
    if blocked:
        return blocked
    assert compiler and bwrap
    flags = ["-fsanitize=" + sanitizer, "-fno-omit-frame-pointer", "-O1"]
    return _verify_cpp_with_flags(source, flags, compiler, bwrap, timeout_seconds, run_seconds, sanitizer)


def run_cpp_static_analysis(source: str, *, timeout_seconds: int = 30) -> dict:
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Static compiler diagnostics")
    if blocked:
        return blocked
    assert compiler and bwrap
    flags = ["-fsyntax-only", "-Wconversion", "-Wshadow"]
    return _verify_cpp_with_flags(source, flags, compiler, bwrap, timeout_seconds, 1, compile_only=True)


def verify_cpp_rapidcheck(source: str, *, timeout_seconds: int = 30, run_seconds: int = 10) -> dict:
    """Compile and run a C++17 RapidCheck property harness inside Linux bubblewrap."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="RapidCheck execution")
    if blocked:
        return blocked
    assert compiler and bwrap
    rapidcheck_root = Path(__file__).resolve().parents[2] / "third_party" / "rapidcheck"
    has_bundled = (rapidcheck_root / "include" / "rapidcheck.h").is_file() and (
        rapidcheck_root / "lib" / "librapidcheck.a"
    ).is_file()
    has_system = Path("/usr/include/rapidcheck.h").is_file()
    if not has_bundled and not has_system:
        return asdict(RunResult(
            "UNSUPPORTED",
            "C++ RapidCheck headers/library are not staged in third_party/rapidcheck or /usr/include.",
        ))
    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-O1"]
    if has_bundled:
        compile_flags += ["-I/opt/rapidcheck/include", "/work/main.cpp", "/opt/rapidcheck/lib/librapidcheck.a", "-o", "/work/program"]
    else:
        compile_flags += ["/work/main.cpp", "-lrapidcheck", "-o", "/work/program"]
    mount_rc = rapidcheck_root if has_bundled else None

    with tempfile.TemporaryDirectory(prefix="verispec-rc-") as temp:
        root = Path(temp)
        build_dir = root / "build"
        run_dir = root / "run"
        build_dir.mkdir()
        run_dir.mkdir()
        (build_dir / "main.cpp").write_text(source, encoding="utf-8")
        compile_out, compile_err = build_dir / "compile.stdout", build_dir / "compile.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            build_dir,
            [compiler, *compile_flags],
            stdout_path=compile_out,
            stderr_path=compile_err,
            timeout_seconds=timeout_seconds,
            cpu_seconds=timeout_seconds,
            file_size_bytes=COMPILER_FILE_SIZE_LIMIT,
            rapidcheck_root=mount_rc,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, compile_out, compile_err, started, compiler,
            "RapidCheck compilation", compile_flags,
        )
        if infra:
            return infra
        if rc:
            return asdict(RunResult(
                "COMPILE_FAILED", "RapidCheck compiler rejected the source.", rc,
                time.perf_counter() - started, _read_limited(compile_out), _read_limited(compile_err),
                compiler, compile_flags,
            ))
        shutil.copy2(build_dir / "program", run_dir / "program")
        os.chmod(run_dir / "program", 0o755)
        out_path, err_path = root / "run.stdout", root / "run.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=run_seconds,
            cpu_seconds=run_seconds,
            rapidcheck_root=mount_rc,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler,
            "RapidCheck run", compile_flags,
        )
        if infra:
            return infra
        return asdict(RunResult(
            "PASS" if rc == 0 else "RUN_FAILED",
            "RapidCheck C++17 properties passed." if rc == 0 else "RapidCheck found a property counterexample or exited nonzero.",
            rc, time.perf_counter() - started, _read_limited(out_path), _read_limited(err_path),
            compiler, compile_flags,
        ))


def _verify_cpp_with_flags(
    source: str,
    extra_flags: list[str],
    compiler: str,
    bwrap: str,
    timeout_seconds: int,
    run_seconds: int,
    sanitizer: str | None = None,
    compile_only: bool = False,
) -> dict:
    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", *extra_flags]
    with tempfile.TemporaryDirectory(prefix="verispec-") as temp:
        root = Path(temp)
        build_dir = root / "build"
        run_dir = root / "run"
        build_dir.mkdir()
        run_dir.mkdir()
        (build_dir / "main.cpp").write_text(source, encoding="utf-8")
        compile_out, compile_err = build_dir / "compile.stdout", build_dir / "compile.stderr"
        compile_args = [compiler, *compile_flags, "/work/main.cpp"]
        if not compile_only:
            compile_args += ["-o", "/work/program"]
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            build_dir,
            compile_args,
            stdout_path=compile_out,
            stderr_path=compile_err,
            timeout_seconds=timeout_seconds,
            cpu_seconds=timeout_seconds,
            file_size_bytes=COMPILER_FILE_SIZE_LIMIT,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, compile_out, compile_err, started, compiler,
            "Sanitized compilation", compile_flags, sanitizer,
        )
        if infra:
            return infra
        if rc:
            return asdict(RunResult(
                "COMPILE_FAILED", "Sanitized compiler rejected the source.", rc,
                time.perf_counter() - started, _read_limited(compile_out), _read_limited(compile_err),
                compiler, compile_flags, sanitizer,
            ))
        if compile_only:
            return asdict(RunResult(
                "STATIC_PASS", "Configured compiler diagnostics completed; source was not executed.",
                0, time.perf_counter() - started, _read_limited(compile_out), _read_limited(compile_err),
                compiler, compile_flags, sanitizer,
            ))
        shutil.copy2(build_dir / "program", run_dir / "program")
        os.chmod(run_dir / "program", 0o755)
        out_path, err_path = root / "run.stdout", root / "run.stderr"
        memory_scope = sanitizer is not None
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=run_seconds,
            cpu_seconds=run_seconds,
            address_space_bytes=SANITIZER_ADDRESS_SPACE_LIMIT if memory_scope else SANDBOX_MEMORY_LIMIT,
            memory_scope=memory_scope,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler,
            "Sanitized program", compile_flags, sanitizer,
        )
        if infra:
            return infra
        runtime_stderr = _read_limited(err_path)
        sanitizer_unavailable = _sanitizer_initialization_failed(runtime_stderr)
        sanitizer_reported = (
            "ERROR: AddressSanitizer:" in runtime_stderr
            or "AddressSanitizer:DEADLYSIGNAL" in runtime_stderr
            or "runtime error:" in runtime_stderr
            or "WARNING: ThreadSanitizer:" in runtime_stderr
        )
        status = (
            "BLOCKED" if sanitizer_unavailable
            else "SANITIZER_FINDING" if sanitizer_reported
            else "PASS" if rc == 0
            else "RUN_FAILED"
        )
        reason = (
            "Sanitizer runtime could not initialize." if sanitizer_unavailable
            else "Sanitizer diagnostics were emitted." if sanitizer_reported
            else "Sanitized process exited." if rc == 0
            else "Sanitized process returned nonzero."
        )
        return asdict(RunResult(
            status, reason, rc, time.perf_counter() - started,
            _read_limited(out_path), runtime_stderr, compiler, compile_flags, sanitizer,
        ))


def run_libfuzzer(
    source: str,
    *,
    duration_seconds: int,
    max_input_length: int,
    seed_inputs: list[bytes] | None = None,
    timeout_seconds: int = 360,
    artifact_dir: str | Path | None = None,
) -> dict:
    """Build and run a libFuzzer-compatible C++ harness inside Linux bubblewrap."""
    compiler, bwrap, blocked = _preflight_sandbox(require_clangxx=True, context_label="Fuzzing")
    if blocked:
        return blocked
    assert compiler and bwrap
    if not 1 <= duration_seconds <= 300 or not 1 <= max_input_length <= 4096:
        raise ValueError("Fuzzing duration or maximum input length exceeds its configured bound.")

    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-O1", "-g", "-fsanitize=fuzzer,address", "-fno-omit-frame-pointer"]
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
        compile_limit = min(timeout_seconds, 180)
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            work,
            [compiler, *compile_flags, "/work/fuzz_target.cpp", "-o", "/work/fuzz_target"],
            stdout_path=compile_out,
            stderr_path=compile_err,
            timeout_seconds=compile_limit,
            cpu_seconds=compile_limit,
            file_size_bytes=COMPILER_FILE_SIZE_LIMIT,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, compile_out, compile_err, started, compiler,
            "Fuzzer compilation", compile_flags, "fuzzer,address",
        )
        if infra:
            return infra
        if rc:
            return asdict(RunResult(
                "UNSUPPORTED", "Clang rejected the libFuzzer harness or runtime flags.", rc,
                time.perf_counter() - started, _read_limited(compile_out), _read_limited(compile_err),
                compiler, compile_flags, "fuzzer,address",
            ))
        args = [
            "/work/fuzz_target",
            f"-max_total_time={duration_seconds}",
            f"-max_len={max_input_length}",
            "-rss_limit_mb=2048",
            "-jobs=1",
            "-workers=1",
            "-artifact_prefix=/work/artifacts/",
            "/work/corpus",
        ]
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            work,
            args,
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=duration_seconds + 10,
            cpu_seconds=duration_seconds + 10,
            address_space_bytes=SANITIZER_ADDRESS_SPACE_LIMIT,
            memory_scope=True,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler,
            "Fuzzer", compile_flags, "fuzzer,address",
        )
        if infra:
            return infra
        output = _read_limited(err_path)
        crash_files = [path for path in artifacts.iterdir() if path.is_file() and not path.is_symlink()]
        crash_records = []
        persistent = Path(artifact_dir).resolve() if artifact_dir is not None else None
        if persistent is not None:
            persistent.mkdir(parents=True, exist_ok=True)
        for path in crash_files:
            record = {"name": path.name, "path": None, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            if persistent is not None:
                destination = persistent / path.name
                shutil.copyfile(path, destination)
                record["path"] = str(destination)
            crash_records.append(record)
        has_crashes = bool(crash_files)
        return {
            **asdict(RunResult(
                "CRASH_FOUND" if has_crashes else "COMPLETED" if rc == 0 else "FAILED",
                "Fuzzer found a reproducible crash artifact."
                if has_crashes
                else "Fuzzer completed its bounded run."
                if rc == 0
                else "Fuzzer returned nonzero.",
                rc, time.perf_counter() - started, _read_limited(out_path), output,
                compiler, compile_flags, "fuzzer,address",
            )),
            "crash_artifacts": crash_records,
            "seed_count": len(seed_inputs or []),
            "seed_corpus_sha256": corpus_hash.hexdigest(),
            "duration_seconds": duration_seconds,
            "max_input_length": max_input_length,
        }
