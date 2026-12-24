from __future__ import annotations

import hashlib
import os
import platform
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

COMPILER_FILE_SIZE_LIMIT = 64 * 1024 * 1024
RUNTIME_FILE_SIZE_LIMIT = 2_000_000
SANDBOX_MEMORY_LIMIT = 2_000_000_000
SANITIZER_ADDRESS_SPACE_LIMIT = 64 * 1024**4
_MAX_RESULT_STREAM_BYTES = 8 * 1024 * 1024

_JOB_EXEC_CTX: ContextVar[dict[str, Any] | None] = ContextVar("verispec_sandbox_job_ctx", default=None)


def _sandbox_settings() -> dict[str, int]:
    """Return validated SandboxConfig resource caps with fail-safe defaults."""
    defaults = {
        "memory_limit_bytes": SANDBOX_MEMORY_LIMIT,
        "tasks_max": 64,
        "nofile_limit": 64,
        "compiler_file_size_limit_bytes": COMPILER_FILE_SIZE_LIMIT,
        "runtime_file_size_limit_bytes": RUNTIME_FILE_SIZE_LIMIT,
        "sanitizer_address_space_bytes": SANITIZER_ADDRESS_SPACE_LIMIT,
    }
    try:
        from .config import load_config
        cfg = load_config().sandbox
        return {
            "memory_limit_bytes": cfg.memory_limit_bytes,
            "tasks_max": cfg.tasks_max,
            "nofile_limit": cfg.nofile_limit,
            "compiler_file_size_limit_bytes": cfg.compiler_file_size_limit_bytes,
            "runtime_file_size_limit_bytes": cfg.runtime_file_size_limit_bytes,
            "sanitizer_address_space_bytes": cfg.sanitizer_address_space_bytes,
        }
    except (ImportError, OSError, ValueError):
        return defaults


def _sandbox_limits() -> tuple[int, int, int]:
    """Return (memory_limit_bytes, tasks_max, nofile_limit) from the validated sandbox config."""
    s = _sandbox_settings()
    return s["memory_limit_bytes"], s["tasks_max"], s["nofile_limit"]


@contextmanager
def bind_job_execution_controls(
    cancel_event: threading.Event,
    procs_set: set[subprocess.Popen[bytes]],
    procs_lock: threading.Lock,
) -> Iterator[None]:
    """Bind active-job cancellation event and subprocess tracker to the current worker context."""
    token = _JOB_EXEC_CTX.set({"cancel_event": cancel_event, "procs": procs_set, "lock": procs_lock})
    try:
        yield
    finally:
        _JOB_EXEC_CTX.reset(token)


def _terminate_proc_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate an active child process group smoothly (SIGTERM then SIGKILL)."""
    if proc.poll() is not None:
        return
    if sys.platform != "win32":
        killpg = getattr(os, "killpg", None)
        sigterm = getattr(signal, "SIGTERM", None)
        sigkill = getattr(signal, "SIGKILL", None)
        if killpg is not None and sigterm is not None:
            try:
                killpg(proc.pid, sigterm)
            except OSError:
                pass
            try:
                proc.wait(timeout=0.35)
                return
            except subprocess.TimeoutExpired:
                pass
        if killpg is not None and sigkill is not None:
            try:
                killpg(proc.pid, sigkill)
                return
            except OSError:
                pass
    try:
        proc.terminate()
        proc.wait(timeout=0.35)
    except (OSError, subprocess.TimeoutExpired):
        try:
            proc.kill()
        except OSError:
            pass


def terminate_job_processes(procs_set: set[subprocess.Popen[bytes]], procs_lock: threading.Lock) -> int:
    """Immediately stop all active sandbox subprocesses associated with a cancelled job."""
    with procs_lock:
        snapshot = list(procs_set)
    for proc in snapshot:
        _terminate_proc_group(proc)
    return len(snapshot)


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
    timed_out_stage: str | None = None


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
    """Return the configured compiler or the first usable C++17 compiler on PATH."""
    configured = os.getenv("VERISPEC_CPP_COMPILER", "").strip()
    if configured:
        path = Path(configured).expanduser()
        # Keep driver symlink name (clang++ vs clang) so C++ stdlib linking is preserved.
        return str(path.absolute()) if path.is_file() else None
    candidates = [
        p
        for p in (shutil.which("clang++"), shutil.which("g++"), shutil.which("c++"))
        if p
    ]
    if not candidates:
        return None
    if os.name == "nt":
        for cand in candidates:
            if _probe_windows_compiler_ok(cand):
                return cand
        return None
    return candidates[0]


_WIN_COMPILER_PROBE_CACHE: dict[str, bool] = {}


def _probe_windows_compiler_ok(compiler: str) -> bool:
    """Cached compile+link probe on Windows to reject broken STL1000 or unlinked LLVM drivers."""
    try:
        st = Path(compiler).stat()
        key = f"{compiler}:{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        key = compiler
    cached = _WIN_COMPILER_PROBE_CACHE.get(key)
    if cached is not None:
        return cached
    ok = False
    try:
        with tempfile.TemporaryDirectory(prefix="verispec-cprobe-", ignore_cleanup_errors=True) as tmp:
            probe_cpp = Path(tmp) / "probe.cpp"
            probe_exe = Path(tmp) / "probe.exe"
            probe_cpp.write_text("#include <vector>\n#include <iostream>\nint main(){return 0;}\n", encoding="utf-8")
            res = subprocess.run(
                [compiler, "-std=c++17", "-O0", str(probe_cpp), "-o", str(probe_exe)],
                capture_output=True,
                text=True,
                timeout=12,
                shell=False,
                check=False,
            )
            ok = res.returncode == 0 and probe_exe.is_file()
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    _WIN_COMPILER_PROBE_CACHE[key] = ok
    return ok


def _preflight_sandbox(
    *,
    require_clangxx: bool = False,
    context_label: str = "Execution",
    memory_scope: bool = True,
) -> tuple[str | None, str | None, dict | None]:
    """Enforce fail-closed Linux non-root bubblewrap + systemd-run + C++ compiler checks."""
    try:
        from .config import load_config
        sbx = load_config().sandbox
        if not (sbx.require_linux and sbx.require_bubblewrap and sbx.require_systemd_scope and sbx.disallow_root and sbx.network_isolated):
            return None, None, asdict(RunResult(
                "BLOCKED",
                f"{context_label} refused: SandboxConfig security flags cannot be disabled.",
            ))
    except (ImportError, OSError, ValueError):
        pass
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
    if not shutil.which("prlimit"):
        return None, None, asdict(RunResult(
            "BLOCKED",
            f"{context_label} is fail-closed: prlimit (util-linux) is required to enforce CPU, address-space, file-size, and open-file limits.",
        ))
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        return None, None, asdict(RunResult(
            "BLOCKED",
            f"{context_label} is fail-closed when the sandbox worker runs as root.",
        ))
    return compiler, bwrap, None


def ro_bind_system_usr_args(*tool_paths: str | None) -> list[str]:
    """Bind required /usr toolchain/runtime directories read-only without exposing arbitrary /usr/local trees."""
    args: list[str] = ["--tmpfs", "/usr"]
    bound: set[str] = set()
    for subdir in ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/include", "/usr/share", "/usr/libexec"):
        if Path(subdir).exists() and subdir not in bound:
            args += ["--ro-bind", subdir, subdir]
            bound.add(subdir)
    for tool in tool_paths:
        if not tool or not str(tool).startswith("/usr/local/"):
            continue
        p = Path(str(tool))
        try:
            rp = p.resolve()
        except OSError:
            rp = p
        parent = str(rp.parent)
        if Path(parent).is_dir() and parent not in bound:
            args += ["--ro-bind", parent, parent]
            bound.add(parent)
    args += ["--remount-ro", "/usr"]
    for sp in ("/bin", "/lib", "/lib64"):
        if Path(sp).exists() and sp not in bound:
            args += ["--ro-bind", sp, sp]
            bound.add(sp)
    return args


def _sandbox_prefix(
    bwrap: str,
    work: Path,
    *,
    memory_scope: bool = True,
    rapidcheck_root: Path | None = None,
    info_fd: int | None = None,
    read_only_work: bool = False,
    extra_env: dict[str, str] | None = None,
    tool_paths: tuple[str | None, ...] = (),
) -> list[str]:
    args = [
        bwrap,
        "--die-with-parent",
        "--unshare-all",
        "--cap-drop",
        "ALL",
        "--new-session",
        *ro_bind_system_usr_args(*tool_paths),
    ]
    if info_fd is not None:
        args += ["--info-fd", str(info_fd)]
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
    if extra_env:
        for env_key, env_val in sorted(extra_env.items()):
            sandbox += ["--setenv", str(env_key), str(env_val)]
    if not memory_scope:
        return sandbox
    mem_limit, tasks_max, _ = _sandbox_limits()
    systemd_run = shutil.which("systemd-run")
    if not systemd_run:
        raise FileNotFoundError("systemd-run is required to cap sanitizer/fuzzer memory")
    return [
        systemd_run,
        "--user",
        "--scope",
        "--quiet",
        f"--property=MemoryMax={mem_limit}",
        "--property=MemorySwapMax=0",
        f"--property=TasksMax={tasks_max}",
        "--",
        *sandbox,
    ]


def _extract_compiler_warnings(stderr_text: str) -> list[str]:
    warnings: list[str] = []
    for line in (stderr_text or "").splitlines():
        if ": warning:" in line.lower():
            warnings.append(line.strip())
            if len(warnings) >= 100:
                break
    return warnings


def _with_prlimit(
    command: list[str],
    *,
    cpu_seconds: int,
    file_size_bytes: int,
    address_space_bytes: int,
    include_address_space: bool = True,
) -> list[str]:
    """Apply per-process OS resource limits inside the sandbox without unsafe preexec_fn."""
    _, _, nofile_limit = _sandbox_limits()
    prlimit = shutil.which("prlimit")
    if not prlimit:
        raise FileNotFoundError("prlimit (util-linux) is required to enforce per-process CPU, memory, and file limits")
    cmd = [
        prlimit,
        f"--cpu={max(1, cpu_seconds)}:{max(2, cpu_seconds + 1)}",
        f"--fsize={file_size_bytes}:{file_size_bytes}",
        f"--nofile={nofile_limit}:{nofile_limit}",
        "--core=0:0",
    ]
    if include_address_space:
        cmd.insert(2, f"--as={address_space_bytes}:{address_space_bytes}")
    return [*cmd, "--", *command]


def _drain_info_fd(r_fd: int) -> bool:
    """Drain bubblewrap --info-fd pipe and confirm child-pid was emitted."""
    chunks: list[bytes] = []
    try:
        os.set_blocking(r_fd, False)
        read_deadline = time.monotonic() + 0.25
        while time.monotonic() < read_deadline:
            ready, _, _ = select.select([r_fd], [], [], 0.05)
            if not ready:
                break
            try:
                part = os.read(r_fd, 4096)
            except BlockingIOError:
                break
            if not part:
                break
            chunks.append(part)
        info_text = b"".join(chunks).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        info_text = b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass
    return '"child-pid"' in info_text


def _safe_wait_killed(target_proc: subprocess.Popen[bytes]) -> None:
    try:
        target_proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            target_proc.kill()
            target_proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _close_fd_quiet(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _run_sandboxed(
    bwrap: str,
    work: Path,
    command: list[str],
    *,
    stdout_path: Path,
    stderr_path: Path,
    timeout_seconds: int,
    cpu_seconds: int,
    file_size_bytes: int | None = None,
    address_space_bytes: int | None = None,
    include_address_space: bool = True,
    memory_scope: bool = True,
    rapidcheck_root: Path | None = None,
    read_only_work: bool = False,
    stdin_bytes: bytes | None = None,
    extra_env: dict[str, str] | None = None,
    result_collector: dict[str, Any] | None = None,
) -> tuple[int | None, bool, str | None]:
    """Execute command inside bwrap + systemd-run with unspoofable --info-fd verification.

    Returns (returncode, sandbox_entered, error_kind) where error_kind is None | 'TIMEOUT' | 'CANCELLED' | 'OSERROR:...'.
    """
    settings = _sandbox_settings()
    mem_limit = settings["memory_limit_bytes"]
    resolved_as = address_space_bytes if address_space_bytes is not None else mem_limit
    resolved_fsize = file_size_bytes if file_size_bytes is not None else settings["runtime_file_size_limit_bytes"]
    ctx = _JOB_EXEC_CTX.get()
    cancel_event = ctx.get("cancel_event") if ctx else None
    if cancel_event is not None and cancel_event.is_set():
        return None, False, "CANCELLED"
    merged_env = dict(extra_env) if extra_env else {}
    r_fd, w_fd = os.pipe()
    os.set_inheritable(w_fd, True)
    r_res = w_res = -1
    if result_collector is not None:
        r_res, w_res = os.pipe()
        os.set_inheritable(w_res, True)
        merged_env["VERISPEC_RESULT_FD"] = str(w_res)
        result_collector["text"] = ""
        result_collector["truncated"] = False
    try:
        limited_cmd = _with_prlimit(
            command,
            cpu_seconds=cpu_seconds,
            file_size_bytes=resolved_fsize,
            address_space_bytes=resolved_as,
            include_address_space=include_address_space,
        )
        full_cmd = _sandbox_prefix(
            bwrap,
            work,
            memory_scope=memory_scope,
            rapidcheck_root=rapidcheck_root,
            info_fd=w_fd,
            read_only_work=read_only_work,
            extra_env=merged_env or None,
            tool_paths=(command[0],) if command else (),
        ) + limited_cmd
    except (OSError, FileNotFoundError) as exc:
        _close_fd_quiet(w_fd)
        _close_fd_quiet(r_fd)
        _close_fd_quiet(w_res)
        _close_fd_quiet(r_res)
        return None, False, f"OSERROR:{type(exc).__name__}"

    pass_fds: tuple[int, ...] = (w_fd, w_res) if w_res >= 0 else (w_fd,)
    res_buf = bytearray()
    res_truncated = False
    drain_thread: threading.Thread | None = None
    if r_res >= 0:
        def _drain_result() -> None:
            nonlocal res_truncated
            while True:
                try:
                    chunk = os.read(r_res, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                rem_cap = _MAX_RESULT_STREAM_BYTES - len(res_buf)
                if rem_cap > 0:
                    res_buf.extend(chunk[:rem_cap])
                if len(chunk) > max(0, rem_cap):
                    res_truncated = True

        drain_thread = threading.Thread(target=_drain_result, daemon=True)
        drain_thread.start()

    proc: subprocess.Popen[bytes] | None = None
    try:
        with ExitStack() as stack:
            out = stack.enter_context(stdout_path.open("wb"))
            err = stack.enter_context(stderr_path.open("wb"))
            stdin_handle: Any = None
            if stdin_bytes is not None:
                stdin_tf = stack.enter_context(tempfile.TemporaryFile())
                stdin_tf.write(stdin_bytes)
                stdin_tf.flush()
                stdin_tf.seek(0)
                stdin_handle = stdin_tf
            proc = subprocess.Popen(
                full_cmd,
                cwd=work,
                stdin=stdin_handle,
                stdout=out,
                stderr=err,
                shell=False,
                pass_fds=pass_fds,
                start_new_session=True,
            )
            if ctx is not None:
                with ctx["lock"]:
                    ctx["procs"].add(proc)
            _close_fd_quiet(w_fd)
            w_fd = -1
            _close_fd_quiet(w_res)
            w_res = -1
            if cancel_event is not None and cancel_event.is_set():
                _terminate_proc_group(proc)
                _safe_wait_killed(proc)
                return None, False, "CANCELLED"
            deadline = time.monotonic() + float(timeout_seconds)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    _terminate_proc_group(proc)
                    _safe_wait_killed(proc)
                    return None, False, "TIMEOUT"
                step = min(remaining, 0.2) if cancel_event is not None else remaining
                try:
                    rc = proc.wait(timeout=step)
                    break
                except subprocess.TimeoutExpired:
                    if cancel_event is not None and cancel_event.is_set():
                        _terminate_proc_group(proc)
                        _safe_wait_killed(proc)
                        return None, False, "CANCELLED"
                    continue
    except OSError as exc:
        if proc is not None and proc.poll() is None:
            _terminate_proc_group(proc)
            _safe_wait_killed(proc)
        return None, False, f"OSERROR:{type(exc).__name__}"
    finally:
        if proc is not None:
            if proc.poll() is None:
                _terminate_proc_group(proc)
                _safe_wait_killed(proc)
            if ctx is not None:
                with ctx["lock"]:
                    ctx["procs"].discard(proc)
        _close_fd_quiet(w_fd)
        _close_fd_quiet(w_res)
        if drain_thread is not None:
            drain_thread.join(timeout=1.5)
        _close_fd_quiet(r_res)
        if result_collector is not None:
            result_collector["text"] = bytes(res_buf).decode("utf-8", errors="replace")
            result_collector["truncated"] = res_truncated
        sandbox_entered = _drain_info_fd(r_fd)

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
    timed_out_stage: str | None = None,
) -> dict | None:
    """Detect timeouts, startup failures, or pre-exec bwrap/systemd blocks (cannot be spoofed)."""
    elapsed = time.perf_counter() - started
    if err_kind == "CANCELLED":
        return asdict(RunResult(
            "CANCELLED", f"{stage_label} was terminated after cancellation was requested.",
            elapsed_seconds=elapsed, compiler=compiler,
            compile_flags=compile_flags, sanitizer=sanitizer,
        ))
    if err_kind == "TIMEOUT":
        return asdict(RunResult(
            "TIMEOUT", f"{stage_label} exceeded its time limit.",
            elapsed_seconds=elapsed, compiler=compiler,
            compile_flags=compile_flags, sanitizer=sanitizer,
            timed_out_stage=timed_out_stage,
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


def _enforce_isolated_candidate_object(
    candidate_obj: Path,
    *,
    started: float,
    compiler: str,
    compile_flags: list[str],
    sanitizer: str | None = None,
) -> dict | None:
    """Block or neutralize any candidate that defines a colliding C `main` entrypoint (e.g., via #undef main)."""
    nm_bin = shutil.which("nm")
    if not nm_bin or not candidate_obj.is_file():
        return None
    try:
        res = subprocess.run(
            [nm_bin, "-P", "--defined-only", str(candidate_obj)],
            capture_output=True,
            text=True,
            timeout=5,
            shell=False,
            check=False,
        )
        defined = {
            line.split()[0].lstrip("_")
            for line in (res.stdout or "").splitlines()
            if line.strip() and len(line.split()) >= 2 and line.split()[1] in {"T", "t", "D", "B"}
        }
        if "main" in defined:
            objcopy_bin = shutil.which("objcopy")
            if objcopy_bin:
                redef = subprocess.run(
                    [objcopy_bin, "--redefine-sym", "main=verispec_candidate_main", str(candidate_obj)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    shell=False,
                    check=False,
                )
                if redef.returncode == 0:
                    return None
            return asdict(RunResult(
                "COMPILE_FAILED",
                "Candidate source attempted to redefine or hijack the harness main entrypoint.",
                1,
                time.perf_counter() - started,
                "",
                "[candidate isolation] Defined colliding symbol 'main' in candidate object.",
                compiler,
                compile_flags,
                sanitizer,
            ))
    except (OSError, subprocess.TimeoutExpired):
        return None
    return None


def _remaining_stage_seconds(
    default_seconds: int,
    deadline_monotonic: float | None,
    *,
    started: float,
    compiler: str,
    compile_flags: list[str],
    sanitizer: str | None,
    stage_label: str,
    timed_out_stage: str,
) -> tuple[int | None, dict | None]:
    if deadline_monotonic is None:
        return max(1, int(default_seconds)), None
    rem = deadline_monotonic - time.monotonic()
    if rem <= 0.5:
        return None, asdict(RunResult(
            "TIMEOUT",
            f"{stage_label} exceeded its stage wall-clock deadline.",
            elapsed_seconds=time.perf_counter() - started,
            compiler=compiler,
            compile_flags=compile_flags,
            sanitizer=sanitizer,
            timed_out_stage=timed_out_stage,
        ))
    return max(1, min(int(default_seconds), int(rem))), None


def _compile_and_link_separate_tus(
    *,
    root: Path,
    bwrap: str,
    compiler: str,
    candidate_source: str,
    harness_source: str,
    candidate_flags: list[str],
    harness_flags: list[str],
    link_flags: list[str],
    compiler_fsize: int,
    timeout_seconds: int,
    started: float,
    deadline_monotonic: float | None = None,
    rapidcheck_root: Path | None = None,
    sanitizer: str | None = None,
    candidate_stage: str = "candidate compilation",
    harness_stage: str = "oracle and harness compilation",
    link_stage: str = "link",
    fail_prefix: str = "task candidate",
    inline_anchor_code: str | None = None,
    linkage_hint: str | None = None,
) -> tuple[Path | None, dict | None]:
    """Compile candidate and harness in physically separate dirs, then link objects cleanly."""
    cand_dir = root / "candidate_compile"
    harness_dir = root / "harness_compile"
    link_dir = root / "link"
    cand_dir.mkdir()
    harness_dir.mkdir()
    link_dir.mkdir()
    (cand_dir / "candidate.cpp").write_text(candidate_source, encoding="utf-8")
    (harness_dir / "harness.cpp").write_text(harness_source, encoding="utf-8")

    def _compile_candidate(src_text: str) -> dict | None:
        (cand_dir / "candidate.cpp").write_text(src_text, encoding="utf-8")
        step1_sec, to1 = _remaining_stage_seconds(
            timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=candidate_flags, sanitizer=sanitizer,
            stage_label=candidate_stage.capitalize(), timed_out_stage="compilation",
        )
        if to1 or step1_sec is None:
            return to1
        c_out, c_err = cand_dir / "compile.stdout", cand_dir / "compile.stderr"
        rc_s1, entered_s1, err_kind_s1 = _run_sandboxed(
            bwrap,
            cand_dir,
            [compiler, *candidate_flags, "-Dmain=verispec_candidate_main", "-c", "/work/candidate.cpp", "-o", "/work/candidate.o"],
            stdout_path=c_out,
            stderr_path=c_err,
            timeout_seconds=step1_sec,
            cpu_seconds=step1_sec,
            file_size_bytes=compiler_fsize,
        )
        infra_s1 = _classify_infra_failure(
            rc_s1, entered_s1, err_kind_s1, c_out, c_err, started, compiler,
            candidate_stage.capitalize(), candidate_flags, sanitizer, timed_out_stage="compilation",
        )
        if infra_s1:
            return infra_s1
        if rc_s1:
            return asdict(RunResult(
                "COMPILE_FAILED", f"{candidate_stage.capitalize()} rejected the {fail_prefix}.",
                rc_s1, time.perf_counter() - started, _read_limited(c_out),
                f"[{candidate_stage}]\n" + _read_limited(c_err), compiler, candidate_flags, sanitizer,
            ))
        return _enforce_isolated_candidate_object(
            cand_dir / "candidate.o", started=started, compiler=compiler,
            compile_flags=candidate_flags, sanitizer=sanitizer,
        )

    # Stage 1: candidate only — harness.cpp does not exist in cand_dir!
    cand_err = _compile_candidate(candidate_source)
    if cand_err:
        return None, cand_err

    # Stage 2: harness only — candidate.cpp does not exist in harness_dir!
    step2_sec, to2 = _remaining_stage_seconds(
        timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
        compile_flags=harness_flags, sanitizer=sanitizer,
        stage_label=harness_stage.capitalize(), timed_out_stage="compilation",
    )
    if to2 or step2_sec is None:
        return None, to2
    h_out, h_err = harness_dir / "compile.stdout", harness_dir / "compile.stderr"
    rc, entered, err_kind = _run_sandboxed(
        bwrap,
        harness_dir,
        [compiler, *harness_flags, "-c", "/work/harness.cpp", "-o", "/work/harness.o"],
        stdout_path=h_out,
        stderr_path=h_err,
        timeout_seconds=step2_sec,
        cpu_seconds=step2_sec,
        file_size_bytes=compiler_fsize,
        rapidcheck_root=rapidcheck_root,
    )
    infra = _classify_infra_failure(
        rc, entered, err_kind, h_out, h_err, started, compiler,
        harness_stage.capitalize(), harness_flags, sanitizer, timed_out_stage="compilation",
    )
    if infra:
        return None, infra
    if rc:
        return None, asdict(RunResult(
            "COMPILE_FAILED", f"{harness_stage.capitalize()} rejected the {fail_prefix}.",
            rc, time.perf_counter() - started, _read_limited(h_out),
            f"[{harness_stage}]\n" + _read_limited(h_err), compiler, harness_flags, sanitizer,
        ))

    # Stage 3: link ONLY object files in link_dir (neither .cpp source exists in link_dir!)
    def _run_link() -> tuple[int | None, dict | None, str]:
        shutil.copy2(cand_dir / "candidate.o", link_dir / "candidate.o")
        shutil.copy2(harness_dir / "harness.o", link_dir / "harness.o")
        step3_sec, to3 = _remaining_stage_seconds(
            timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=link_flags, sanitizer=sanitizer,
            stage_label=link_stage.capitalize(), timed_out_stage="compilation",
        )
        if to3 or step3_sec is None:
            return None, to3, ""
        l_out, l_err = link_dir / "link.stdout", link_dir / "link.stderr"
        l_rc, l_entered, l_err_kind = _run_sandboxed(
            bwrap,
            link_dir,
            [compiler, *link_flags],
            stdout_path=l_out,
            stderr_path=l_err,
            timeout_seconds=step3_sec,
            cpu_seconds=step3_sec,
            file_size_bytes=compiler_fsize,
            rapidcheck_root=rapidcheck_root,
        )
        l_infra = _classify_infra_failure(
            l_rc, l_entered, l_err_kind, l_out, l_err, started, compiler,
            link_stage.capitalize(), link_flags, sanitizer, timed_out_stage="compilation",
        )
        if l_infra:
            return l_rc, l_infra, ""
        err_txt = _read_limited(l_err)
        if l_rc:
            return l_rc, asdict(RunResult(
                "COMPILE_FAILED", f"{link_stage.capitalize()} rejected the {fail_prefix}.",
                l_rc, time.perf_counter() - started, _read_limited(l_out),
                f"[{link_stage}]\n" + err_txt, compiler, link_flags, sanitizer,
            )), err_txt
        return 0, None, err_txt

    _, link_err, link_err_txt = _run_link()
    if link_err is not None:
        if (
            inline_anchor_code
            and link_err.get("status") == "COMPILE_FAILED"
            and "undefined reference" in link_err_txt.lower()
        ):
            anchored_source = candidate_source.rstrip() + "\n#undef main\n" + inline_anchor_code.strip() + "\n"
            anchor_compile_err = _compile_candidate(anchored_source)
            if anchor_compile_err is None:
                _, retry_err, _ = _run_link()
                if retry_err is None:
                    return link_dir / "program", None
        if linkage_hint and link_err.get("status") == "COMPILE_FAILED" and "undefined reference" in link_err_txt.lower():
            link_err["stderr"] = f"{link_err.get('stderr', '')}\n{linkage_hint}".strip()
        return None, link_err
    return link_dir / "program", None


def verify_cpp(
    source: str,
    *,
    timeout_seconds: int = 15,
    run_seconds: int = 3,
    deadline_monotonic: float | None = None,
) -> dict:
    """Compile in a private temp directory; run ONLY compiled binary in isolated /work scratch dir inside Linux bubblewrap."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Execution")
    if blocked:
        return blocked
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "Execution preflight failed: missing compiler or bubblewrap."))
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
        compiler_fsize = _sandbox_settings()["compiler_file_size_limit_bytes"]
        comp_sec, to_c = _remaining_stage_seconds(
            timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=None, stage_label="Compilation", timed_out_stage="compilation",
        )
        if to_c or comp_sec is None:
            return to_c or asdict(RunResult("TIMEOUT", "Compilation timed out.", timed_out_stage="compilation"))
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            build_dir,
            [compiler, *compile_flags, "/work/main.cpp", "-o", "/work/program"],
            stdout_path=compile_out,
            stderr_path=compile_err,
            timeout_seconds=comp_sec,
            cpu_seconds=comp_sec,
            file_size_bytes=compiler_fsize,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, compile_out, compile_err, started, compiler, "Compilation", compile_flags,
            timed_out_stage="compilation",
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
        # Grant execute bit (0o755) inside isolated run_dir (without source files) with RLIMIT_FSIZE cap on /work.
        os.chmod(run_dir / "program", 0o755)  # noqa: S103
        run_sec, to_r = _remaining_stage_seconds(
            run_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=None, stage_label="Sandboxed program", timed_out_stage="runtime",
        )
        if to_r or run_sec is None:
            return to_r or asdict(RunResult("TIMEOUT", "Runtime timed out.", timed_out_stage="runtime"))
        out_path, err_path = root / "run.stdout", root / "run.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=run_sec,
            cpu_seconds=run_sec,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler, "Sandboxed program", compile_flags,
            timed_out_stage="runtime",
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
    deadline_monotonic: float | None = None,
) -> dict:
    """Build candidate and oracle harness in physically separate dirs; run ONLY linked binary in read-only /work."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Execution")
    if blocked:
        return blocked
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "Execution preflight failed: missing compiler or bubblewrap."))
    if not 1 <= timeout_seconds <= 120 or not 1 <= run_seconds <= 30:
        raise ValueError("Translation-unit verification timeout is outside the allowed range.")

    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0"]
    with tempfile.TemporaryDirectory(prefix="verispec-task-") as temporary:
        root = Path(temporary)
        run_dir = root / "run"
        run_dir.mkdir()
        compiler_fsize = _sandbox_settings()["compiler_file_size_limit_bytes"]
        prog_path, err_res = _compile_and_link_separate_tus(
            root=root,
            bwrap=bwrap,
            compiler=compiler,
            candidate_source=candidate_source,
            harness_source=harness_source,
            candidate_flags=compile_flags,
            harness_flags=compile_flags,
            link_flags=["-std=c++17", "/work/candidate.o", "/work/harness.o", "-o", "/work/program"],
            compiler_fsize=compiler_fsize,
            timeout_seconds=timeout_seconds,
            started=started,
            deadline_monotonic=deadline_monotonic,
            fail_prefix="task candidate",
        )
        if err_res is not None or prog_path is None:
            return err_res or asdict(RunResult("COMPILE_FAILED", "Separate translation-unit build failed."))

        # Copy ONLY the linked binary into a fresh read-only run dir so neither source exists at runtime.
        shutil.copy2(prog_path, run_dir / "program")
        os.chmod(run_dir / "program", 0o755)  # noqa: S103
        run_sec, to_r = _remaining_stage_seconds(
            run_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=None, stage_label="Sandboxed development-task candidate",
            timed_out_stage="runtime",
        )
        if to_r or run_sec is None:
            return to_r or asdict(RunResult("TIMEOUT", "Runtime timed out.", timed_out_stage="runtime"))
        stdout_path, stderr_path = root / "run.stdout", root / "run.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            timeout_seconds=run_sec,
            cpu_seconds=run_sec,
            read_only_work=True,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, stdout_path, stderr_path, started, compiler,
            "Sandboxed development-task candidate", compile_flags, timed_out_stage="runtime",
        )
        if infra:
            return infra
        return asdict(RunResult(
            "PASS" if rc == 0 else "RUN_FAILED",
            "Sandboxed development-task harness passed." if rc == 0 else "Sandboxed development-task harness rejected the candidate.",
            rc, time.perf_counter() - started, _read_limited(stdout_path), _read_limited(stderr_path),
            compiler, compile_flags,
        ))


def _compile_trusted_binary(
    *,
    build_dir: Path,
    bwrap: str,
    compiler: str,
    source_text: str,
    compile_flags: list[str],
    output_name: str,
    compiler_fsize: int,
    timeout_seconds: int,
    started: float,
    deadline_monotonic: float | None,
    stage_label: str,
) -> tuple[Path | None, dict | None]:
    """Compile a trusted VeriSpec-generated C++ helper alone in its own directory (no candidate objects present)."""
    build_dir.mkdir(exist_ok=True)
    (build_dir / "trusted.cpp").write_text(source_text, encoding="utf-8")
    out_p, err_p = build_dir / "compile.stdout", build_dir / "compile.stderr"
    step_sec, to_err = _remaining_stage_seconds(
        timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
        compile_flags=compile_flags, sanitizer=None,
        stage_label=stage_label, timed_out_stage="compilation",
    )
    if to_err or step_sec is None:
        return None, to_err
    rc, entered, err_kind = _run_sandboxed(
        bwrap,
        build_dir,
        [compiler, *compile_flags, "/work/trusted.cpp", "-o", f"/work/{output_name}"],
        stdout_path=out_p,
        stderr_path=err_p,
        timeout_seconds=step_sec,
        cpu_seconds=step_sec,
        file_size_bytes=compiler_fsize,
    )
    infra = _classify_infra_failure(
        rc, entered, err_kind, out_p, err_p, started, compiler,
        stage_label, compile_flags, timed_out_stage="compilation",
    )
    if infra:
        return None, infra
    if rc:
        return None, asdict(RunResult(
            "COMPILE_FAILED", f"{stage_label} failed.", rc,
            time.perf_counter() - started, _read_limited(out_p),
            f"[{stage_label.lower()}]\n" + _read_limited(err_p), compiler, compile_flags,
        ))
    return build_dir / output_name, None


def verify_cpp_isolated_worker(
    candidate_source: str,
    worker_driver_source: str,
    *,
    worker_runner_source: str | None = None,
    stdin_bytes: bytes = b"",
    timeout_seconds: int = 30,
    run_seconds: int = 10,
    deadline_monotonic: float | None = None,
    inline_anchor_code: str | None = None,
    linkage_hint: str | None = None,
) -> dict:
    """Compile candidate and worker/supervisor separately; two-binary mode keeps VERISPEC_RESULT_FD out of candidate address space."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Isolated worker execution")
    if blocked:
        return blocked
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "Execution preflight failed: missing compiler or bubblewrap."))
    if not 1 <= timeout_seconds <= 120 or not 1 <= run_seconds <= 30:
        raise ValueError("Worker verification timeout is outside the allowed range.")

    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", "-O0"]
    with tempfile.TemporaryDirectory(prefix="verispec-worker-") as temporary:
        root = Path(temporary)
        run_dir = root / "run"
        run_dir.mkdir()
        compiler_fsize = _sandbox_settings()["compiler_file_size_limit_bytes"]
        if worker_runner_source is not None:
            sup_path, sup_err = _compile_trusted_binary(
                build_dir=root / "supervisor_build",
                bwrap=bwrap,
                compiler=compiler,
                source_text=worker_driver_source,
                compile_flags=compile_flags,
                output_name="program",
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                stage_label="Worker supervisor compilation",
            )
            if sup_err is not None or sup_path is None:
                return sup_err or asdict(RunResult("COMPILE_FAILED", "Worker supervisor build failed."))
            runner_path, err_res = _compile_and_link_separate_tus(
                root=root,
                bwrap=bwrap,
                compiler=compiler,
                candidate_source=candidate_source,
                harness_source=worker_runner_source,
                candidate_flags=compile_flags,
                harness_flags=compile_flags,
                link_flags=["-std=c++17", "/work/candidate.o", "/work/harness.o", "-o", "/work/program"],
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                candidate_stage="candidate compilation",
                harness_stage="worker runner compilation",
                link_stage="worker runner link",
                fail_prefix="candidate",
                inline_anchor_code=inline_anchor_code,
                linkage_hint=linkage_hint,
            )
            if err_res is not None or runner_path is None:
                return err_res or asdict(RunResult("COMPILE_FAILED", "Candidate runner build failed."))
            shutil.copy2(sup_path, run_dir / "program")
            os.chmod(run_dir / "program", 0o755)  # noqa: S103
            shutil.copy2(runner_path, run_dir / "candidate_runner")
            os.chmod(run_dir / "candidate_runner", 0o755)  # noqa: S103
        else:
            prog_path, err_res = _compile_and_link_separate_tus(
                root=root,
                bwrap=bwrap,
                compiler=compiler,
                candidate_source=candidate_source,
                harness_source=worker_driver_source,
                candidate_flags=compile_flags,
                harness_flags=compile_flags,
                link_flags=["-std=c++17", "/work/candidate.o", "/work/harness.o", "-o", "/work/program"],
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                candidate_stage="candidate compilation",
                harness_stage="worker driver compilation",
                link_stage="worker link",
                fail_prefix="candidate",
                inline_anchor_code=inline_anchor_code,
                linkage_hint=linkage_hint,
            )
            if err_res is not None or prog_path is None:
                return err_res or asdict(RunResult("COMPILE_FAILED", "Isolated worker build failed."))
            shutil.copy2(prog_path, run_dir / "program")
            os.chmod(run_dir / "program", 0o755)  # noqa: S103
        run_sec, to_r = _remaining_stage_seconds(
            run_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=None, stage_label="Isolated worker execution",
            timed_out_stage="runtime",
        )
        if to_r or run_sec is None:
            return to_r or asdict(RunResult("TIMEOUT", "Worker runtime timed out.", timed_out_stage="runtime"))
        stdout_path, stderr_path = root / "run.stdout", root / "run.stderr"
        collector: dict[str, Any] = {}
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=stdout_path,
            stderr_path=stderr_path,
            timeout_seconds=run_sec,
            cpu_seconds=run_sec,
            read_only_work=True,
            stdin_bytes=stdin_bytes,
            result_collector=collector,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, stdout_path, stderr_path, started, compiler,
            "Isolated worker execution", compile_flags, timed_out_stage="runtime",
        )
        if infra:
            return {**infra, "result_stream": "", "result_truncated": False}
        return {
            **asdict(RunResult(
                "PASS" if rc == 0 else "RUN_FAILED",
                "Isolated candidate worker completed cleanly." if rc == 0 else "Isolated candidate worker exited nonzero.",
                rc, time.perf_counter() - started, _read_limited(stdout_path), _read_limited(stderr_path),
                compiler, compile_flags,
            )),
            "result_stream": str(collector.get("text") or ""),
            "result_truncated": bool(collector.get("truncated")),
        }


def verify_cpp_sanitized(
    source: str,
    sanitizer: str,
    *,
    harness_source: str | None = None,
    timeout_seconds: int = 30,
    run_seconds: int = 10,
    deadline_monotonic: float | None = None,
    inline_anchor_code: str | None = None,
    linkage_hint: str | None = None,
) -> dict:
    """Run the same fail-closed pipeline with one fixed compiler sanitizer."""
    if sanitizer not in {"address", "undefined", "thread"}:
        raise ValueError("Unsupported sanitizer")
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Sanitizer execution")
    if blocked:
        return blocked
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "Sanitizer preflight failed: missing compiler or bubblewrap."))
    flags = ["-fsanitize=" + sanitizer, "-fno-omit-frame-pointer", "-O1"]
    return _verify_cpp_with_flags(
        source,
        flags,
        compiler,
        bwrap,
        timeout_seconds,
        run_seconds,
        sanitizer,
        harness_source=harness_source,
        deadline_monotonic=deadline_monotonic,
        inline_anchor_code=inline_anchor_code,
        linkage_hint=linkage_hint,
    )


def run_cpp_static_analysis(source: str, *, timeout_seconds: int = 30, deadline_monotonic: float | None = None) -> dict:
    compiler, bwrap, blocked = _preflight_sandbox(context_label="Static compiler diagnostics")
    if blocked:
        return blocked
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "Static diagnostics preflight failed: missing compiler or bubblewrap."))
    flags = ["-fsyntax-only", "-Wconversion", "-Wshadow"]
    return _verify_cpp_with_flags(
        source, flags, compiler, bwrap, timeout_seconds, 1, compile_only=True, deadline_monotonic=deadline_monotonic
    )


def _verify_cpp_rapidcheck_dual(
    *,
    bwrap: str,
    compiler: str,
    source: str,
    worker_source: str,
    harness_source: str,
    compile_flags: list[str],
    rc_inc: list[str],
    rc_lib: list[str],
    mount_rc: Path | None,
    compiler_fsize: int,
    timeout_seconds: int,
    run_seconds: int,
    started: float,
    deadline_monotonic: float | None,
    inline_anchor_code: str | None = None,
    linkage_hint: str | None = None,
    worker_runner_source: str | None = None,
) -> dict:
    """Execute RapidCheck oracle and candidate worker in two separate bubblewrap namespaces over pipes."""
    with tempfile.TemporaryDirectory(prefix="verispec-rc-dual-") as temp:
        root = Path(temp)
        worker_build = root / "worker_build"
        worker_run = root / "worker_run"
        oracle_build = root / "oracle_build"
        oracle_run = root / "oracle_run"
        for d in (worker_build, worker_run, oracle_build, oracle_run):
            d.mkdir()

        if worker_runner_source is not None:
            sup_path, sup_err = _compile_trusted_binary(
                build_dir=root / "worker_sup_build",
                bwrap=bwrap,
                compiler=compiler,
                source_text=worker_source,
                compile_flags=compile_flags,
                output_name="worker",
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                stage_label="RapidCheck worker supervisor compilation",
            )
            if sup_err is not None or sup_path is None:
                return sup_err or asdict(RunResult("COMPILE_FAILED", "RapidCheck worker supervisor build failed."))
            runner_path, err_res = _compile_and_link_separate_tus(
                root=worker_build,
                bwrap=bwrap,
                compiler=compiler,
                candidate_source=source,
                harness_source=worker_runner_source,
                candidate_flags=compile_flags,
                harness_flags=compile_flags,
                link_flags=["-std=c++17", "/work/candidate.o", "/work/harness.o", "-o", "/work/program"],
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                candidate_stage="candidate compilation",
                harness_stage="rapidcheck worker runner compilation",
                link_stage="rapidcheck worker runner link",
                fail_prefix="source",
                inline_anchor_code=inline_anchor_code,
                linkage_hint=linkage_hint,
            )
            if err_res is not None or runner_path is None:
                return err_res or asdict(RunResult("COMPILE_FAILED", "RapidCheck worker runner build failed."))
            shutil.copy2(sup_path, worker_run / "worker")
            os.chmod(worker_run / "worker", 0o755)  # noqa: S103
            shutil.copy2(runner_path, worker_run / "candidate_runner")
            os.chmod(worker_run / "candidate_runner", 0o755)  # noqa: S103
        else:
            worker_prog, err_res = _compile_and_link_separate_tus(
                root=worker_build,
                bwrap=bwrap,
                compiler=compiler,
                candidate_source=source,
                harness_source=worker_source,
                candidate_flags=compile_flags,
                harness_flags=compile_flags,
                link_flags=["-std=c++17", "/work/candidate.o", "/work/harness.o", "-o", "/work/program"],
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                candidate_stage="candidate compilation",
                harness_stage="rapidcheck worker compilation",
                link_stage="rapidcheck worker link",
                fail_prefix="source",
                inline_anchor_code=inline_anchor_code,
                linkage_hint=linkage_hint,
            )
            if err_res is not None or worker_prog is None:
                return err_res or asdict(RunResult("COMPILE_FAILED", "RapidCheck worker build failed."))
            shutil.copy2(worker_prog, worker_run / "worker")
            os.chmod(worker_run / "worker", 0o755)  # noqa: S103

        (oracle_build / "harness.cpp").write_text(harness_source, encoding="utf-8")
        oc_out, oc_err = oracle_build / "compile.stdout", oracle_build / "compile.stderr"
        oc_sec, to_oc = _remaining_stage_seconds(
            timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=[*compile_flags, *rc_inc, *rc_lib], sanitizer=None,
            stage_label="RapidCheck oracle compilation", timed_out_stage="compilation",
        )
        if to_oc or oc_sec is None:
            return to_oc or asdict(RunResult("TIMEOUT", "RapidCheck oracle compilation timed out.", timed_out_stage="compilation"))
        rc_c, entered_c, err_kind_c = _run_sandboxed(
            bwrap,
            oracle_build,
            [compiler, *compile_flags, *rc_inc, "/work/harness.cpp", *rc_lib, "-o", "/work/oracle"],
            stdout_path=oc_out,
            stderr_path=oc_err,
            timeout_seconds=oc_sec,
            cpu_seconds=oc_sec,
            file_size_bytes=compiler_fsize,
            rapidcheck_root=mount_rc,
        )
        infra_c = _classify_infra_failure(
            rc_c, entered_c, err_kind_c, oc_out, oc_err, started, compiler,
            "RapidCheck oracle compilation", [*compile_flags, *rc_inc, *rc_lib], timed_out_stage="compilation",
        )
        if infra_c:
            return infra_c
        if rc_c:
            return asdict(RunResult(
                "COMPILE_FAILED", "RapidCheck oracle compilation rejected the specification.",
                rc_c, time.perf_counter() - started, _read_limited(oc_out),
                "[rapidcheck oracle compilation]\n" + _read_limited(oc_err),
                compiler, [*compile_flags, *rc_inc, *rc_lib],
            ))
        shutil.copy2(oracle_build / "oracle", oracle_run / "oracle")
        os.chmod(oracle_run / "oracle", 0o755)  # noqa: S103

        run_sec, to_r = _remaining_stage_seconds(
            run_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=None, stage_label="RapidCheck run", timed_out_stage="runtime",
        )
        if to_r or run_sec is None:
            return to_r or asdict(RunResult("TIMEOUT", "RapidCheck run timed out.", timed_out_stage="runtime"))

        settings = _sandbox_settings()
        mem_limit = settings["memory_limit_bytes"]
        runtime_fsize = settings["runtime_file_size_limit_bytes"]
        ctx = _JOB_EXEC_CTX.get()
        cancel_event = ctx.get("cancel_event") if ctx else None
        if cancel_event is not None and cancel_event.is_set():
            return asdict(RunResult(
                "CANCELLED", "RapidCheck run was cancelled prior to execution.",
                elapsed_seconds=time.perf_counter() - started, compiler=compiler,
                compile_flags=compile_flags,
            ))

        r_o2w = w_o2w = r_w2o = w_w2o = r_info_w = w_info_w = r_info_o = w_info_o = -1
        worker_out, worker_err = root / "worker.stdout", root / "worker.stderr"
        oracle_out, oracle_err = root / "oracle.stdout", root / "oracle.stderr"
        worker_proc: subprocess.Popen[bytes] | None = None
        oracle_proc: subprocess.Popen[bytes] | None = None
        worker_rc: int | None = None
        oracle_rc: int | None = None
        err_kind: str | None = None

        try:
            r_o2w, w_o2w = os.pipe()
            r_w2o, w_w2o = os.pipe()
            r_info_w, w_info_w = os.pipe()
            r_info_o, w_info_o = os.pipe()
            for fd in (r_o2w, w_w2o, w_info_w, w_o2w, r_w2o, w_info_o):
                os.set_inheritable(fd, True)

            worker_cmd = _sandbox_prefix(
                bwrap, worker_run, memory_scope=True, info_fd=w_info_w, read_only_work=True,
                extra_env={"VERISPEC_RESULT_FD": str(w_w2o)}, tool_paths=(compiler,),
            ) + _with_prlimit(
                ["/work/worker"],
                cpu_seconds=run_sec,
                file_size_bytes=runtime_fsize,
                address_space_bytes=mem_limit,
            )
            oracle_cmd = _sandbox_prefix(
                bwrap, oracle_run, memory_scope=True, rapidcheck_root=mount_rc, info_fd=w_info_o, read_only_work=True,
                extra_env={"VERISPEC_TO_WORKER_FD": str(w_o2w), "VERISPEC_FROM_WORKER_FD": str(r_w2o)},
                tool_paths=(compiler,),
            ) + _with_prlimit(
                ["/work/oracle"],
                cpu_seconds=run_sec,
                file_size_bytes=runtime_fsize,
                address_space_bytes=mem_limit,
            )
            with ExitStack() as stack:
                wf_out = stack.enter_context(worker_out.open("wb"))
                wf_err = stack.enter_context(worker_err.open("wb"))
                of_out = stack.enter_context(oracle_out.open("wb"))
                of_err = stack.enter_context(oracle_err.open("wb"))

                worker_proc = subprocess.Popen(
                    worker_cmd, cwd=worker_run, stdin=r_o2w, stdout=wf_out, stderr=wf_err,
                    shell=False, pass_fds=(w_info_w, r_o2w, w_w2o), start_new_session=True,
                )
                if ctx is not None:
                    with ctx["lock"]:
                        ctx["procs"].add(worker_proc)
                oracle_proc = subprocess.Popen(
                    oracle_cmd, cwd=oracle_run, stdin=subprocess.DEVNULL, stdout=of_out, stderr=of_err,
                    shell=False, pass_fds=(w_info_o, w_o2w, r_w2o), start_new_session=True,
                )
                if ctx is not None:
                    with ctx["lock"]:
                        ctx["procs"].add(oracle_proc)

                for p_fd in (r_o2w, w_o2w, r_w2o, w_w2o, w_info_w, w_info_o):
                    _close_fd_quiet(p_fd)
                r_o2w = w_o2w = r_w2o = w_w2o = w_info_w = w_info_o = -1

                deadline = time.monotonic() + float(run_sec)
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        _terminate_proc_group(oracle_proc)
                        _terminate_proc_group(worker_proc)
                        _safe_wait_killed(oracle_proc)
                        _safe_wait_killed(worker_proc)
                        err_kind = "CANCELLED"
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        _terminate_proc_group(oracle_proc)
                        _terminate_proc_group(worker_proc)
                        _safe_wait_killed(oracle_proc)
                        _safe_wait_killed(worker_proc)
                        err_kind = "TIMEOUT"
                        break
                    if oracle_proc.poll() is None:
                        try:
                            oracle_proc.wait(timeout=min(remaining, 0.1))
                        except subprocess.TimeoutExpired:
                            continue
                    if oracle_proc.poll() is not None:
                        oracle_rc = oracle_proc.returncode
                        if worker_proc.poll() is None:
                            try:
                                worker_proc.wait(timeout=min(max(0.1, deadline - time.monotonic()), 1.0))
                            except subprocess.TimeoutExpired:
                                _terminate_proc_group(worker_proc)
                                _safe_wait_killed(worker_proc)
                        worker_rc = worker_proc.poll()
                        break
        except (OSError, FileNotFoundError) as exc:
            err_kind = f"OSERROR:{type(exc).__name__}"
        finally:
            for p_ref in (oracle_proc, worker_proc):
                if p_ref is not None:
                    if p_ref.poll() is None:
                        _terminate_proc_group(p_ref)
                        _safe_wait_killed(p_ref)
                    if ctx is not None:
                        with ctx["lock"]:
                            ctx["procs"].discard(p_ref)
            for p_fd in (r_o2w, w_o2w, r_w2o, w_w2o, w_info_w, w_info_o):
                _close_fd_quiet(p_fd)
            worker_entered = _drain_info_fd(r_info_w) if r_info_w >= 0 else False
            oracle_entered = _drain_info_fd(r_info_o) if r_info_o >= 0 else False

        sandbox_entered = worker_entered and oracle_entered and err_kind is None
        infra = _classify_infra_failure(
            oracle_rc, sandbox_entered, err_kind, oracle_out, oracle_err, started, compiler,
            "RapidCheck run", [*compile_flags, *rc_inc, *rc_lib], timed_out_stage="runtime",
        )
        if infra:
            return infra
        oracle_stdout = _read_limited(oracle_out)
        oracle_stderr = _read_limited(oracle_err)
        worker_stderr = _read_limited(worker_err)
        combined_err = oracle_stderr if not worker_stderr else (
            f"{oracle_stderr}\n[worker stderr]\n{worker_stderr}" if oracle_stderr else f"[worker stderr]\n{worker_stderr}"
        )
        passed = (oracle_rc == 0) and (worker_rc == 0)
        return asdict(RunResult(
            "PASS" if passed else "RUN_FAILED",
            "RapidCheck C++17 properties passed." if passed else "RapidCheck found a property counterexample or exited nonzero.",
            oracle_rc, time.perf_counter() - started, oracle_stdout, combined_err,
            compiler, compile_flags,
        ))


def verify_cpp_rapidcheck(
    source: str,
    *,
    harness_source: str | None = None,
    worker_source: str | None = None,
    worker_runner_source: str | None = None,
    timeout_seconds: int = 30,
    run_seconds: int = 10,
    deadline_monotonic: float | None = None,
    inline_anchor_code: str | None = None,
    linkage_hint: str | None = None,
) -> dict:
    """Compile candidate and RapidCheck harness in physically separate dirs; execute in dual or isolated bwrap."""
    compiler, bwrap, blocked = _preflight_sandbox(context_label="RapidCheck execution")
    if blocked:
        return blocked
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "RapidCheck preflight failed: missing compiler or bubblewrap."))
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
    rc_inc = ["-I/opt/rapidcheck/include"] if has_bundled else []
    rc_lib = ["/opt/rapidcheck/lib/librapidcheck.a"] if has_bundled else ["-lrapidcheck"]
    mount_rc = rapidcheck_root if has_bundled else None
    compiler_fsize = _sandbox_settings()["compiler_file_size_limit_bytes"]

    if worker_source is not None and harness_source is not None:
        return _verify_cpp_rapidcheck_dual(
            bwrap=bwrap,
            compiler=compiler,
            source=source,
            worker_source=worker_source,
            harness_source=harness_source,
            compile_flags=compile_flags,
            rc_inc=rc_inc,
            rc_lib=rc_lib,
            mount_rc=mount_rc,
            compiler_fsize=compiler_fsize,
            timeout_seconds=timeout_seconds,
            run_seconds=run_seconds,
            started=started,
            deadline_monotonic=deadline_monotonic,
            inline_anchor_code=inline_anchor_code,
            linkage_hint=linkage_hint,
            worker_runner_source=worker_runner_source,
        )

    with tempfile.TemporaryDirectory(prefix="verispec-rc-") as temp:
        root = Path(temp)
        run_dir = root / "run"
        run_dir.mkdir()
        if harness_source is not None:
            prog_path, err_res = _compile_and_link_separate_tus(
                root=root,
                bwrap=bwrap,
                compiler=compiler,
                candidate_source=source,
                harness_source=harness_source,
                candidate_flags=compile_flags,
                harness_flags=[*compile_flags, *rc_inc],
                link_flags=["-std=c++17", "/work/candidate.o", "/work/harness.o", *rc_lib, "-o", "/work/program"],
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                rapidcheck_root=mount_rc,
                candidate_stage="candidate compilation",
                harness_stage="rapidcheck harness compilation",
                link_stage="rapidcheck link",
                fail_prefix="source",
            )
            if err_res is not None or prog_path is None:
                return err_res or asdict(RunResult("COMPILE_FAILED", "RapidCheck separate build failed."))
        else:
            build_dir = root / "build"
            build_dir.mkdir()
            (build_dir / "main.cpp").write_text(source, encoding="utf-8")
            compile_out, compile_err = build_dir / "compile-0.stdout", build_dir / "compile-0.stderr"
            comp_sec, to_c = _remaining_stage_seconds(
                timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
                compile_flags=[*compile_flags, *rc_inc, *rc_lib], sanitizer=None,
                stage_label="Rapidcheck compilation", timed_out_stage="compilation",
            )
            if to_c or comp_sec is None:
                return to_c or asdict(RunResult("TIMEOUT", "RapidCheck compilation timed out.", timed_out_stage="compilation"))
            rc, entered, err_kind = _run_sandboxed(
                bwrap,
                build_dir,
                [compiler, *compile_flags, *rc_inc, "/work/main.cpp", *rc_lib, "-o", "/work/program"],
                stdout_path=compile_out,
                stderr_path=compile_err,
                timeout_seconds=comp_sec,
                cpu_seconds=comp_sec,
                file_size_bytes=compiler_fsize,
                rapidcheck_root=mount_rc,
            )
            infra = _classify_infra_failure(
                rc, entered, err_kind, compile_out, compile_err, started, compiler,
                "Rapidcheck compilation", [*compile_flags, *rc_inc, *rc_lib], timed_out_stage="compilation",
            )
            if infra:
                return infra
            if rc:
                return asdict(RunResult(
                    "COMPILE_FAILED", "Rapidcheck compilation rejected the source.", rc,
                    time.perf_counter() - started, _read_limited(compile_out), _read_limited(compile_err),
                    compiler, [*compile_flags, *rc_inc, *rc_lib],
                ))
            prog_path = build_dir / "program"
        shutil.copy2(prog_path, run_dir / "program")
        os.chmod(run_dir / "program", 0o755)  # noqa: S103
        run_sec, to_r = _remaining_stage_seconds(
            run_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=None, stage_label="RapidCheck run", timed_out_stage="runtime",
        )
        if to_r or run_sec is None:
            return to_r or asdict(RunResult("TIMEOUT", "RapidCheck run timed out.", timed_out_stage="runtime"))
        out_path, err_path = root / "run.stdout", root / "run.stderr"
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            ["/work/program"],
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=run_sec,
            cpu_seconds=run_sec,
            rapidcheck_root=mount_rc,
            read_only_work=True,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler,
            "RapidCheck run", [*compile_flags, *rc_inc, *rc_lib], timed_out_stage="runtime",
        )
        if infra:
            return infra
        return asdict(RunResult(
            "PASS" if rc == 0 else "RUN_FAILED",
            "RapidCheck C++17 properties passed." if rc == 0 else "RapidCheck found a property counterexample or exited nonzero.",
            rc, time.perf_counter() - started, _read_limited(out_path), _read_limited(err_path),
            compiler, compile_flags,
        ))


_TSAN_SETARCH_CACHE: dict[tuple[str, str], bool] = {}


def _tsan_no_aslr_prefix(bwrap: str) -> list[str]:
    """Return ['.../setarch', '-R'] when supported inside bwrap so TSan runs cleanly under vm.mmap_rnd_bits=32."""
    if platform.system() != "Linux":
        return []
    setarch_bin = shutil.which("setarch")
    if not setarch_bin or not Path(setarch_bin).is_file():
        return []
    key = (bwrap, setarch_bin)
    ok = _TSAN_SETARCH_CACHE.get(key)
    if ok is None:
        try:
            probe = subprocess.run(
                [
                    bwrap, "--die-with-parent", "--unshare-all", "--cap-drop", "ALL", "--new-session",
                    *ro_bind_system_usr_args(setarch_bin),
                    "--dev", "/dev", "--proc", "/proc", "--chdir", "/",
                    setarch_bin, "-R", "/bin/true",
                ],
                capture_output=True, text=True, timeout=5, shell=False, check=False,
            )
            ok = probe.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            ok = False
        _TSAN_SETARCH_CACHE[key] = ok
    return [setarch_bin, "-R"] if ok else []


def _verify_cpp_with_flags(
    source: str,
    extra_flags: list[str],
    compiler: str,
    bwrap: str,
    timeout_seconds: int,
    run_seconds: int,
    sanitizer: str | None = None,
    compile_only: bool = False,
    harness_source: str | None = None,
    deadline_monotonic: float | None = None,
    inline_anchor_code: str | None = None,
    linkage_hint: str | None = None,
) -> dict:
    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-Wall", "-Wextra", "-Wpedantic", *extra_flags]
    with tempfile.TemporaryDirectory(prefix="verispec-") as temp:
        root = Path(temp)
        run_dir = root / "run"
        run_dir.mkdir()
        compiler_fsize = _sandbox_settings()["compiler_file_size_limit_bytes"]
        if harness_source is not None and not compile_only:
            prog_path, err_res = _compile_and_link_separate_tus(
                root=root,
                bwrap=bwrap,
                compiler=compiler,
                candidate_source=source,
                harness_source=harness_source,
                candidate_flags=compile_flags,
                harness_flags=compile_flags,
                link_flags=[*compile_flags, "/work/candidate.o", "/work/harness.o", "-o", "/work/program"],
                compiler_fsize=compiler_fsize,
                timeout_seconds=timeout_seconds,
                started=started,
                deadline_monotonic=deadline_monotonic,
                sanitizer=sanitizer,
                candidate_stage="sanitized candidate compilation",
                harness_stage="sanitized harness compilation",
                link_stage="sanitized link",
                fail_prefix="source",
                inline_anchor_code=inline_anchor_code,
                linkage_hint=linkage_hint,
            )
            if err_res is not None or prog_path is None:
                return err_res or asdict(RunResult("COMPILE_FAILED", "Sanitized separate build failed.", sanitizer=sanitizer))
        else:
            build_dir = root / "build"
            build_dir.mkdir()
            (build_dir / "main.cpp").write_text(source, encoding="utf-8")
            one_args = [compiler, *compile_flags, "/work/main.cpp"]
            if not compile_only:
                one_args += ["-o", "/work/program"]
            compile_out, compile_err = build_dir / "compile-0.stdout", build_dir / "compile-0.stderr"
            comp_sec, to_c = _remaining_stage_seconds(
                timeout_seconds, deadline_monotonic, started=started, compiler=compiler,
                compile_flags=compile_flags, sanitizer=sanitizer,
                stage_label="Sanitized compilation", timed_out_stage="compilation",
            )
            if to_c or comp_sec is None:
                return to_c or asdict(RunResult("TIMEOUT", "Sanitized compilation timed out.", sanitizer=sanitizer, timed_out_stage="compilation"))
            rc, entered, err_kind = _run_sandboxed(
                bwrap,
                build_dir,
                one_args,
                stdout_path=compile_out,
                stderr_path=compile_err,
                timeout_seconds=comp_sec,
                cpu_seconds=comp_sec,
                file_size_bytes=compiler_fsize,
            )
            infra = _classify_infra_failure(
                rc, entered, err_kind, compile_out, compile_err, started, compiler,
                "Sanitized compilation", compile_flags, sanitizer, timed_out_stage="compilation",
            )
            if infra:
                return infra
            if rc:
                static_err = _read_limited(compile_err)
                out_res = asdict(RunResult(
                    "COMPILE_FAILED", "Sanitized compilation rejected the source.", rc,
                    time.perf_counter() - started, _read_limited(compile_out), static_err,
                    compiler, compile_flags, sanitizer,
                ))
                if compile_only:
                    out_res["warnings"] = _extract_compiler_warnings(static_err)
                return out_res
            if compile_only:
                static_err = _read_limited(compile_err)
                return {
                    **asdict(RunResult(
                        "STATIC_PASS", "Configured compiler diagnostics completed; source was not executed.",
                        0, time.perf_counter() - started, _read_limited(compile_out), static_err,
                        compiler, compile_flags, sanitizer,
                    )),
                    "warnings": _extract_compiler_warnings(static_err),
                }
            prog_path = build_dir / "program"
        shutil.copy2(prog_path, run_dir / "program")
        os.chmod(run_dir / "program", 0o755)  # noqa: S103
        out_path, err_path = root / "run.stdout", root / "run.stderr"
        san_settings = _sandbox_settings()
        memory_scope = sanitizer is not None
        mem_limit = san_settings["memory_limit_bytes"]
        san_as = san_settings["sanitizer_address_space_bytes"]
        run_sec, to_r = _remaining_stage_seconds(
            run_seconds, deadline_monotonic, started=started, compiler=compiler,
            compile_flags=compile_flags, sanitizer=sanitizer,
            stage_label="Sanitized program", timed_out_stage="runtime",
        )
        if to_r or run_sec is None:
            return to_r or asdict(RunResult("TIMEOUT", "Sanitized runtime timed out.", sanitizer=sanitizer, timed_out_stage="runtime"))
        run_cmd = [*(_tsan_no_aslr_prefix(bwrap) if sanitizer == "thread" else []), "/work/program"]
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            run_dir,
            run_cmd,
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=run_sec,
            cpu_seconds=run_sec,
            address_space_bytes=san_as if memory_scope else mem_limit,
            include_address_space=(sanitizer != "thread"),
            memory_scope=memory_scope,
            read_only_work=True,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler,
            "Sanitized program", compile_flags, sanitizer, timed_out_stage="runtime",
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
    if not compiler or not bwrap:
        return asdict(RunResult("BLOCKED", "Fuzzing preflight failed: missing Clang++ or bubblewrap."))
    if not 1 <= duration_seconds <= 300 or not 1 <= max_input_length <= 4096:
        raise ValueError("Fuzzing duration or maximum input length exceeds its configured bound.")

    started = time.perf_counter()
    compile_flags = ["-std=c++17", "-O1", "-g", "-fsanitize=fuzzer,address", "-fno-omit-frame-pointer"]
    compiler_fsize = _sandbox_settings()["compiler_file_size_limit_bytes"]
    with tempfile.TemporaryDirectory(prefix="verispec-fuzz-") as temp:
        root = Path(temp)
        compile_dir = root / "compile"
        fuzz_dir = root / "fuzz"
        compile_dir.mkdir()
        fuzz_dir.mkdir()
        (compile_dir / "fuzz_target.cpp").write_text(source, encoding="utf-8")
        corpus = fuzz_dir / "corpus"
        corpus.mkdir()
        for index, payload in enumerate(seed_inputs or []):
            if len(payload) > max_input_length:
                raise ValueError("A fuzz seed exceeds max_input_length.")
            (corpus / f"seed-{index:04d}").write_bytes(payload)
        corpus_hash = hashlib.sha256()
        for seed_path in sorted(corpus.iterdir()):
            corpus_hash.update(seed_path.name.encode("utf-8"))
            corpus_hash.update(seed_path.read_bytes())
        artifacts = fuzz_dir / "artifacts"
        artifacts.mkdir()
        compile_out, compile_err = compile_dir / "compile.stdout", compile_dir / "compile.stderr"
        out_path, err_path = root / "fuzz.stdout", root / "fuzz.stderr"
        compile_limit = min(timeout_seconds, 180)
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            compile_dir,
            [compiler, *compile_flags, "/work/fuzz_target.cpp", "-o", "/work/fuzz_target"],
            stdout_path=compile_out,
            stderr_path=compile_err,
            timeout_seconds=compile_limit,
            cpu_seconds=compile_limit,
            file_size_bytes=compiler_fsize,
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
        shutil.copy2(compile_dir / "fuzz_target", fuzz_dir / "fuzz_target")
        os.chmod(fuzz_dir / "fuzz_target", 0o755)  # noqa: S103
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
        san_settings = _sandbox_settings()
        rc, entered, err_kind = _run_sandboxed(
            bwrap,
            fuzz_dir,
            args,
            stdout_path=out_path,
            stderr_path=err_path,
            timeout_seconds=duration_seconds + 10,
            cpu_seconds=duration_seconds + 10,
            address_space_bytes=san_settings["sanitizer_address_space_bytes"],
            memory_scope=True,
        )
        infra = _classify_infra_failure(
            rc, entered, err_kind, out_path, err_path, started, compiler,
            "Fuzzer", compile_flags, "fuzzer,address", timed_out_stage="runtime",
        )
        if infra:
            return infra
        output = _read_limited(err_path)
        crash_files = [
            path for path in sorted(artifacts.iterdir())
            if path.is_file() and not path.is_symlink() and "/" not in path.name and "\\" not in path.name
        ][:64]
        crash_records = []
        persistent = Path(artifact_dir).resolve() if artifact_dir is not None else None
        if persistent is not None:
            persistent.mkdir(parents=True, exist_ok=True)
        for path in crash_files:
            with path.open("rb") as fh:
                raw_bytes = fh.read(4_194_304)
            record = {"name": path.name, "path": None, "sha256": hashlib.sha256(raw_bytes).hexdigest()}
            if persistent is not None:
                destination = persistent / path.name
                destination.write_bytes(raw_bytes)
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
