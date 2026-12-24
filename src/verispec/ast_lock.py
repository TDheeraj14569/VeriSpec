from __future__ import annotations

import json
import logging
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

MAX_SOURCE_BYTES = 2_000_000
MAX_AST_BYTES = 32_000_000
FUNCTION_KINDS = {"FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXConversionDecl", "CXXDestructorDecl"}
RECORD_KINDS = {"CXXRecordDecl", "RecordDecl", "EnumDecl"}
_INCLUDE_RE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.MULTILINE)


_WIN_CLANGXX_PROBE_CACHE: dict[str, bool] = {}


def _probe_windows_clangxx_ok(compiler: str) -> bool:
    """Verify unconfigured Windows clang++ can parse C++17 standard headers without STL1000 mismatch."""
    try:
        st = Path(compiler).stat()
        key = f"{compiler}:{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        key = compiler
    cached = _WIN_CLANGXX_PROBE_CACHE.get(key)
    if cached is not None:
        return cached
    ok = False
    try:
        with tempfile.TemporaryDirectory(prefix="verispec-ast-probe-", ignore_cleanup_errors=True) as tmp:
            probe_cpp = Path(tmp) / "probe.cpp"
            probe_cpp.write_text("#include <vector>\nint verispec_ast_probe() { return 0; }\n", encoding="utf-8")
            res = subprocess.run(
                [compiler, "-x", "c++", "-std=c++17", "-fsyntax-only", str(probe_cpp)],
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,
                check=False,
            )
            ok = res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    _WIN_CLANGXX_PROBE_CACHE[key] = ok
    return ok


def find_clangxx() -> str | None:
    configured = os.getenv("VERISPEC_CLANGXX", "").strip()
    if configured:
        return str(Path(configured).resolve()) if Path(configured).is_file() else None
    candidate = shutil.which("clang++")
    if not candidate or not Path(candidate).is_file():
        return None
    resolved = str(Path(candidate).resolve())
    if os.name == "nt" and not _probe_windows_clangxx_ok(resolved):
        return None
    return resolved


def find_libtooling_binary() -> str | None:
    configured = os.getenv("VERISPEC_AST_LOCK_BIN", "").strip()
    project_root = Path(__file__).resolve().parents[2]
    candidates = [Path(configured)] if configured else [
        project_root / "build" / "linux" / "native" / "ast_lock" / "verispec-ast-lock",
        project_root / "build" / "windows-mingw" / "native" / "ast_lock" / "verispec-ast-lock.exe",
        project_root / "build-mingw" / "native" / "ast_lock" / "verispec-ast-lock.exe",
        project_root / "build-win" / "native" / "ast_lock" / "verispec-ast-lock.exe",
    ]
    found = next((p for p in candidates if p.is_file()), None)
    if found:
        return str(found)
    which_bin = shutil.which("verispec-ast-lock")
    return which_bin


def _location_is_primary(location: dict[str, Any] | None, source_size: int, source_path: Path) -> bool:
    if not isinstance(location, dict):
        return False
    file_name = location.get("file")
    if file_name:
        try:
            if Path(file_name).resolve() != source_path.resolve():
                return False
        except OSError:
            return False
    elif "includedFrom" in location:
        return False
    offset = location.get("offset")
    return isinstance(offset, int) and 0 <= offset <= source_size


def _walk(node: dict[str, Any]):
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        pending.extend(child for child in reversed(current.get("inner", [])) if isinstance(child, dict))


def _collapse_basic_string(spelling: str) -> str:
    """Collapse nested std::basic_string<char, ...> / std::__cxx11::basic_string<char, ...> cleanly."""
    for prefix in ("std::__cxx11::basic_string<", "std::basic_string<"):
        while True:
            idx = spelling.find(prefix)
            if idx == -1:
                break
            open_pos = idx + len(prefix) - 1
            depth = 0
            end_pos = -1
            for cur in range(open_pos, len(spelling)):
                ch = spelling[cur]
                if ch == "<":
                    depth += 1
                elif ch == ">":
                    depth -= 1
                    if depth == 0:
                        end_pos = cur
                        break
            if end_pos == -1:
                break
            inner = spelling[open_pos + 1:end_pos].strip()
            first_arg = inner.split(",", 1)[0].strip()
            if first_arg == "char":
                spelling = spelling[:idx] + "std::string" + spelling[end_pos + 1:]
            else:
                break
    return spelling


def _normalize_cpp_type(spelling: str | None) -> str:
    """Normalize C++ type spelling while strictly preserving references (&, &&), pointers (*), volatile, and const."""
    if not spelling:
        return ""
    cleaned = _collapse_basic_string(str(spelling).strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    # Canonicalize spacing around qualifiers, pointers, and references: e.g. 'std::string const &' -> 'const std::string&'
    cleaned = re.sub(r"^(.*?)\s+\bconst\b\s*(&&|[&*])$", r"const \1\2", cleaned)
    cleaned = re.sub(r"\s*(&&|[&*])\s*", r"\1", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    # Top-level by-value const (without pointer/reference modifiers) does not affect C++ parameter/return signature type.
    if "&" not in cleaned and "*" not in cleaned:
        cleaned = re.sub(r"\bconst\b", "", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _param_type_compatible(actual_raw: str | None, expected_raw: str | None) -> bool:
    """Compare normalized parameter types; allows by-value scalar/container param T to bind as const T&, rejecting T&/T&&."""
    actual = _normalize_cpp_type(actual_raw)
    expected = _normalize_cpp_type(expected_raw)
    if actual == expected:
        return True
    # Only promote plain by-value non-pointer/non-ref spec type T -> const T& when neither is mutable ref or rvalue ref.
    if (
        expected
        and "&" not in expected
        and "*" not in expected
        and "volatile" not in expected
        and actual == f"const {expected}&"
    ):
        return True
    return False


logger = logging.getLogger(__name__)
_ALLOWED_FLAG_PREFIXES = ("-I", "-isystem", "-D", "-U", "-std=")
_UNSAFE_FLAG_FRAGMENTS = ("\n", "\r", "\x00", ";", "`", "$(", "|", "&", "<", ">")


def _is_safe_flag_token(token: str) -> bool:
    return bool(token) and not any(bad in token for bad in _UNSAFE_FLAG_FRAGMENTS)


def _resolve_confined_include(
    raw_dir: str,
    base_dir: Path | None,
    *,
    allowed_roots: list[Path] | None = None,
    allow_outside_base: bool = False,
) -> str | None:
    if not _is_safe_flag_token(raw_dir):
        logger.warning("Dropping include directory with unsafe characters: %r", raw_dir)
        return None
    if base_dir is None and not allowed_roots:
        if not allow_outside_base and (Path(raw_dir).is_absolute() or raw_dir.startswith(("/", "\\"))):
            logger.warning("Dropping unconfined absolute include path without base_dir or allowed_roots: %r", raw_dir)
            return None
        return raw_dir
    anchor = base_dir if base_dir is not None else (allowed_roots[0] if allowed_roots else Path.cwd())
    base_resolved = anchor.resolve()
    roots = [r.resolve() for r in (allowed_roots or [base_resolved])]
    cand = Path(raw_dir)
    resolved = cand.resolve() if cand.is_absolute() else (base_resolved / cand).resolve()
    if not allow_outside_base:
        in_bounds = False
        for root in roots:
            try:
                if resolved.is_relative_to(root):
                    in_bounds = True
                    break
            except AttributeError:  # Python < 3.9 fallback
                try:
                    if os.path.commonpath([str(resolved), str(root)]) == str(root):
                        in_bounds = True
                        break
                except ValueError:
                    continue
        if not in_bounds:
            logger.warning("Dropping out-of-workspace include directory %r (allowed=%s)", raw_dir, [str(r) for r in roots])
            return None
    return str(resolved)


def _sanitize_define_flag(spec: str) -> str | None:
    """Block preprocessor macro overrides for reserved harness entrypoints like main."""
    cleaned = spec.strip()
    if not cleaned:
        return None
    name = cleaned.split("=", 1)[0].strip()
    if name in {"main", "verispec_candidate_main"}:
        return None
    return cleaned


def _env_flag_enabled(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def sanitize_compile_flags(
    flags: list[str] | None,
    *,
    base_dir: Path | None = None,
    allowed_roots: list[Path] | None = None,
    allow_outside_base: bool = False,
) -> list[str]:
    """Filter compiler flags from compile_commands.json to safe, workspace-confined options."""
    if not flags:
        return []
    safe: list[str] = []
    i = 0
    while i < len(flags):
        flag = str(flags[i]).strip()
        if not _is_safe_flag_token(flag):
            logger.warning("Dropping unsafe compile flag token: %r", flag)
            i += 1
            continue
        if flag in {"-I", "-isystem", "-D", "-U"}:
            next_arg = str(flags[i + 1]).strip() if i + 1 < len(flags) else ""
            if i + 1 >= len(flags) or not next_arg or next_arg.startswith("-"):
                logger.warning("Dropping dangling compile flag without argument: %r", flag)
                i += 1
                continue
            arg = next_arg
            if not _is_safe_flag_token(arg):
                logger.warning("Dropping unsafe compile flag pair: %r %r", flag, arg)
                i += 2
                continue
            if flag in {"-I", "-isystem"}:
                confined = _resolve_confined_include(
                    arg,
                    base_dir,
                    allowed_roots=allowed_roots,
                    allow_outside_base=allow_outside_base,
                )
                if confined is None:
                    i += 2
                    continue
                arg = confined
            elif flag in {"-D", "-U"} and _sanitize_define_flag(arg) is None:
                logger.warning("Dropping reserved macro flag: %r %r", flag, arg)
                i += 2
                continue
            safe.extend([flag, arg])
            i += 2
            continue
        if flag.startswith(_ALLOWED_FLAG_PREFIXES):
            if flag.startswith("-I") and len(flag) > 2:
                confined = _resolve_confined_include(
                    flag[2:],
                    base_dir,
                    allowed_roots=allowed_roots,
                    allow_outside_base=allow_outside_base,
                )
                if confined is not None:
                    safe.append(f"-I{confined}")
            elif flag.startswith("-isystem") and len(flag) > len("-isystem"):
                confined = _resolve_confined_include(
                    flag[len("-isystem"):],
                    base_dir,
                    allowed_roots=allowed_roots,
                    allow_outside_base=allow_outside_base,
                )
                if confined is not None:
                    safe.extend(["-isystem", confined])
            elif flag.startswith(("-D", "-U")) and len(flag) > 2:
                if _sanitize_define_flag(flag[2:]) is None:
                    logger.warning("Dropping reserved macro flag: %r", flag)
                else:
                    safe.append(flag)
            elif flag.startswith("-std="):
                if flag in {"-std=c++17", "-std=gnu++17"}:
                    safe.append("-std=c++17")
                else:
                    logger.warning("Dropping non-C++17 standard flag: %r", flag)
            else:
                safe.append(flag)
        else:
            logger.warning("Dropping disallowed compile flag: %r", flag)
        i += 1
    return safe


_DIAG_FILE_HEADER_RE = re.compile(r"^(?:In file included from\s+)?((?:[A-Za-z]:[/\\]|/)[^\n:]+?)(?::\d+(?::\d+)?:|:)")


def _path_within_roots(candidate: Path, roots: list[Path]) -> bool:
    for root in roots:
        try:
            if candidate == root or candidate.is_relative_to(root):
                return True
        except AttributeError:
            try:
                if os.path.commonpath([str(candidate), str(root)]) == str(root):
                    return True
            except ValueError:
                continue
    return False


def _sanitize_ast_diagnostics(raw_diag: str, *, allowed_roots: list[Path]) -> str:
    """Redact compiler diagnostics or source quotes originating outside allowed workspace/stdlib paths."""
    if not raw_diag:
        return ""
    resolved_roots: list[Path] = []
    for root in allowed_roots:
        try:
            resolved_roots.append(root.resolve())
        except OSError:
            continue
    system_prefixes = ("/usr/include/c++", "/usr/include/x86_64-linux-gnu", "/usr/lib/llvm-", "/usr/lib/gcc")
    out_lines: list[str] = []
    suppressing_block = False
    redacted_emitted = False
    for line in raw_diag.splitlines():
        m = _DIAG_FILE_HEADER_RE.match(line)
        if m:
            raw_path = m.group(1).strip()
            try:
                resolved = Path(raw_path).resolve()
                is_allowed = _path_within_roots(resolved, resolved_roots)
                resolved_posix = resolved.as_posix()
                if not is_allowed and any(resolved_posix.startswith(pfx) for pfx in system_prefixes):
                    is_allowed = True
            except OSError:
                is_allowed = False
            if is_allowed:
                suppressing_block = False
                redacted_emitted = False
                out_lines.append(line)
            else:
                suppressing_block = True
                if not redacted_emitted:
                    out_lines.append("[redacted diagnostic referencing path outside allowed source scope]")
                    redacted_emitted = True
            continue
        if suppressing_block:
            if re.match(r"^\s*(?:\d*\s*\|.*|\^.*|~.*)?$", line):
                continue
            if line.strip().startswith(("note:", "error:", "warning:", "fatal error:")):
                continue
            suppressing_block = False
            redacted_emitted = False
        out_lines.append(line)
    return "\n".join(out_lines)


def _bwrap_ast_available() -> str | None:
    geteuid = getattr(os, "geteuid", None)
    if os.name != "posix" or geteuid is None or geteuid() == 0:
        return None
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin or not os.access("/proc/self/ns/user", os.R_OK):
        return None
    try:
        userns_clone = Path("/proc/sys/kernel/unprivileged_userns_clone")
        if userns_clone.is_file() and userns_clone.read_text(encoding="utf-8").strip() == "0":
            return None
        apparmor_restrict = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        if (
            apparmor_restrict.is_file()
            and apparmor_restrict.read_text(encoding="utf-8").strip() == "1"
            and not Path("/etc/apparmor.d/bwrap").is_file()
        ):
            return None
    except OSError:
        pass
    return bwrap_bin


def _resolve_ast_sandbox_policy(*, allow_unsandboxed: bool | None = None, untrusted: bool = False) -> bool:
    """Return True when AST-Lock must refuse unconfined execution and require bubblewrap."""
    if untrusted:
        return True
    strict_env = os.getenv("VERISPEC_REQUIRE_AST_SANDBOX", "").strip().lower()
    if strict_env in {"1", "true", "yes"}:
        return True
    if allow_unsandboxed is True:
        return False
    if os.getenv("VERISPEC_ALLOW_UNSANDBOXED_AST", "").strip().lower() in {"1", "true", "yes"}:
        return False
    if os.name == "posix" or untrusted:
        return True
    return allow_unsandboxed is False


def _confine_ast_command(
    command: list[str],
    *,
    cwd: Path,
    allowed_roots: list[Path],
    require_sandbox: bool = False,
) -> list[str]:
    """Wrap Linux AST execution in non-root bubblewrap so host files (/etc/passwd, /home) cannot be opened."""
    from .sandbox import ro_bind_system_usr_args

    bwrap_bin = _bwrap_ast_available()
    if not bwrap_bin:
        if require_sandbox:
            raise RuntimeError(
                "AST-Lock filesystem sandbox (non-root bubblewrap with user namespaces) is unavailable; "
                "refusing unconfined Clang execution."
            )
        return command
    tool_tokens = tuple(tok for tok in command if isinstance(tok, str) and tok.startswith("/usr/local/"))
    args = [
        bwrap_bin, "--die-with-parent", "--unshare-all", "--cap-drop", "ALL", "--new-session",
        *ro_bind_system_usr_args(*tool_tokens),
    ]
    for etc_path in ("/etc/alternatives", "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d"):
        if Path(etc_path).exists():
            args += ["--ro-bind", etc_path, etc_path]
    args += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    bind_dirs: list[Path] = []
    for cand in [cwd, *allowed_roots]:
        try:
            rcand = Path(cand).resolve()
            if rcand.is_dir() and rcand not in bind_dirs:
                bind_dirs.append(rcand)
        except OSError:
            continue
    # Expose binary parent dir read-only even when preceded by prlimit (never bind /etc or arbitrary host trees).
    for tok in command:
        if isinstance(tok, str) and tok.startswith("/"):
            p = Path(tok)
            if p.is_file():
                ep = p.resolve().parent
                if not any(ep == Path(root) or ep.is_relative_to(Path(root)) for root in ("/usr", "/bin", "/lib", "/etc")):
                    if ep not in bind_dirs and ep.is_dir():
                        bind_dirs.append(ep)
    bind_dirs.sort(key=lambda p: len(p.parts))
    for d in bind_dirs:
        args += ["--ro-bind", str(d), str(d)]
    args += ["--chdir", str(cwd.resolve()), "--", *command]
    return args


def _prepare_ast_limits(
    command: list[str], *, timeout_seconds: int, require_limits: bool = False
) -> tuple[list[str], bool, str | None]:
    """Wrap Linux AST extraction subprocesses with OS CPU/memory bounds via prlimit when present."""
    if os.name != "posix":
        return command, False, "Windows host lacks POSIX prlimit; wall-clock timeout enforced without OS RLIMIT_AS."
    prlimit = shutil.which("prlimit")
    if not prlimit:
        allow_no_prlimit = os.getenv("VERISPEC_ALLOW_NO_PRLIMIT", "").strip().lower() in {"1", "true", "yes"}
        explicit_prlimit = os.getenv("VERISPEC_REQUIRE_PRLIMIT", "").strip().lower() in {"1", "true", "yes"}
        if explicit_prlimit or (require_limits and not allow_no_prlimit):
            raise RuntimeError(
                "POSIX prlimit utility is unavailable; refusing unbounded AST execution when resource confinement is required."
            )
        return command, False, "POSIX prlimit utility is unavailable; AST subprocess executed with wall-clock timeout only."
    cpu = max(1, int(timeout_seconds))
    return [
        prlimit,
        f"--cpu={cpu}:{cpu + 1}",
        "--as=2000000000:2000000000",
        "--fsize=67108864:67108864",
        "--core=0:0",
        "--",
        *command,
    ], True, None


def _with_ast_limits(command: list[str], *, timeout_seconds: int) -> list[str]:
    """Wrap Linux AST extraction subprocesses with OS CPU/memory bounds via prlimit when present."""
    cmd, _, _ = _prepare_ast_limits(command, timeout_seconds=timeout_seconds)
    return cmd


def _kill_ast_process_tree(process: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, shell=False, check=False)
        return
    try:
        import signal
        killpg = getattr(os, "killpg", None)
        sigkill = getattr(signal, "SIGKILL", None)
        if killpg is not None and sigkill is not None:
            killpg(process.pid, sigkill)
        else:
            process.kill()
    except OSError:
        process.kill()


def _run_bounded_ast_process(
    command: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    max_stdout_bytes: int,
    max_stderr_bytes: int = 2_000_000,
    deadline_monotonic: float | None = None,
    allowed_roots: list[Path] | None = None,
    confine_bwrap: bool = False,
    require_sandbox: bool = False,
    sandbox_out: dict[str, bool] | None = None,
) -> tuple[int, Path, Path, tempfile.TemporaryDirectory[str], bool, bool, str | None]:
    """Execute an AST subprocess spooling stdout/stderr to bounded temporary files."""
    eff_deadline = deadline_monotonic if deadline_monotonic is not None else (time.monotonic() + timeout_seconds)
    rem_now = eff_deadline - time.monotonic()
    temp_dir = tempfile.TemporaryDirectory(prefix="verispec-ast-out-", ignore_cleanup_errors=True)
    try:
        stdout_path = Path(temp_dir.name) / "stdout.txt"
        stderr_path = Path(temp_dir.name) / "stderr.txt"
        if rem_now <= 0.0:
            return -1, stdout_path, stderr_path, temp_dir, False, True, "Wall-clock AST deadline already exhausted."
        limited_cmd, limits_enforced, limit_note = _prepare_ast_limits(
            command,
            timeout_seconds=max(1, min(int(timeout_seconds), int(math.ceil(rem_now)))),
            require_limits=require_sandbox,
        )
        confined = False
        if confine_bwrap:
            wrapped = _confine_ast_command(
                limited_cmd,
                cwd=cwd,
                allowed_roots=allowed_roots or [cwd],
                require_sandbox=require_sandbox,
            )
            confined = wrapped is not limited_cmd and bool(wrapped) and wrapped[0].endswith("bwrap")
            limited_cmd = wrapped
        if sandbox_out is not None:
            sandbox_out["confined"] = confined
        with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
            popen_kwargs: dict[str, Any] = {
                "cwd": cwd, "stdin": subprocess.DEVNULL,
                "stdout": out, "stderr": err, "shell": False,
            }
            if os.name == "nt":
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                popen_kwargs["start_new_session"] = True
            process = subprocess.Popen(limited_cmd, **popen_kwargs)
            oversized = False
            timed_out = False
            while process.poll() is None:
                try:
                    if stdout_path.stat().st_size > max_stdout_bytes or stderr_path.stat().st_size > max_stderr_bytes:
                        oversized = True
                        _kill_ast_process_tree(process)
                        break
                except OSError:
                    pass
                if time.monotonic() >= eff_deadline:
                    timed_out = True
                    _kill_ast_process_tree(process)
                    break
                time.sleep(0.05)
            try:
                rc = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    rc = process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    rc = -9
        # Re-check final output sizes after exit so fast processes cannot race past the polling loop.
        try:
            if (stdout_path.is_file() and stdout_path.stat().st_size > max_stdout_bytes) or (
                stderr_path.is_file() and stderr_path.stat().st_size > max_stderr_bytes
            ):
                oversized = True
        except OSError:
            oversized = True
        return rc, stdout_path, stderr_path, temp_dir, oversized, timed_out, (None if limits_enforced else limit_note)
    except Exception:
        temp_dir.cleanup()
        raise


def _index_with_libtooling(
    tool_path: str,
    source_path: Path,
    includes: list[str],
    *,
    timeout_seconds: int,
    started: float,
    compile_flags: list[str] | None = None,
    allowed_roots: list[Path] | None = None,
    require_sandbox: bool = False,
) -> dict[str, Any] | None:
    """Use compiled Clang LibTooling binary so standard library headers do not bloat AST JSON."""
    source_size = source_path.stat().st_size
    extra_flags = [f for f in (compile_flags or []) if not f.startswith("-std=")]
    diag_roots = list(allowed_roots or [source_path.parent])
    if source_path.parent not in diag_roots:
        diag_roots.append(source_path.parent)
    base_cmd = [tool_path, str(source_path), "--", "-std=c++17", *extra_flags, "-fsyntax-only"]
    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    sandbox_state: dict[str, bool] = {"confined": False}
    try:
        rc, stdout_path, stderr_path, temp_dir, oversized, timed_out, limit_note = _run_bounded_ast_process(
            base_cmd,
            cwd=source_path.parent,
            timeout_seconds=timeout_seconds,
            max_stdout_bytes=MAX_AST_BYTES,
            allowed_roots=diag_roots,
            confine_bwrap=True,
            require_sandbox=require_sandbox,
            sandbox_out=sandbox_state,
        )
    except RuntimeError as exc:
        return {"status": "UNAVAILABLE", "reason": str(exc), "diagnostics": "", "semantic_ast": False,
                "sandbox_confined": False, "execution_mode": "AST_UNAVAILABLE",
                "compiler": tool_path, "resource_limits_enforced": False, "elapsed_seconds": time.perf_counter() - started}
    except OSError:
        return None
    lt_confined = bool(sandbox_state.get("confined"))
    lt_mode = "AST_SANDBOXED" if lt_confined else "AST_UNSANDBOXED"
    try:
        elapsed = time.perf_counter() - started
        raw_diag = stderr_path.read_text(encoding="utf-8", errors="replace")[:1_000_000] if stderr_path.is_file() else ""
        diagnostics = _sanitize_ast_diagnostics(raw_diag, allowed_roots=diag_roots)
        if timed_out:
            return {"status": "TIMEOUT", "reason": "LibTooling AST extraction exceeded its time limit.",
                    "diagnostics": diagnostics, "semantic_ast": False, "compiler": tool_path,
                    "sandbox_confined": lt_confined, "execution_mode": lt_mode,
                    "resource_limits_enforced": limit_note is None, "resource_limit_note": limit_note,
                    "elapsed_seconds": elapsed}
        if oversized:
            return {"status": "PARSE_FAILED", "reason": "LibTooling AST output exceeded bounded stream limit.",
                    "diagnostics": diagnostics, "semantic_ast": False, "compiler": tool_path,
                    "sandbox_confined": lt_confined, "execution_mode": lt_mode,
                    "resource_limits_enforced": limit_note is None, "resource_limit_note": limit_note,
                    "elapsed_seconds": elapsed}
        if rc != 0:
            return {"status": "PARSE_FAILED", "reason": "Clang LibTooling rejected the translation unit.",
                    "diagnostics": diagnostics, "semantic_ast": False, "compiler": tool_path,
                    "sandbox_confined": lt_confined, "execution_mode": lt_mode,
                    "resource_limits_enforced": limit_note is None, "resource_limit_note": limit_note,
                    "elapsed_seconds": elapsed}

        functions: list[dict[str, Any]] = []
        methods: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        namespaces: list[dict[str, Any]] = []
        raw_calls: list[dict[str, Any]] = []
        references: list[dict[str, Any]] = []

        with stdout_path.open("r", encoding="utf-8", errors="replace") as out_stream:
            for line in out_stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                kind = item.get("kind")
                if kind == "namespace":
                    namespaces.append({"name": item.get("name"), "location": {"line": item.get("line")}})
                elif kind in {"function", "method"}:
                    params = [{"name": None, "type": ptype} for ptype in (item.get("parameters") or [])]
                    qual_params = ", ".join(item.get("parameters") or [])
                    qual_type = f"{item.get('return_type', '')} ({qual_params})"
                    full_name = str(item.get("name") or "")
                    short_name = full_name.split("::")[-1]
                    entry = {
                        "kind": "FunctionDecl" if kind == "function" else "CXXMethodDecl",
                        "name": short_name,
                        "qualified_name": full_name,
                        "qualified_type": qual_type,
                        "parameters": params,
                        "definition": bool(item.get("definition")),
                        "location": {"line": item.get("line")},
                        "implicit": False,
                    }
                    if kind == "function":
                        functions.append(entry)
                    else:
                        methods.append(entry)
                elif kind == "class":
                    full_name = str(item.get("name") or "")
                    short_name = full_name.split("::")[-1]
                    records.append({
                        "kind": "CXXRecordDecl",
                        "tag": item.get("tag"),
                        "name": short_name,
                        "qualified_name": full_name,
                        "complete_definition": True,
                        "fields": item.get("fields") or [],
                        "location": {"line": item.get("line")},
                    })
                elif kind == "call":
                    full_name = str(item.get("name") or "")
                    short_name = full_name.split("::")[-1]
                    raw_calls.append({
                        "name": short_name,
                        "qualified_name": full_name,
                        "qual_type": item.get("type"),
                        "location": item.get("line"),
                    })
                elif kind in {"symbol_reference", "member_reference"}:
                    full_name = str(item.get("name") or "")
                    short_name = full_name.split("::")[-1]
                    references.append({
                        "kind": "DeclRefExpr" if kind == "symbol_reference" else "MemberExpr",
                        "name": short_name,
                        "qualified_name": full_name,
                        "type": item.get("type"),
                        "line": item.get("line"),
                    })

        symbols = {item["name"] for item in functions + methods if item.get("name")}
        calls = [{**c, "known_local_symbol": c["name"] in symbols} for c in raw_calls]
        result_lt: dict[str, Any] = {
            "status": "PASS",
            "semantic_ast": True,
            "engine": "verispec-ast-lock (Clang LibTooling)",
            "libtooling_binary_available": True,
            "compiler": tool_path,
            "source_path": str(source_path),
            "source_bytes": source_size,
            "elapsed_seconds": elapsed,
            "namespaces": namespaces,
            "includes": includes,
            "functions": functions,
            "methods": methods,
            "records": records,
            "calls": calls,
            "references": references,
            "diagnostics": diagnostics[:20_000],
            "sandbox_confined": lt_confined,
            "execution_mode": lt_mode,
            "resource_limits_enforced": limit_note is None,
            "limits": {"source_bytes": MAX_SOURCE_BYTES, "ast_bytes": MAX_AST_BYTES, "timeout_seconds": timeout_seconds},
        }
        if not lt_confined:
            result_lt["sandbox_note"] = "Executed without bubblewrap filesystem confinement (local unsandboxed mode)."
        if limit_note:
            result_lt["resource_limit_note"] = limit_note
        return result_lt
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def index_translation_unit(path: str | Path, *, timeout_seconds: int = 20,
                           max_ast_bytes: int = MAX_AST_BYTES,
                           compile_flags: list[str] | None = None,
                           allowed_roots: list[Path] | None = None,
                           allow_unsandboxed: bool | None = None,
                           untrusted: bool = False) -> dict[str, Any]:
    """Extract compiler AST for one bounded C++ translation unit via LibTooling or clang++ JSON."""
    source_path = Path(path).resolve(strict=True)
    if not source_path.is_file() or source_path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError("AST-Lock accepts regular source files no larger than 2 MB.")
    if not 1 <= timeout_seconds <= 30 or not 1_000_000 <= max_ast_bytes <= MAX_AST_BYTES:
        raise ValueError("AST-Lock limits are outside the allowed range.")
    source_text = source_path.read_text(encoding="utf-8", errors="replace")
    includes = _INCLUDE_RE.findall(source_text)
    clean_flags = sanitize_compile_flags(
        compile_flags,
        base_dir=source_path.parent,
        allowed_roots=allowed_roots,
    )
    extra_non_std = [f for f in clean_flags if not f.startswith("-std=")]
    started = time.perf_counter()
    require_sandbox = _resolve_ast_sandbox_policy(allow_unsandboxed=allow_unsandboxed, untrusted=untrusted)

    diag_roots = list(allowed_roots or [source_path.parent])
    if source_path.parent not in diag_roots:
        diag_roots.append(source_path.parent)
    libtooling_bin = find_libtooling_binary()
    if libtooling_bin and not _env_flag_enabled("VERISPEC_DISABLE_LIBTOOLING"):
        lt_result = _index_with_libtooling(
            libtooling_bin, source_path, includes,
            timeout_seconds=timeout_seconds, started=started, compile_flags=clean_flags,
            allowed_roots=diag_roots, require_sandbox=require_sandbox,
        )
        if lt_result is not None:
            lt_result["compile_flags"] = clean_flags
            return lt_result

    compiler = find_clangxx()
    if not compiler:
        return {"status": "UNAVAILABLE", "reason": "Configure VERISPEC_CLANGXX or install clang++.",
                "semantic_ast": False, "sandbox_confined": False, "execution_mode": "AST_UNAVAILABLE", "compiler": None}
    with tempfile.TemporaryDirectory(prefix="verispec-ast-", ignore_cleanup_errors=True) as temporary:
        output_path = Path(temporary) / "ast.json"
        error_path = Path(temporary) / "diagnostics.txt"
        try:
            command, clang_limits_enforced, clang_limit_note = _prepare_ast_limits([
                compiler, "-std=c++17", *extra_non_std, "-fsyntax-only", "-fno-color-diagnostics",
                "-Xclang", "-ast-dump=json", str(source_path),
            ], timeout_seconds=timeout_seconds, require_limits=require_sandbox)
            wrapped_cmd = _confine_ast_command(
                command, cwd=source_path.parent, allowed_roots=diag_roots, require_sandbox=require_sandbox,
            )
            clang_confined = wrapped_cmd is not command and bool(wrapped_cmd) and wrapped_cmd[0].endswith("bwrap")
            command = wrapped_cmd
        except RuntimeError as exc:
            return {"status": "UNAVAILABLE", "reason": str(exc), "semantic_ast": False,
                    "sandbox_confined": False, "execution_mode": "AST_UNAVAILABLE",
                    "compiler": compiler, "resource_limits_enforced": False}
        clang_mode = "AST_SANDBOXED" if clang_confined else "AST_UNSANDBOXED"
        with output_path.open("wb") as out, error_path.open("wb") as err:
            try:
                popen_kwargs: dict[str, Any] = {
                    "cwd": source_path.parent, "stdin": subprocess.DEVNULL,
                    "stdout": out, "stderr": err, "shell": False,
                }
                if os.name == "nt":
                    popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                else:
                    popen_kwargs["start_new_session"] = True
                process = subprocess.Popen(command, **popen_kwargs)
            except OSError as exc:
                return {"status": "UNAVAILABLE", "reason": f"Clang failed to start ({type(exc).__name__}).",
                        "semantic_ast": False, "compiler": compiler}

            def _kill_tree() -> None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)],
                                   capture_output=True, shell=False, check=False)
                else:
                    try:
                        import signal
                        killpg = getattr(os, "killpg", None)
                        sigkill = getattr(signal, "SIGKILL", None)
                        if killpg is not None and sigkill is not None:
                            killpg(process.pid, sigkill)
                        else:
                            process.kill()
                    except OSError:
                        process.kill()

            deadline = time.monotonic() + timeout_seconds
            oversized = False
            timed_out = False
            while process.poll() is None:
                try:
                    if output_path.stat().st_size > max_ast_bytes or error_path.stat().st_size > 2_000_000:
                        oversized = True
                        _kill_tree()
                        break
                except OSError:
                    pass
                if time.monotonic() >= deadline:
                    timed_out = True
                    _kill_tree()
                    break
                time.sleep(0.05)
            try:
                return_code = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    return_code = process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    return_code = -9
            try:
                if (output_path.is_file() and output_path.stat().st_size > max_ast_bytes) or (
                    error_path.is_file() and error_path.stat().st_size > 2_000_000
                ):
                    oversized = True
            except OSError:
                oversized = True
            elapsed = time.perf_counter() - started
        raw_diag = error_path.read_text(encoding="utf-8", errors="replace")[:1_000_000] if error_path.is_file() else ""
        diagnostics = _sanitize_ast_diagnostics(raw_diag, allowed_roots=diag_roots)
        if oversized:
            # When standard headers (e.g., <vector>) bloat full AST JSON, extract user-declared AST subtrees via -ast-dump-filter.
            hint_names: list[str] = []
            for pattern in (
                r"\bnamespace\s+([A-Za-z_]\w*)\s*\{",
                r"\b(?:struct|class)\s+([A-Za-z_]\w*)\b",
                r"\b[A-Za-z_][\w:<>&*\s]{0,60}\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?\{",
            ):
                for match in re.finditer(pattern, source_text):
                    sym = match.group(1)
                    if sym not in {"if", "for", "while", "switch", "catch", "return", "std"} and sym not in hint_names:
                        hint_names.append(sym)
            if hint_names and len(hint_names) <= 6:
                merged_inner: list[dict[str, Any]] = []
                seen_ids: set[str] = set()
                decoder = json.JSONDecoder()
                for sym in hint_names:
                    rem_filter = deadline - time.monotonic()
                    if rem_filter <= 1.0:
                        return {"status": "TIMEOUT", "reason": "Clang AST extraction exceeded its shared timeout across filtered passes.",
                                "diagnostics": diagnostics, "semantic_ast": False, "partial_ast": True,
                                "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                    pass_timeout = max(1, min(timeout_seconds, int(rem_filter)))
                    filt_cmd = [
                        compiler, "-std=c++17", *extra_non_std, "-fsyntax-only", "-fno-color-diagnostics",
                        "-Xclang", "-ast-dump=json", "-Xclang", "-ast-dump-filter", "-Xclang", sym,
                        str(source_path),
                    ]
                    filt_tmp: tempfile.TemporaryDirectory[str] | None = None
                    filt_sandbox: dict[str, bool] = {"confined": False}
                    try:
                        filt_rc, f_out, f_err, filt_tmp, f_over, f_to, f_note = _run_bounded_ast_process(
                            filt_cmd,
                            cwd=source_path.parent,
                            timeout_seconds=pass_timeout,
                            max_stdout_bytes=max_ast_bytes,
                            max_stderr_bytes=1_000_000,
                            deadline_monotonic=deadline,
                            allowed_roots=diag_roots,
                            confine_bwrap=True,
                            require_sandbox=require_sandbox,
                            sandbox_out=filt_sandbox,
                        )
                        clang_confined = clang_confined and bool(filt_sandbox.get("confined"))
                    except RuntimeError as exc:
                        return {"status": "UNAVAILABLE", "reason": str(exc), "diagnostics": diagnostics,
                                "semantic_ast": False, "partial_ast": bool(merged_inner), "compiler": compiler,
                                "sandbox_confined": False, "execution_mode": "AST_UNAVAILABLE",
                                "resource_limits_enforced": False, "elapsed_seconds": time.perf_counter() - started}
                    except OSError:
                        return {"status": "PARSE_FAILED", "reason": f"Filtered AST pass failed to start for symbol {sym!r}.",
                                "diagnostics": diagnostics, "semantic_ast": False, "partial_ast": True,
                                "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                    try:
                        raw_filt_diag = f_err.read_text(encoding="utf-8", errors="replace")[:1_000_000] if f_err.is_file() else ""
                        filt_diag = _sanitize_ast_diagnostics(raw_filt_diag, allowed_roots=diag_roots) if raw_filt_diag else diagnostics
                        if f_note is not None:
                            clang_limits_enforced = False
                            clang_limit_note = f_note
                        if f_to:
                            return {"status": "TIMEOUT", "reason": f"Clang filtered AST pass exceeded shared timeout on symbol {sym!r}.",
                                    "diagnostics": filt_diag or diagnostics, "semantic_ast": False, "partial_ast": True,
                                    "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                        if f_over:
                            return {"status": "OUTPUT_LIMIT", "reason": f"Clang filtered AST exceeded {max_ast_bytes // (1024 * 1024)} MB cap on {sym!r}.",
                                    "diagnostics": filt_diag or diagnostics, "semantic_ast": False, "partial_ast": True,
                                    "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                        if filt_rc != 0:
                            return {"status": "PARSE_FAILED", "reason": "Clang rejected the translation unit.",
                                    "diagnostics": filt_diag or diagnostics, "semantic_ast": False, "partial_ast": True,
                                    "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                        text_out = f_out.read_text(encoding="utf-8", errors="replace") if f_out.is_file() else ""
                    finally:
                        if filt_tmp is not None:
                            filt_tmp.cleanup()
                    pos = 0
                    while pos < len(text_out):
                        while pos < len(text_out) and text_out[pos].isspace():
                            pos += 1
                        if pos >= len(text_out):
                            break
                        try:
                            chunk, end_pos = decoder.raw_decode(text_out, pos)
                        except json.JSONDecodeError:
                            return {"status": "INVALID_AST_OUTPUT", "reason": f"Clang emitted malformed filtered JSON AST for symbol {sym!r}.",
                                    "diagnostics": diagnostics, "semantic_ast": False, "partial_ast": True,
                                    "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                        pos = end_pos
                        if not isinstance(chunk, dict):
                            return {"status": "INVALID_AST_OUTPUT", "reason": f"Clang emitted non-object filtered JSON AST for symbol {sym!r}.",
                                    "diagnostics": diagnostics, "semantic_ast": False, "partial_ast": True,
                                    "compiler": compiler, "elapsed_seconds": time.perf_counter() - started}
                        items = chunk.get("inner", []) if chunk.get("kind") == "TranslationUnitDecl" else [chunk]
                        for item in items:
                            if not isinstance(item, dict):
                                continue
                            aid = str(item.get("id") or "")
                            if not aid or aid not in seen_ids:
                                if aid:
                                    seen_ids.add(aid)
                                merged_inner.append(item)
                if merged_inner:
                    root = {"kind": "TranslationUnitDecl", "inner": merged_inner}
                    elapsed = time.perf_counter() - started
                else:
                    return {"status": "OUTPUT_LIMIT", "reason": f"Compiler AST exceeded the {max_ast_bytes // (1024 * 1024)} MB output cap.",
                            "diagnostics": diagnostics, "semantic_ast": False, "partial_ast": True,
                            "compiler": compiler, "elapsed_seconds": elapsed}
            else:
                return {"status": "OUTPUT_LIMIT", "reason": f"Compiler AST exceeded the {max_ast_bytes // (1024 * 1024)} MB output cap.",
                        "diagnostics": diagnostics, "semantic_ast": False, "partial_ast": len(hint_names) > 6,
                        "compiler": compiler, "elapsed_seconds": elapsed}
        elif timed_out:
            return {"status": "TIMEOUT", "reason": "Clang AST extraction exceeded its time limit.",
                    "diagnostics": diagnostics, "semantic_ast": False, "compiler": compiler,
                    "sandbox_confined": clang_confined, "execution_mode": clang_mode,
                    "elapsed_seconds": elapsed}
        elif return_code != 0:
            return {"status": "PARSE_FAILED", "reason": "Clang rejected the translation unit.",
                    "diagnostics": diagnostics, "semantic_ast": False, "compiler": compiler,
                    "sandbox_confined": clang_confined, "execution_mode": clang_mode,
                    "elapsed_seconds": elapsed}
        else:
            try:
                root = json.loads(output_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                return {"status": "INVALID_AST_OUTPUT", "reason": "Clang returned malformed or incomplete JSON AST output.",
                        "diagnostics": diagnostics, "semantic_ast": False, "compiler": compiler,
                        "sandbox_confined": clang_confined, "execution_mode": clang_mode,
                        "elapsed_seconds": elapsed}

    source_size = source_path.stat().st_size
    functions: list[dict[str, Any]] = []
    methods: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    namespaces: list[dict[str, Any]] = []

    for node in _walk(root):
        kind = node.get("kind")
        loc = node.get("loc") or node.get("range", {}).get("begin")
        if not _location_is_primary(loc, source_size, source_path):
            continue
        if kind == "NamespaceDecl" and not node.get("isImplicit") and node.get("name"):
            namespaces.append({
                "name": node.get("name"),
                "location": {"line": loc.get("line"), "column": loc.get("col"), "offset": loc.get("offset")},
            })
        elif kind in FUNCTION_KINDS:
            children = node.get("inner", [])
            parameters = [{"name": child.get("name"), "type": child.get("type", {}).get("qualType")}
                          for child in children if child.get("kind") == "ParmVarDecl"]
            definition = any(child.get("kind") == "CompoundStmt" for child in children)
            entry = {
                "kind": kind,
                "name": node.get("name"),
                "qualified_type": node.get("type", {}).get("qualType"),
                "parameters": parameters,
                "definition": definition,
                "location": {"line": loc.get("line"), "column": loc.get("col"), "offset": loc.get("offset")},
                "implicit": bool(node.get("isImplicit")),
            }
            if kind == "FunctionDecl":
                functions.append(entry)
            else:
                methods.append(entry)
        elif kind in RECORD_KINDS and not node.get("isImplicit"):
            fields = [
                {"name": child.get("name"), "type": child.get("type", {}).get("qualType")}
                for child in node.get("inner", []) if child.get("kind") == "FieldDecl"
            ]
            records.append({
                "kind": kind,
                "name": node.get("name"),
                "complete_definition": bool(node.get("completeDefinition")),
                "fields": fields,
                "location": {"line": loc.get("line"), "column": loc.get("col"), "offset": loc.get("offset")},
            })

    symbols = {item["name"] for item in functions + methods if item.get("name")}
    calls: list[dict[str, Any]] = []
    references: list[dict[str, Any]] = []
    for node in _walk(root):
        kind = node.get("kind")
        if kind == "CallExpr":
            if not _location_is_primary(node.get("range", {}).get("begin"), source_size, source_path):
                continue
            callee = next((child for child in node.get("inner", [])
                           if child.get("kind") in {"ImplicitCastExpr", "DeclRefExpr", "MemberExpr"}), None)
            if callee:
                for desc in _walk(callee):
                    reference = desc.get("referencedDecl") or desc.get("memberDecl") or {}
                    name = reference.get("name") or desc.get("name")
                    if name:
                        calls.append({
                            "name": name,
                            "known_local_symbol": name in symbols,
                            "qual_type": desc.get("type", {}).get("qualType"),
                            "location": node.get("range", {}).get("begin", {}).get("offset"),
                        })
                        break
        elif kind in {"DeclRefExpr", "MemberExpr"}:
            loc = node.get("range", {}).get("begin")
            if not _location_is_primary(loc, source_size, source_path):
                continue
            ref = node.get("referencedDecl") or node.get("memberDecl") or {}
            name = ref.get("name") or node.get("name")
            if name:
                references.append({
                    "kind": kind,
                    "name": name,
                    "type": node.get("type", {}).get("qualType"),
                    "line": loc.get("line") if isinstance(loc, dict) else None,
                })

    result_clang: dict[str, Any] = {
        "status": "PASS",
        "semantic_ast": True,
        "engine": "clang++ -Xclang -ast-dump=json",
        "libtooling_binary_available": bool(find_libtooling_binary()),
        "compiler": compiler,
        "source_path": str(source_path),
        "source_bytes": source_size,
        "elapsed_seconds": elapsed,
        "namespaces": namespaces,
        "includes": includes,
        "functions": functions,
        "methods": methods,
        "records": records,
        "calls": calls,
        "references": references,
        "diagnostics": diagnostics[:20_000],
        "sandbox_confined": clang_confined,
        "execution_mode": "AST_SANDBOXED" if clang_confined else clang_mode,
        "resource_limits_enforced": clang_limits_enforced,
        "limits": {"source_bytes": MAX_SOURCE_BYTES, "ast_bytes": max_ast_bytes, "timeout_seconds": timeout_seconds},
    }
    if not clang_confined:
        result_clang["sandbox_note"] = "Executed without bubblewrap filesystem confinement (local unsandboxed mode)."
    if clang_limit_note:
        result_clang["resource_limit_note"] = clang_limit_note
    return result_clang


def _extract_return_type(qualified_type: str | None) -> str:
    if not qualified_type:
        return ""
    idx = qualified_type.find("(")
    return _normalize_cpp_type(qualified_type[:idx] if idx > 0 else qualified_type)


def validate_generated_against_index(
    source: str,
    *,
    specification: dict[str, Any] | None = None,
    repo_index: dict[str, Any] | None = None,
    timeout_seconds: int = 10,
) -> dict[str, Any]:
    """Validate generated C++17 source using Clang semantic AST and optional specification/repo symbol index."""
    if not source.strip():
        return {"status": "PARSE_FAILED", "reason": "Empty source file.", "semantic_ast": False}
    with tempfile.TemporaryDirectory(prefix="verispec-ast-val-") as temporary:
        temp_dir = Path(temporary)
        path = temp_dir / "candidate.cpp"
        path.write_text(source, encoding="utf-8")
        ast_result = index_translation_unit(
            path,
            timeout_seconds=timeout_seconds,
            allowed_roots=[temp_dir],
            allow_unsandboxed=False if os.name == "posix" else None,
            untrusted=True,
        )

    if ast_result.get("status") != "PASS":
        return {
            "status": ast_result.get("status", "PARSE_FAILED"),
            "semantic_ast": False,
            "reason": ast_result.get("reason"),
            "diagnostics": ast_result.get("diagnostics", ""),
            "sandbox_confined": bool(ast_result.get("sandbox_confined")),
            "execution_mode": ast_result.get("execution_mode", "AST_UNAVAILABLE"),
            "signature_mismatches": [],
            "unknown_symbol_references": [],
        }

    signature_mismatches: list[str] = []
    if specification and specification.get("function_name"):
        expected_fn = specification["function_name"]
        matching = [
            fn for fn in ast_result["functions"]
            if (fn.get("qualified_name") == expected_fn if "::" in expected_fn else fn.get("name") == expected_fn)
            and fn.get("definition")
        ]
        if not matching:
            signature_mismatches.append(f"Expected function definition `{expected_fn}` was not found in the AST.")
        else:
            expected_params_raw = [str(p) for p in (specification.get("parameter_types") or [])]
            expected_params = [_normalize_cpp_type(p) for p in expected_params_raw]
            expected_ret = _normalize_cpp_type(specification.get("return_type"))
            matched_any = False
            for fn in matching:
                actual_params_raw = [p.get("type") for p in fn.get("parameters", [])]
                actual_ret = _extract_return_type(fn.get("qualified_type"))
                if len(actual_params_raw) == len(expected_params_raw):
                    param_ok = all(
                        _param_type_compatible(a_raw, e_raw)
                        for a_raw, e_raw in zip(actual_params_raw, expected_params_raw)
                    )
                    ret_ok = (not expected_ret) or (actual_ret == expected_ret)
                    if param_ok and ret_ok:
                        matched_any = True
                        break
            if not matched_any:
                first = matching[0]
                actual_params = [_normalize_cpp_type(p.get("type")) for p in first.get("parameters", [])]
                actual_ret = _extract_return_type(first.get("qualified_type"))
                signature_mismatches.append(
                    f"Signature mismatch for `{expected_fn}`: expected ({', '.join(expected_params)}) -> {expected_ret}, "
                    f"found ({', '.join(actual_params)}) -> {actual_ret}."
                )

    unknown_symbol_references: list[dict[str, Any]] = []
    if repo_index:
        repo_symbols: set[str] = set()
        for entry in repo_index.get("files", []):
            repo_symbols.update(entry.get("functions") or [])
            ast = entry.get("ast") or {}
            repo_symbols.update(r.get("name") for r in (ast.get("records") or []) if r.get("name"))
        local_symbols = {fn.get("name") for fn in ast_result["functions"] + ast_result["methods"] if fn.get("name")}
        for call in ast_result["calls"]:
            name = call.get("name")
            if name and name not in local_symbols and name not in repo_symbols:
                unknown_symbol_references.append(call)

    status = "SIGNATURE_MISMATCH" if signature_mismatches else "PASS"
    return {
        "status": status,
        "semantic_ast": True,
        "compiler": ast_result.get("compiler"),
        "elapsed_seconds": ast_result.get("elapsed_seconds"),
        "functions": ast_result["functions"],
        "methods": ast_result["methods"],
        "records": ast_result["records"],
        "namespaces": ast_result["namespaces"],
        "calls": ast_result["calls"],
        "references": ast_result.get("references", []),
        "signature_mismatches": signature_mismatches,
        "unknown_symbol_references": unknown_symbol_references,
        "diagnostics": ast_result.get("diagnostics", ""),
        "sandbox_confined": bool(ast_result.get("sandbox_confined")),
        "execution_mode": ast_result.get("execution_mode", "AST_UNSANDBOXED"),
    }


def extract_cpp_signature(declaration: str) -> dict[str, Any] | None:
    """Extract parameter types and return type for a C++ declaration using Clang AST when available."""
    decl = declaration.strip()
    if not decl:
        return None
    if not decl.endswith(";") and "{" not in decl:
        decl = decl + ";"
    includes_needed: list[str] = []
    if re.search(r"\b(?:std::)?(?:size_t|ptrdiff_t|nullptr_t)\b", decl):
        includes_needed.append("#include <cstddef>")
    if re.search(r"\bu?int(?:8|16|32|64)_t\b", decl):
        includes_needed.append("#include <cstdint>")
    if re.search(r"\b(?:std::)?string\b", decl):
        includes_needed.append("#include <string>")
    if re.search(r"\b(?:std::)?pair\b", decl):
        includes_needed.append("#include <utility>")
    if re.search(r"\b(?:std::)?vector\b", decl):
        includes_needed.append("#include <vector>")
    prologue = ("\n".join(includes_needed) + "\n") if includes_needed else ""
    with tempfile.TemporaryDirectory(prefix="verispec-sig-") as temporary:
        path = Path(temporary) / "decl.cpp"
        path.write_text(prologue + decl + "\n", encoding="utf-8")
        res = index_translation_unit(path, timeout_seconds=10, allowed_roots=[Path(temporary)])
    if res.get("status") == "PASS" and res.get("functions"):
        fn = res["functions"][0]
        return {
            "function_name": fn.get("name"),
            "parameter_types": [p.get("type") for p in fn.get("parameters", []) if p.get("type")],
            "return_type": _extract_return_type(fn.get("qualified_type")),
            "source": "clang_ast",
        }
    return None
