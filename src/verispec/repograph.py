from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import time
from collections import deque
from pathlib import Path
from typing import Any

from .ast_lock import (
    find_clangxx,
    find_libtooling_binary,
    index_translation_unit,
    sanitize_compile_flags,
)

logger = logging.getLogger(__name__)

CPP_EXTENSIONS = {".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
EXCLUDED_REPO_DIRS = {".git", "node_modules", "build", "build-mingw", "dist", ".venv", "third_party"}
_CPP_CONTROL_KEYWORDS = {
    "if", "else", "for", "while", "switch", "catch", "do", "sizeof", "alignof", "decltype", "return",
}
_LINE_OR_BLOCK_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
FUNCTION_RE = re.compile(
    r"(?:[A-Za-z_][\w:<>&*\s]*?)\s+([A-Za-z_]\w*)\s*\([^;{}]*\)"
    r"(?:\s*(?:const|noexcept(?:\s*\([^)]*\))?|override|final))*"
    r"(?:\s*->\s*[A-Za-z_][\w:<>&*\s]*)?\s*\{"
)
INCLUDE_RE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.MULTILINE)


def _is_raw_string_start(text: str, idx: int) -> int:
    """Return index of `"` if text[idx:] begins a C++ raw string prefix (R", u8R", LR", uR", UR"), else -1."""
    n = len(text)
    if idx + 1 < n and text[idx:idx + 2] == 'R"':
        prev = text[idx - 1] if idx > 0 else ""
        if not (prev.isalnum() or prev == "_"):
            return idx + 1
    for prefix in ("u8R\"", "LR\"", "uR\"", "UR\""):
        plen = len(prefix)
        if text[idx:idx + plen] == prefix:
            prev = text[idx - 1] if idx > 0 else ""
            if not (prev.isalnum() or prev == "_"):
                return idx + plen - 1
    return -1


def _parse_macro_flags(compile_flags: list[str] | None) -> tuple[dict[str, str | None], set[str]]:
    """Extract ordered -D and -U macro definitions from sanitized compile flags."""
    macros: dict[str, str | None] = {}
    undefs: set[str] = set()
    flags = compile_flags or []
    i = 0
    while i < len(flags):
        tok = str(flags[i]).strip()
        if tok == "-D" and i + 1 < len(flags):
            spec = str(flags[i + 1]).strip()
            i += 2
        elif tok.startswith("-D") and len(tok) > 2:
            spec = tok[2:].strip()
            i += 1
        elif tok == "-U" and i + 1 < len(flags):
            name = str(flags[i + 1]).strip()
            if name:
                macros.pop(name, None)
                undefs.add(name)
            i += 2
            continue
        elif tok.startswith("-U") and len(tok) > 2:
            name = tok[2:].strip()
            if name:
                macros.pop(name, None)
                undefs.add(name)
            i += 1
            continue
        else:
            i += 1
            continue
        if "=" in spec:
            name, val = spec.split("=", 1)
            name = name.strip()
            val = val.strip()
        else:
            name, val = spec, "1"
        if name:
            macros[name] = val
            undefs.discard(name)
    return macros, undefs


def _scan_cpp_lexical(
    text: str,
    *,
    defined_macros: dict[str, str | None] | None = None,
    undefined_macros: set[str] | None = None,
) -> tuple[str, list[str]]:
    """Single-pass stateful C++17 lexical scanner stripping comments, line-spliced comments, #if 0 blocks, strings, raw strings, and macros."""
    n = len(text)
    out: list[str] = []
    includes: list[str] = []
    macros: dict[str, str | None] = dict(defined_macros or {})
    undefs: set[str] = set(undefined_macros or set())
    i = 0
    at_line_start = True
    # Each entry: [currently_active, branch_already_taken, parent_was_active, unknown_condition]
    cond_stack: list[list[bool]] = []

    def _in_inactive_branch() -> bool:
        return bool(cond_stack and not cond_stack[-1][0])

    def _emit_ws(ch: str) -> None:
        out.append("\n" if ch == "\n" else " ")

    def _scan_line_comment(pos: int) -> int:
        while pos < n:
            ch_c = text[pos]
            if ch_c == "\n":
                prev = pos - 1
                if prev >= 0 and text[prev] == "\r":
                    prev -= 1
                spliced = prev >= 0 and text[prev] == "\\"
                out.append("\n")
                pos += 1
                if spliced:
                    continue
                return pos
            out.append(" ")
            pos += 1
        return pos

    while i < n:
        ch = text[i]
        # Line comment // ... (including C++ backslash-newline continuations)
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i = _scan_line_comment(i)
            at_line_start = True
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.extend((" ", " "))
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.extend((" ", " "))
                    i += 2
                    break
                cur_c = text[i]
                _emit_ws(cur_c)
                if cur_c == "\n":
                    at_line_start = True
                i += 1
            continue
        # Preprocessor directive at logical line start (#... including \ continuations)
        if at_line_start and ch == "#":
            dir_buf: list[str] = []
            while i < n:
                c = text[i]
                if c == "/" and i + 1 < n and text[i + 1] == "/":
                    i = _scan_line_comment(i)
                    break
                if c == "/" and i + 1 < n and text[i + 1] == "*":
                    out.extend((" ", " "))
                    i += 2
                    while i < n:
                        if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                            out.extend((" ", " "))
                            i += 2
                            break
                        cur_c = text[i]
                        _emit_ws(cur_c)
                        if cur_c == "\n":
                            at_line_start = True
                            dir_buf.append("\n")
                        i += 1
                    continue
                _emit_ws(c)
                if c == "\n":
                    spliced_dir = bool(dir_buf and (
                        dir_buf[-1] == "\\"
                        or (dir_buf[-1] == "\r" and len(dir_buf) >= 2 and dir_buf[-2] == "\\")
                    ))
                    if spliced_dir:
                        dir_buf.append("\n")
                        i += 1
                        continue
                    i += 1
                    break
                dir_buf.append(c)
                i += 1
            directive_text = "".join(dir_buf)
            m_dir = re.match(r"^\s*#\s*([A-Za-z_]\w*)(.*)$", directive_text, re.DOTALL)
            if m_dir:
                kw = m_dir.group(1)
                rest = re.sub(r"\\\r?\n", " ", m_dir.group(2)).strip()
                if kw == "if":
                    parent_active = not _in_inactive_branch()
                    is_zero = bool(re.fullmatch(r"[\(\s]*0+[\)\s]*", rest))
                    is_nonzero_lit = bool(re.fullmatch(r"[\(\s]*[1-9]\d*[\)\s]*", rest))
                    if is_zero:
                        cond_stack.append([False, False, parent_active, False])
                    elif is_nonzero_lit:
                        cond_stack.append([parent_active, parent_active, parent_active, False])
                    else:
                        cond_stack.append([parent_active, False, parent_active, True])
                elif kw in {"ifdef", "ifndef"}:
                    parent_active = not _in_inactive_branch()
                    sym_match = re.match(r"^([A-Za-z_]\w*)", rest)
                    sym = sym_match.group(1) if sym_match else ""
                    if sym and (sym in macros or sym in undefs):
                        cond_true = (sym in macros) if kw == "ifdef" else (sym in undefs)
                        active_now = parent_active and cond_true
                        cond_stack.append([active_now, active_now, parent_active, False])
                    else:
                        # Unknown macro: explore both true and #else branches conservatively for include deps.
                        cond_stack.append([parent_active, False, parent_active, True])
                elif kw == "elif" and cond_stack:
                    top = cond_stack[-1]
                    is_zero = bool(re.fullmatch(r"[\(\s]*0+[\)\s]*", rest))
                    if top[2] and (not top[1] or top[3]) and not is_zero:
                        top[0] = True
                        if re.fullmatch(r"[\(\s]*[1-9]\d*[\)\s]*", rest) and not top[3]:
                            top[1] = True
                        else:
                            top[3] = True
                    else:
                        top[0] = False
                elif kw == "else" and cond_stack:
                    top = cond_stack[-1]
                    if top[2] and (not top[1] or top[3]):
                        top[0] = True
                        top[1] = True
                    else:
                        top[0] = False
                elif kw == "endif" and cond_stack:
                    cond_stack.pop()
                elif kw == "define" and not _in_inactive_branch():
                    m_def = re.match(r"^([A-Za-z_]\w*)(?:\s+(.*))?$", rest)
                    if m_def:
                        macros[m_def.group(1)] = (m_def.group(2) or "").strip() or "1"
                        undefs.discard(m_def.group(1))
                elif kw == "undef" and not _in_inactive_branch():
                    m_undef = re.match(r"^([A-Za-z_]\w*)", rest)
                    if m_undef:
                        macros.pop(m_undef.group(1), None)
                        undefs.add(m_undef.group(1))
                elif kw == "include" and not _in_inactive_branch():
                    m_inc = re.match(r"^[<\"]([^>\"]+)[>\"]", rest)
                    if m_inc:
                        includes.append(m_inc.group(1).strip())
            at_line_start = True
            continue
        # Raw string literal R"delim(...)delim"
        quote_pos = _is_raw_string_start(text, i)
        if quote_pos >= 0:
            paren_pos = text.find("(", quote_pos + 1)
            if paren_pos != -1 and paren_pos - (quote_pos + 1) <= 32:
                delim = text[quote_pos + 1:paren_pos]
                end_marker = ")" + delim + '"'
                close_pos = text.find(end_marker, paren_pos + 1)
                stop = (close_pos + len(end_marker)) if close_pos != -1 else n
                for j in range(i, stop):
                    _emit_ws(text[j])
                i = stop
                at_line_start = False
                continue
        # C++ string/char literal prefixes (must run before generic identifier scan)
        has_lit_prefix = (
            text.startswith(('u8"', "u8'"), i)
            or (ch in {"L", "u", "U"} and i + 1 < n and text[i + 1] in {'"', "'"})
        )
        if not has_lit_prefix and (ch.isalpha() or ch == "_"):
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            if _in_inactive_branch():
                out.extend(" " * (j - i))
            else:
                out.append(text[i:j])
            i = j
            at_line_start = False
            continue
        # C++17 numeric literal (consuming optional ' digit separators & exponents so 1'000'007 never starts a char literal)
        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            out.append(" ")
            i += 1
            while i < n:
                cur = text[i]
                if cur in {"e", "E", "p", "P"} and i + 1 < n and text[i + 1] in {"+", "-"}:
                    out.append("  ")
                    i += 2
                    continue
                if cur.isalnum() or cur in {"_", ".", "'"}:
                    out.append(" ")
                    i += 1
                    continue
                break
            at_line_start = False
            continue
        # Double-quoted string literal or single-quoted char literal
        if ch in {'"', "'"}:
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                cur = text[i]
                if cur == "\n":
                    # Stop cleanly on unescaped newline so unclosed char literals cannot swallow code lines.
                    break
                _emit_ws(cur)
                if cur == "\\" and i + 1 < n:
                    _emit_ws(text[i + 1])
                    i += 2
                    continue
                i += 1
                if cur == quote:
                    break
            at_line_start = False
            continue

        out.append("\n" if ch == "\n" else (" " if _in_inactive_branch() else ch))
        if ch == "\n":
            at_line_start = True
        elif ch not in {" ", "\t", "\r"}:
            at_line_start = False
        i += 1

    return "".join(out), includes


def _extract_functions_lexical(text: str) -> list[str]:
    """Extract likely C++ function names lexically while filtering comments, strings, macros, and keywords."""
    cleaned, _ = _scan_cpp_lexical(text)
    names = {
        match.group(1)
        for match in FUNCTION_RE.finditer(cleaned)
        if match.group(1) not in _CPP_CONTROL_KEYWORDS
    }
    return sorted(names)


def _extract_includes_lexical(text: str) -> list[str]:
    """Extract preprocessor #include targets outside comments and string literals."""
    _, includes = _scan_cpp_lexical(text)
    return includes


def _split_windows_command_line(cmd: str) -> list[str]:
    """Parse a Windows compiler command string following CRT CommandLineToArgvW quote/backslash rules."""
    args: list[str] = []
    buf: list[str] = []
    has_arg = False
    in_quotes = False
    i = 0
    n = len(cmd)
    while i < n and cmd[i].isspace():
        i += 1
    while i < n:
        ch = cmd[i]
        if ch.isspace() and not in_quotes:
            if has_arg or buf:
                args.append("".join(buf))
                buf.clear()
                has_arg = False
            while i < n and cmd[i].isspace():
                i += 1
            continue
        if ch == "\\":
            has_arg = True
            bs = 0
            while i < n and cmd[i] == "\\":
                bs += 1
                i += 1
            if i < n and cmd[i] == '"':
                buf.append("\\" * (bs // 2))
                if bs % 2 == 1:
                    buf.append('"')
                else:
                    in_quotes = not in_quotes
                i += 1
            else:
                buf.append("\\" * bs)
            continue
        if ch == '"':
            has_arg = True
            if in_quotes and i + 1 < n and cmd[i + 1] == '"':
                buf.append('"')
                i += 2
            else:
                in_quotes = not in_quotes
                i += 1
            continue
        has_arg = True
        buf.append(ch)
        i += 1
    if has_arg or buf or in_quotes:
        args.append("".join(buf))
    return args


def _find_native_indexer(project_root: Path) -> Path | None:
    configured = os.getenv("VERISPEC_NATIVE_INDEXER", "").strip()
    candidates = [Path(configured)] if configured else [
        project_root / "build-mingw" / "native" / "indexer" / "verispec-indexer.exe",
        project_root / "build" / "windows-mingw" / "native" / "indexer" / "verispec-indexer.exe",
        project_root / "build" / "linux" / "native" / "indexer" / "verispec-indexer",
    ]
    found = next((p for p in candidates if p.is_file()), None)
    if found:
        return found
    cmd = shutil.which("verispec-indexer")
    return Path(cmd) if cmd else None


def _is_test_file(relative_path: str) -> bool:
    normalized = relative_path.replace("\\", "/").casefold()
    parts = [part for part in normalized.split("/") if part]
    if not parts:
        return False
    name = parts[-1]
    stem, ext = os.path.splitext(name)
    if any(part in {"test", "tests", "__tests__"} for part in parts[:-1]):
        return True
    if name.startswith("test_"):
        return True
    if ext in CPP_EXTENSIONS and stem.endswith(("_test", "_tests", ".test", ".tests", "_unittest", "_unittests")):
        return True
    return False


def _is_safe_repo_member(root_or_resolved: Path, target_path: Path) -> bool:
    """Reject symlinks and verify that target_path resolves strictly beneath root_resolved."""
    try:
        root_resolved = root_or_resolved.resolve()
        if target_path.is_symlink():
            return False
        for anchor in (root_or_resolved, root_resolved):
            try:
                rel = target_path.relative_to(anchor)
                cur = anchor
                for part in rel.parts:
                    cur = cur / part
                    if cur.is_symlink():
                        return False
                break
            except ValueError:
                continue
        resolved = target_path.resolve(strict=False)
        if resolved == root_resolved:
            return True
        try:
            return resolved.is_relative_to(root_resolved)
        except AttributeError:  # Python < 3.9 fallback
            return os.path.commonpath([str(resolved), str(root_resolved)]) == str(root_resolved)
    except OSError:
        return False


_MAX_COMPILE_DB_BYTES = 16_000_000
_MAX_COMPILE_DB_ENTRIES = 50_000
_MAX_COMPILE_CMD_CHARS = 16_384
_MAX_DEP_HEADER_BYTES = 2_000_000
_MAX_DEP_TOTAL_BYTES = 16_000_000
_MAX_DEP_HEADERS = 512
_MAX_DEP_QUEUE = 2_048
_MAX_REPO_DEP_TOTAL_BYTES = 128_000_000
_MAX_REPO_DEP_READS = 8_192


def _load_compile_database(
    compile_db_path: Path | None,
    *,
    repo_root: Path | None = None,
    allowed_external_roots: list[Path] | None = None,
) -> tuple[dict[Path, list[str]], int, bool]:
    """Parse compile_commands.json safely under strict size/entry bounds, confining includes to repo_root."""
    if not compile_db_path or compile_db_path.is_symlink() or not compile_db_path.is_file():
        return {}, 0, True
    root_resolved = (repo_root or compile_db_path.parent).resolve()
    if not _is_safe_repo_member(root_resolved, compile_db_path):
        logger.warning("Skipping compile_commands.json outside repository boundary: %s", compile_db_path)
        return {}, 1, False
    try:
        if compile_db_path.stat().st_size > _MAX_COMPILE_DB_BYTES:
            logger.warning("compile_commands.json exceeds %d byte cap: %s", _MAX_COMPILE_DB_BYTES, compile_db_path)
            return {}, 1, False
        raw_text = compile_db_path.read_text(encoding="utf-8")
        entries = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {}, 1, False
    if not isinstance(entries, list):
        return {}, 1, False
    mapping: dict[Path, list[str]] = {}
    rejected_count = 0
    compile_db_complete = True
    if len(entries) > _MAX_COMPILE_DB_ENTRIES:
        compile_db_complete = False
        rejected_count += len(entries) - _MAX_COMPILE_DB_ENTRIES
        entries = entries[:_MAX_COMPILE_DB_ENTRIES]
    allowed_roots = [root_resolved, *(r.resolve() for r in (allowed_external_roots or []))]

    for entry in entries:
        if not isinstance(entry, dict):
            rejected_count += 1
            continue
        raw_file_val = entry.get("file")
        if not isinstance(raw_file_val, str) or not raw_file_val.strip():
            rejected_count += 1
            continue
        raw_dir_val = entry.get("directory")
        if raw_dir_val is not None and not isinstance(raw_dir_val, str):
            rejected_count += 1
            continue
        try:
            if raw_dir_val:
                base_dir = Path(raw_dir_val).resolve(strict=False)
                in_allowed = any(
                    base_dir == ar or (
                        base_dir.is_relative_to(ar)
                        if hasattr(base_dir, "is_relative_to")
                        else os.path.commonpath([str(base_dir), str(ar)]) == str(ar)
                    )
                    for ar in allowed_roots
                )
                if not in_allowed:
                    logger.warning("Rejecting compile_commands entry with external directory: %r", raw_dir_val)
                    rejected_count += 1
                    continue
            else:
                base_dir = root_resolved

            raw_file = Path(raw_file_val)
            candidate_file = (base_dir / raw_file) if not raw_file.is_absolute() else raw_file
            if not _is_safe_repo_member(root_resolved, candidate_file):
                rejected_count += 1
                continue
            resolved = candidate_file.resolve(strict=False)

            raw_args: list[str] = []
            args_field = entry.get("arguments")
            cmd_field = entry.get("command")
            if args_field is not None:
                if (
                    not isinstance(args_field, list)
                    or not all(isinstance(a, str) for a in args_field)
                    or sum(len(a) for a in args_field) > _MAX_COMPILE_CMD_CHARS
                ):
                    rejected_count += 1
                    compile_db_complete = False
                    continue
                raw_args = list(args_field)
            elif cmd_field is not None:
                if not isinstance(cmd_field, str) or len(cmd_field) > _MAX_COMPILE_CMD_CHARS:
                    rejected_count += 1
                    compile_db_complete = False
                    continue
                win_cmd = os.name == "nt" or bool(re.search(r"[A-Za-z]:\\|\\\\", cmd_field))
                try:
                    raw_args = _split_windows_command_line(cmd_field) if win_cmd else shlex.split(cmd_field, posix=True)
                except ValueError:
                    raw_args = cmd_field.split()
        except (OSError, TypeError, ValueError):
            rejected_count += 1
            continue

        mapping[resolved] = sanitize_compile_flags(
            raw_args,
            base_dir=base_dir,
            allowed_roots=allowed_roots,
        )
    return mapping, rejected_count, compile_db_complete


def _extract_include_dirs(compile_flags: list[str]) -> list[Path]:
    dirs: list[Path] = []
    i = 0
    while i < len(compile_flags):
        flag = compile_flags[i]
        if flag in {"-I", "-isystem"} and i + 1 < len(compile_flags):
            p = Path(compile_flags[i + 1])
            if p.is_dir():
                dirs.append(p.resolve())
            i += 2
            continue
        if flag.startswith("-I") and len(flag) > 2:
            p = Path(flag[2:])
            if p.is_dir():
                dirs.append(p.resolve())
        i += 1
    return dirs


def _strip_dot_slash(include_target: str) -> str:
    """Normalize path separators and strip leading './' segments without corrupting '../' parents."""
    inc_norm = include_target.replace("\\", "/").strip()
    while inc_norm.startswith("./"):
        inc_norm = inc_norm[2:]
    return inc_norm


def _resolve_include_relative(
    root: Path,
    from_rel: str,
    include_target: str,
    indexed_paths: set[str],
    include_dirs: list[Path],
) -> str | None:
    """Resolve an #include relative to including file, include dirs, and root while preserving '../' parents."""
    inc_norm = _strip_dot_slash(include_target)
    if not inc_norm:
        return None
    root_resolved = root.resolve()
    from_dir = (root_resolved / from_rel).parent
    candidate_local = (from_dir / inc_norm).resolve()
    try:
        local_rel = candidate_local.relative_to(root_resolved).as_posix()
        if local_rel in indexed_paths:
            return local_rel
    except ValueError:
        pass
    if inc_norm in indexed_paths:
        return inc_norm
    for inc_dir in include_dirs:
        cand = (inc_dir / inc_norm).resolve()
        try:
            cand_rel = cand.relative_to(root_resolved).as_posix()
            if cand_rel in indexed_paths:
                return cand_rel
        except ValueError:
            pass
    # Unique suffix fallback only for non-parent-relative includes.
    if not inc_norm.startswith("../") and not inc_norm.startswith("/"):
        suffix_matches = [p for p in indexed_paths if p == inc_norm or p.endswith("/" + inc_norm)]
        return suffix_matches[0] if len(suffix_matches) == 1 else None
    return None


def _dependency_signature(
    root: Path,
    file_path: Path,
    includes: list[str],
    compile_flags: list[str],
    compiler_id: str,
    repo_dep_state: dict[str, Any] | None = None,
) -> tuple[str, dict[str, str], bool]:
    """Compute bounded cycle-safe transitive dependency key with shared repo cache & budget."""
    include_dirs = _extract_include_dirs(compile_flags)
    header_hashes: dict[str, str] = {}
    root_resolved = root.resolve()
    visited_headers: set[Path] = {file_path.resolve()}
    defined_macros, undefined_macros = _parse_macro_flags(compile_flags)
    macro_key = (tuple(sorted(defined_macros.items())), tuple(sorted(undefined_macros)))
    queue: deque[tuple[Path, list[str]]] = deque([(file_path, includes)])
    total_dep_bytes = 0
    deps_complete = True
    header_cache: dict[tuple[Path, Any], tuple[str, list[str], int]] = (
        repo_dep_state.setdefault("cache", {}) if repo_dep_state is not None else {}
    )
    raw_file_cache: dict[Path, tuple[str, str, int]] = (
        repo_dep_state.setdefault("raw_cache", {}) if repo_dep_state is not None else {}
    )

    while queue:
        cur_file, cur_includes = queue.popleft()
        for inc in cur_includes:
            if len(visited_headers) >= _MAX_DEP_HEADERS:
                deps_complete = False
                break
            if repo_dep_state is not None and repo_dep_state.get("reads", 0) >= _MAX_REPO_DEP_READS:
                deps_complete = False
                break
            inc_norm = _strip_dot_slash(inc)
            if not inc_norm:
                continue
            for base in [cur_file.parent, root_resolved, *include_dirs]:
                cand = base / inc_norm
                if not _is_safe_repo_member(root_resolved, cand):
                    continue
                resolved = cand.resolve(strict=False)
                if not resolved.is_file() or resolved in visited_headers:
                    if resolved.is_file():
                        break
                    continue
                visited_headers.add(resolved)
                try:
                    rel_key = resolved.relative_to(root_resolved).as_posix()
                except ValueError:
                    rel_key = str(resolved)
                cached_entry = header_cache.get((resolved, macro_key))
                if cached_entry is not None:
                    h_sha, sub_includes, header_size = cached_entry
                    if total_dep_bytes + header_size > _MAX_DEP_TOTAL_BYTES:
                        deps_complete = False
                        header_hashes[rel_key] = "__TOTAL_DEP_BYTES_EXCEEDED__"
                        break
                    total_dep_bytes += header_size
                    header_hashes[rel_key] = h_sha
                else:
                    cached_raw = raw_file_cache.get(resolved)
                    if cached_raw is not None:
                        h_sha, raw_text, header_size = cached_raw
                        if total_dep_bytes + header_size > _MAX_DEP_TOTAL_BYTES:
                            deps_complete = False
                            header_hashes[rel_key] = "__TOTAL_DEP_BYTES_EXCEEDED__"
                            break
                        total_dep_bytes += header_size
                        header_hashes[rel_key] = h_sha
                    else:
                        try:
                            header_size = resolved.stat().st_size
                        except OSError:
                            deps_complete = False
                            header_hashes[rel_key] = "__UNREADABLE__"
                            break
                        if header_size > _MAX_DEP_HEADER_BYTES:
                            deps_complete = False
                            header_hashes[rel_key] = f"__OVERSIZED_{header_size}__"
                            break
                        if total_dep_bytes + header_size > _MAX_DEP_TOTAL_BYTES:
                            deps_complete = False
                            header_hashes[rel_key] = "__TOTAL_DEP_BYTES_EXCEEDED__"
                            break
                        if repo_dep_state is not None and repo_dep_state.get("bytes", 0) + header_size > _MAX_REPO_DEP_TOTAL_BYTES:
                            deps_complete = False
                            header_hashes[rel_key] = "__REPO_DEP_BYTES_EXCEEDED__"
                            break
                        try:
                            raw = resolved.read_bytes()
                        except OSError:
                            deps_complete = False
                            header_hashes[rel_key] = "__UNREADABLE__"
                            break
                        if repo_dep_state is not None:
                            repo_dep_state["bytes"] = repo_dep_state.get("bytes", 0) + len(raw)
                            repo_dep_state["reads"] = repo_dep_state.get("reads", 0) + 1
                        total_dep_bytes += len(raw)
                        h_sha = hashlib.sha256(raw).hexdigest()
                        raw_text = raw.decode("utf-8", errors="replace")
                        raw_file_cache[resolved] = (h_sha, raw_text, len(raw))
                        header_hashes[rel_key] = h_sha
                        header_size = len(raw)
                    _, sub_includes = _scan_cpp_lexical(
                        raw_text,
                        defined_macros=defined_macros,
                        undefined_macros=undefined_macros,
                    )
                    header_cache[(resolved, macro_key)] = (h_sha, sub_includes, header_size)
                if sub_includes:
                    if len(queue) >= _MAX_DEP_QUEUE:
                        deps_complete = False
                    else:
                        queue.append((resolved, sub_includes))
                break
        if not deps_complete and (
            len(visited_headers) >= _MAX_DEP_HEADERS or total_dep_bytes >= _MAX_DEP_TOTAL_BYTES
        ):
            break

    hasher = hashlib.sha256()
    hasher.update(compiler_id.encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(json.dumps(compile_flags, sort_keys=True).encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(json.dumps(header_hashes, sort_keys=True).encode("utf-8"))
    hasher.update(b"\x00complete=" + (b"1" if deps_complete else b"0"))
    return hasher.hexdigest(), header_hashes, deps_complete


def _compiler_identity(libtooling_bin: str | None, clang_bin: str | None) -> str:
    """Build cache-busting compiler identity string covering binary path, mtime/size, and --version."""
    chosen = libtooling_bin or clang_bin
    if not chosen:
        return "lexical"
    path_obj = Path(chosen)
    stat_sig = ""
    try:
        st = path_obj.stat()
        stat_sig = f"{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        stat_sig = "unreadable"
    ver_line = ""
    if clang_bin:
        try:
            proc = subprocess.run(
                [clang_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=3,
                shell=False,
                check=False,
            )
            ver_line = (proc.stdout or proc.stderr or "").splitlines()[0] if (proc.stdout or proc.stderr) else ""
        except (OSError, subprocess.TimeoutExpired, IndexError):
            ver_line = ""
    return f"{chosen}|{stat_sig}|{ver_line}"


def _walk_repo_sources(
    root: Path,
    *,
    max_files: int,
    max_visited_entries: int,
) -> tuple[list[Path], int, int, bool, list[dict[str, Any]], list[str]]:
    """Bounded deterministic directory walk bounding os.scandir BEFORE sorting and avoiding burning max_files on oversized files."""
    root_resolved = root.resolve()
    collected: list[Path] = []
    skipped_symlinks = 0
    visited_entries = 0
    truncated = False
    pre_skipped_files: list[dict[str, Any]] = []
    unreadable_dirs: list[str] = []
    stack: list[Path] = [root_resolved]

    while stack:
        cur_dir = stack.pop()
        if not _is_safe_repo_member(root_resolved, cur_dir):
            skipped_symlinks += 1
            continue
        remaining = max_visited_entries - visited_entries
        if remaining <= 0:
            truncated = True
            break
        raw_entries: list[os.DirEntry[str]] = []
        dir_hit_cap = False
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    if len(raw_entries) >= remaining:
                        dir_hit_cap = True
                        break
                    raw_entries.append(entry)
        except OSError:
            try:
                rel_dir = cur_dir.relative_to(root_resolved).as_posix() or "."
            except ValueError:
                rel_dir = str(cur_dir)
            unreadable_dirs.append(rel_dir)
            continue

        visited_entries += len(raw_entries)
        entries = sorted(raw_entries, key=lambda e: e.name)
        subdirs: list[Path] = []
        for entry in entries:
            entry_path = Path(entry.path)
            try:
                if entry.is_symlink():
                    skipped_symlinks += 1
                    continue
                is_dir_val = entry.is_dir(follow_symlinks=False)
                is_file_val = entry.is_file(follow_symlinks=False)
            except OSError:
                continue
            if is_dir_val:
                if entry.name in EXCLUDED_REPO_DIRS:
                    continue
                subdirs.append(entry_path)
            elif is_file_val:
                if entry_path.suffix.lower() in CPP_EXTENSIONS and _is_safe_repo_member(root_resolved, entry_path):
                    try:
                        fsize = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        try:
                            rel_f = entry_path.relative_to(root_resolved).as_posix()
                        except ValueError:
                            rel_f = entry.name
                        pre_skipped_files.append({"path": rel_f, "reason": "unreadable_file", "bytes": 0})
                        continue
                    if fsize > 2_000_000:
                        try:
                            rel_f = entry_path.relative_to(root_resolved).as_posix()
                        except ValueError:
                            rel_f = entry.name
                        pre_skipped_files.append({"path": rel_f, "reason": "file_exceeds_2mb_limit", "bytes": fsize})
                        continue
                    if len(collected) >= max_files:
                        truncated = True
                        break
                    collected.append(entry_path)
        if dir_hit_cap:
            visited_entries += 1
            truncated = True
        if truncated:
            break
        for sd in reversed(subdirs):
            stack.append(sd)

    return collected, skipped_symlinks, visited_entries, truncated, pre_skipped_files, unreadable_dirs


def index_repository(
    root: Path,
    *,
    max_files: int = 2_000,
    max_bytes: int = 32_000_000,
    max_ast_files: int = 100,
    ast_time_budget_seconds: int = 30,
    previous_index: dict[str, Any] | None = None,
    max_visited_entries: int | None = None,
) -> dict[str, Any]:
    """Bounded RepoGraph: symlink-safe pruned traversal + transitive dependency cache + AST/lexical fallback."""
    root = Path(root).resolve()
    project_root = Path(__file__).resolve().parents[2]
    native_tool = _find_native_indexer(project_root)
    clang_bin = find_clangxx()
    libtooling_bin = find_libtooling_binary() if clang_bin else None
    clang_available = bool(clang_bin)
    compiler_id = _compiler_identity(libtooling_bin, clang_bin)
    compile_db_path = next(
        (p for p in (root / "compile_commands.json", root / "build" / "compile_commands.json",
                     root / "build" / "linux" / "compile_commands.json")
         if _is_safe_repo_member(root, p) and p.is_file()),
        None,
    )
    compile_db, compile_db_rejected, compile_db_complete = _load_compile_database(compile_db_path, repo_root=root)

    previous_by_path: dict[str, dict[str, Any]] = {}
    if previous_index and isinstance(previous_index.get("files"), list):
        previous_by_path = {entry["path"]: entry for entry in previous_index["files"] if entry.get("path")}

    ast_deadline = time.monotonic() + max(1, min(ast_time_budget_seconds, 120))
    native_deadline = time.monotonic() + max(1, min(ast_time_budget_seconds, 120))
    ast_attempts = 0
    native_attempts = 0
    max_native_files = max(max_ast_files, 500)
    semantic_files = 0
    cache_hits = 0
    files: list[dict[str, Any]] = []
    skipped_files: list[dict[str, Any]] = []
    skipped_bytes = 0
    skip_reasons: dict[str, int] = {}
    total = 0
    repo_dep_state: dict[str, Any] = {"cache": {}, "bytes": 0, "reads": 0}

    entry_cap = max_visited_entries if max_visited_entries is not None else max(max_files * 25, 20_000)
    candidate_paths, skipped_symlinks, visited_entries, traversal_truncated, pre_skipped_files, unreadable_dirs = _walk_repo_sources(
        root,
        max_files=max_files,
        max_visited_entries=entry_cap,
    )
    for item in pre_skipped_files:
        skipped_files.append(item)
        skipped_bytes += int(item.get("bytes") or 0)
        reason_key = str(item.get("reason") or "skipped_during_walk")
        skip_reasons[reason_key] = skip_reasons.get(reason_key, 0) + 1

    all_deps_complete = True
    for path in candidate_paths:
        if not _is_safe_repo_member(root, path):
            skipped_symlinks += 1
            skip_reasons["unsafe_or_symlink_member"] = skip_reasons.get("unsafe_or_symlink_member", 0) + 1
            continue
        rel_path = path.relative_to(root)
        relative = rel_path.as_posix()
        try:
            size = path.stat().st_size
            if size > 2_000_000:
                skipped_files.append({"path": relative, "reason": "file_exceeds_2mb_limit", "bytes": size})
                skipped_bytes += size
                skip_reasons["file_exceeds_2mb_limit"] = skip_reasons.get("file_exceeds_2mb_limit", 0) + 1
                continue
            if total + size > max_bytes:
                skipped_files.append({"path": relative, "reason": "repository_max_bytes_exceeded", "bytes": size})
                skipped_bytes += size
                skip_reasons["repository_max_bytes_exceeded"] = skip_reasons.get("repository_max_bytes_exceeded", 0) + 1
                continue
            raw_bytes = path.read_bytes()
            text = raw_bytes.decode("utf-8", errors="replace")
        except OSError:
            skipped_files.append({"path": relative, "reason": "unreadable_file", "bytes": 0})
            skip_reasons["unreadable_file"] = skip_reasons.get("unreadable_file", 0) + 1
            continue
        total += size
        relative = rel_path.as_posix()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        tu_flags = compile_db.get(path.resolve()) or compile_db.get(path) or []
        def_macros, undef_macros = _parse_macro_flags(tu_flags)
        code_body, includes = _scan_cpp_lexical(
            text,
            defined_macros=def_macros,
            undefined_macros=undef_macros,
        )
        dep_sig, dep_hashes, deps_complete = _dependency_signature(
            root, path, includes, tu_flags, compiler_id, repo_dep_state=repo_dep_state
        )
        if not deps_complete:
            all_deps_complete = False
        cache_key = hashlib.sha256(f"{sha256}:{dep_sig}".encode()).hexdigest()

        cached = previous_by_path.get(relative)
        if (
            deps_complete
            and cached
            and cached.get("deps_complete", True)
            and cached.get("cache_key") == cache_key
            and cached.get("sha256") == sha256
        ):
            files.append(cached)
            cache_hits += 1
            if cached.get("ast"):
                semantic_files += 1
            continue

        functions = _extract_functions_lexical(text)
        ast_result = None
        if clang_available and ast_attempts < max_ast_files and time.monotonic() < ast_deadline:
            ast_attempts += 1
            try:
                candidate_ast = index_translation_unit(
                    path,
                    timeout_seconds=5,
                    compile_flags=tu_flags,
                    allowed_roots=[root.resolve()],
                )
                if candidate_ast.get("status") == "PASS":
                    ast_result = candidate_ast
                    semantic_files += 1
                    functions = sorted({
                        item["name"]
                        for item in ast_result["functions"] + ast_result.get("methods", [])
                        if item.get("name") and item.get("definition")
                    })
            except (OSError, ValueError, RuntimeError):
                ast_result = None

        native_records = []
        rem_native_budget = native_deadline - time.monotonic()
        if native_tool and ast_result is None and native_attempts < max_native_files and rem_native_budget > 0.0:
            native_attempts += 1
            rem_native = min(5.0, rem_native_budget)
            try:
                completed = subprocess.run([str(native_tool), str(path)], capture_output=True, text=True,
                                           timeout=rem_native, check=False, shell=False)
                if completed.returncode == 0:
                    native_records = [json.loads(line) for line in completed.stdout.splitlines() if line.startswith("{")]
                    native_names = [item["name"].split("::")[-1] for item in native_records
                                    if item.get("kind") in {"function_definition_hint", "function_declaration_hint"}]
                    if native_names:
                        functions = sorted(set(native_names))
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError):
                native_records = []

        files.append({
            "path": relative,
            "sha256": sha256,
            "cache_key": cache_key,
            "dependency_hashes": dep_hashes,
            "deps_complete": deps_complete,
            "compile_flags": tu_flags,
            "bytes": size,
            "is_test": _is_test_file(relative),
            "functions": functions,
            "classes": [r.get("name") for r in (ast_result or {}).get("records", []) if r.get("name")],
            "methods": [m.get("name") for m in (ast_result or {}).get("methods", []) if m.get("name")],
            "namespaces": [ns.get("name") for ns in (ast_result or {}).get("namespaces", []) if ns.get("name")],
            "native_records": native_records,
            "ast": ({
                "functions": ast_result["functions"],
                "methods": ast_result.get("methods", []),
                "records": ast_result["records"],
                "namespaces": ast_result.get("namespaces", []),
                "calls": ast_result["calls"],
                "compiler": ast_result["compiler"],
                "elapsed_seconds": ast_result["elapsed_seconds"],
            } if ast_result else None),
            "includes": includes,
            "lexical_approximate": ast_result is None,
        })

    names = {function for entry in files for function in entry["functions"]}
    indexed_paths = {entry["path"] for entry in files}
    source_by_file: dict[str, str] = {}
    for entry in files:
        candidate_entry = root / entry["path"]
        if not _is_safe_repo_member(root, candidate_entry):
            source_by_file[entry["path"]] = ""
            continue
        try:
            source_by_file[entry["path"]] = candidate_entry.read_text(encoding="utf-8", errors="replace")
        except OSError:
            source_by_file[entry["path"]] = ""

    edges: list[dict[str, Any]] = []
    for entry in files:
        body, _ = _scan_cpp_lexical(source_by_file[entry["path"]])
        inc_dirs = _extract_include_dirs(entry.get("compile_flags") or [])
        for inc in entry.get("includes", []):
            resolved_inc = _resolve_include_relative(root, entry["path"], inc, indexed_paths, inc_dirs)
            if resolved_inc:
                edges.append({
                    "from_file": entry["path"],
                    "to_file": resolved_inc,
                    "type": "INCLUDES",
                    "confidence": "relative_path_resolved",
                })
        if entry.get("ast"):
            for call in entry["ast"]["calls"]:
                edge_type = "TESTS_SYMBOL" if entry.get("is_test") else "CALLS"
                edges.append({"from_file": entry["path"], "to_symbol": call["name"],
                              "type": edge_type, "confidence": "clang_ast",
                              "symbol_known_local": call["known_local_symbol"]})
            continue
        for name in names:
            if name in entry["functions"]:
                continue
            if re.search(rf"\b{re.escape(name)}\s*\(", body):
                edge_type = "TESTS_SYMBOL" if entry.get("is_test") else "POSSIBLE_CALL"
                edges.append({"from_file": entry["path"], "to_symbol": name,
                              "type": edge_type, "confidence": "lexical"})

    used_native = bool(native_tool and any(entry["native_records"] for entry in files))
    mode = "clang_ast_json" if semantic_files == len(files) and semantic_files else (
        "mixed_clang_ast_and_lexical" if semantic_files else "reduced_lexical_native" if used_native else "reduced_lexical"
    )
    index_complete = not (
        traversal_truncated
        or skipped_files
        or skipped_symlinks
        or unreadable_dirs
        or not compile_db_complete
        or not all_deps_complete
    )
    limitations = []
    if not compile_db_path:
        limitations.append("No compile_commands.json compilation database was detected; Clang AST uses -std=c++17 defaults.")
    if mode != "clang_ast_json":
        limitations.append("Some or all files used lexical fallback rather than full semantic AST resolution.")
    if not index_complete:
        limitations.append(
            f"Repository index is incomplete (skipped_files={len(skipped_files)}, skipped_symlinks={skipped_symlinks}, unreadable_directories={len(unreadable_dirs)}, traversal_truncated={traversal_truncated}, compile_db_complete={compile_db_complete}, dependency_signatures_complete={all_deps_complete})."
        )

    return {
        "root": str(root),
        "mode": mode,
        "compiler_id": compiler_id,
        "index_complete": index_complete,
        "compile_database": str(compile_db_path) if compile_db_path else None,
        "compile_database_entries": len(compile_db),
        "compile_database_rejected_entries": compile_db_rejected,
        "compile_database_complete": compile_db_complete,
        "dependency_signatures_complete": all_deps_complete,
        "skipped_symlinks": skipped_symlinks,
        "skipped_directory_count": len(unreadable_dirs),
        "unreadable_directories": unreadable_dirs[:50],
        "skipped_file_count": len(skipped_files),
        "skipped_files": skipped_files[:50],
        "skipped_bytes": skipped_bytes,
        "skip_reasons": skip_reasons,
        "visited_entries": visited_entries,
        "traversal_truncated": traversal_truncated,
        "native_indexer_used": used_native,
        "semantic_ast": semantic_files > 0,
        "semantic_ast_files": semantic_files,
        "incremental_cache_hits": cache_hits,
        "ast_attempted_files": ast_attempts,
        "ast_time_budget_seconds": ast_time_budget_seconds,
        "limitations": limitations,
        "file_count": len(files),
        "indexed_bytes": total,
        "files": files,
        "edges": edges,
    }


def detect_changed_symbols(previous_index: dict[str, Any], current_index: dict[str, Any]) -> dict[str, Any]:
    prev_files = {f["path"]: f for f in previous_index.get("files", [])}
    curr_files = {f["path"]: f for f in current_index.get("files", [])}
    added_files = sorted(set(curr_files) - set(prev_files))
    removed_files = sorted(set(prev_files) - set(curr_files))
    modified_files = sorted(
        p for p in set(curr_files) & set(prev_files)
        if curr_files[p].get("sha256") != prev_files[p].get("sha256")
        or curr_files[p].get("cache_key") != prev_files[p].get("cache_key")
    )
    changed_symbols: set[str] = set()
    for p in added_files + modified_files:
        changed_symbols.update(curr_files[p].get("functions") or [])
        changed_symbols.update(curr_files[p].get("classes") or [])
        changed_symbols.update(curr_files[p].get("methods") or [])
        changed_symbols.update(curr_files[p].get("namespaces") or [])
    for p in removed_files + modified_files:
        changed_symbols.update(prev_files[p].get("functions") or [])
        changed_symbols.update(prev_files[p].get("classes") or [])
        changed_symbols.update(prev_files[p].get("methods") or [])
        changed_symbols.update(prev_files[p].get("namespaces") or [])
    return {
        "added_files": added_files,
        "removed_files": removed_files,
        "modified_files": modified_files,
        "changed_symbols": sorted(changed_symbols),
    }


def analyze_impact(index: dict[str, Any], target_symbols: list[str]) -> dict[str, Any]:
    """Traverse reverse call/include edges distinguishing direct callers from transitive includers."""
    targets = set(target_symbols)
    files = index.get("files", [])
    edges = index.get("edges", [])

    directly_defining: set[str] = set()
    for f in files:
        defined = set(f.get("functions") or []) | set(f.get("classes") or []) | set(f.get("methods") or []) | set(f.get("namespaces") or [])
        if defined & targets:
            directly_defining.add(f["path"])

    direct_callers: set[str] = set()
    for edge in edges:
        if edge.get("to_symbol") in targets:
            direct_callers.add(edge["from_file"])

    impacted_files: set[str] = set(directly_defining) | set(direct_callers)
    transitive_dependents: set[str] = set()
    queue: deque[str] = deque(impacted_files)
    while queue:
        current = queue.popleft()
        for edge in edges:
            if edge.get("type") == "INCLUDES" and edge.get("to_file") == current:
                dep = edge["from_file"]
                if dep not in impacted_files:
                    impacted_files.add(dep)
                    transitive_dependents.add(dep)
                    queue.append(dep)

    test_files = {f["path"] for f in files if f.get("is_test")}
    affected_tests = sorted(p for p in impacted_files if p in test_files)
    return {
        "target_symbols": sorted(targets),
        "defining_files": sorted(directly_defining),
        "direct_callers": sorted(direct_callers),
        "transitive_dependents": sorted(transitive_dependents),
        "impacted_files": sorted(impacted_files),
        "affected_tests": affected_tests,
    }


def _extract_snippet(root: Path, rel_path: str, symbol_names: list[str], *, max_chars: int = 1200) -> str:
    root_resolved = root.resolve()
    target = root_resolved / rel_path
    if not _is_safe_repo_member(root_resolved, target):
        return ""
    try:
        lines = target.resolve(strict=True).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    target_line = 1
    for i, line in enumerate(lines, 1):
        if any(re.search(rf"\b{re.escape(sym)}\b", line) for sym in symbol_names):
            target_line = i
            break
    start = max(1, target_line - 3)
    end = min(len(lines), start + 19)
    numbered = [f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1)]
    snippet = "\n".join(numbered)
    return snippet[:max_chars] + ("\n..." if len(snippet) > max_chars else "")


def retrieve_relevant_context(
    index: dict[str, Any],
    query: str,
    *,
    max_files: int = 8,
    token_budget: int = 2500,
) -> dict[str, Any]:
    """Retrieve repository files, semantic match confidence, and bounded line-numbered source snippets."""
    tokens = {tok for tok in re.findall(r"[A-Za-z_]\w+", query.casefold()) if len(tok) >= 2}
    root = Path(index.get("root", "."))
    scored: list[tuple[int, dict[str, Any]]] = []
    for f in index.get("files", []):
        all_syms = (f.get("functions") or []) + (f.get("classes") or []) + (f.get("methods") or [])
        matched_syms = [s for s in all_syms if s.casefold() in tokens]
        path_tokens = set(re.findall(r"[A-Za-z_]\w+", f["path"].casefold()))
        score = 3 * len(matched_syms) + sum(1 for pt in path_tokens if pt in tokens)
        if score > 0:
            ast_fns = (f.get("ast") or {}).get("functions") or []
            ast_methods = (f.get("ast") or {}).get("methods") or []
            ast_sigs = [fn.get("qualified_type") for fn in (*ast_fns, *ast_methods) if fn.get("qualified_type")]
            scored.append((score, {
                "path": f["path"],
                "score": score,
                "match_kind": "semantic_ast" if f.get("ast") else "lexical_fallback",
                "matched_symbols": matched_syms,
                "signatures": ast_sigs[:8],
                "functions": f.get("functions", []),
                "methods": f.get("methods", []),
                "classes": f.get("classes", []),
                "namespaces": f.get("namespaces", []),
                "includes": f.get("includes", []),
            }))
    scored.sort(key=lambda row: (-row[0], row[1]["path"]))
    char_budget = max(400, token_budget * 4)
    used_chars = 0
    matches = []
    for _, item in scored[:max_files]:
        if used_chars < char_budget:
            snippet = _extract_snippet(root, item["path"], item["matched_symbols"] or item["functions"],
                                       max_chars=min(1200, char_budget - used_chars))
            used_chars += len(snippet)
        else:
            snippet = ""
        matches.append({**item, "snippet": snippet})
    return {"query": query, "token_budget": token_budget, "matches": matches}
