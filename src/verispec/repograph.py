from __future__ import annotations

from collections import deque
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .ast_lock import (
    find_clangxx,
    find_libtooling_binary,
    index_translation_unit,
    sanitize_compile_flags,
)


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


def _extract_functions_lexical(text: str) -> list[str]:
    """Extract likely C++ function names lexically while filtering comments and control-flow keywords."""
    cleaned = _LINE_OR_BLOCK_COMMENT_RE.sub(" ", text)
    names = {
        match.group(1)
        for match in FUNCTION_RE.finditer(cleaned)
        if match.group(1) not in _CPP_CONTROL_KEYWORDS
    }
    return sorted(names)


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


def _load_compile_database(compile_db_path: Path | None) -> dict[Path, list[str]]:
    """Parse compile_commands.json and map resolved source file paths to sanitized compile flags."""
    if not compile_db_path or not compile_db_path.is_file():
        return {}
    try:
        entries = json.loads(compile_db_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(entries, list):
        return {}
    mapping: dict[Path, list[str]] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("file"):
            continue
        base_dir = Path(entry["directory"]).resolve() if entry.get("directory") else compile_db_path.parent
        raw_file = Path(str(entry["file"]))
        resolved = (base_dir / raw_file).resolve() if not raw_file.is_absolute() else raw_file.resolve()
        raw_args: list[str] = []
        if isinstance(entry.get("arguments"), list):
            raw_args = [str(a) for a in entry["arguments"]]
        elif isinstance(entry.get("command"), str):
            try:
                raw_args = shlex.split(entry["command"])
            except ValueError:
                raw_args = entry["command"].split()
        mapping[resolved] = sanitize_compile_flags(
            raw_args,
            base_dir=base_dir,
            allowed_roots=[base_dir, compile_db_path.parent.resolve()],
        )
    return mapping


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
) -> tuple[str, dict[str, str]]:
    """Compute dependency-aware cache key incorporating included local headers, compile flags, and compiler."""
    include_dirs = _extract_include_dirs(compile_flags)
    header_hashes: dict[str, str] = {}
    root_resolved = root.resolve()
    for inc in includes:
        for base in [file_path.parent, root_resolved, *include_dirs]:
            cand = (base / inc).resolve()
            if cand.is_file():
                try:
                    key = cand.relative_to(root_resolved).as_posix()
                except ValueError:
                    key = str(cand)
                if key not in header_hashes:
                    header_hashes[key] = hashlib.sha256(cand.read_bytes()).hexdigest()
                break
    hasher = hashlib.sha256()
    hasher.update(compiler_id.encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(json.dumps(compile_flags, sort_keys=True).encode("utf-8"))
    hasher.update(b"\x00")
    hasher.update(json.dumps(header_hashes, sort_keys=True).encode("utf-8"))
    return hasher.hexdigest(), header_hashes


def index_repository(
    root: Path,
    *,
    max_files: int = 2_000,
    max_bytes: int = 32_000_000,
    max_ast_files: int = 100,
    ast_time_budget_seconds: int = 30,
    previous_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bounded RepoGraph: compile_commands.json + dependency-hashed incremental cache + test/call/include edges."""
    root = root.resolve()
    project_root = Path(__file__).resolve().parents[2]
    native_tool = _find_native_indexer(project_root)
    clang_bin = find_clangxx()
    libtooling_bin = find_libtooling_binary() if clang_bin else None
    clang_available = bool(clang_bin)
    compiler_id = str(libtooling_bin or clang_bin or "lexical")
    compile_db_path = next(
        (p for p in (root / "compile_commands.json", root / "build" / "compile_commands.json",
                     root / "build" / "linux" / "compile_commands.json") if p.is_file()),
        None,
    )
    compile_db = _load_compile_database(compile_db_path)

    previous_by_path: dict[str, dict[str, Any]] = {}
    if previous_index and isinstance(previous_index.get("files"), list):
        previous_by_path = {entry["path"]: entry for entry in previous_index["files"] if entry.get("path")}

    ast_deadline = time.monotonic() + max(1, min(ast_time_budget_seconds, 120))
    ast_attempts = 0
    semantic_files = 0
    cache_hits = 0
    files: list[dict[str, Any]] = []
    total = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in CPP_EXTENSIONS:
            continue
        rel_path = path.relative_to(root)
        # Filter exclusions strictly relative to repository root, never parent paths like /home/user/build/Repo.
        if any(part in EXCLUDED_REPO_DIRS for part in rel_path.parts):
            continue
        if len(files) >= max_files:
            break
        try:
            size = path.stat().st_size
            if size > 2_000_000 or total + size > max_bytes:
                continue
            raw_bytes = path.read_bytes()
            text = raw_bytes.decode("utf-8", errors="replace")
        except OSError:
            continue
        total += size
        relative = rel_path.as_posix()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        includes = INCLUDE_RE.findall(text)
        tu_flags = compile_db.get(path.resolve()) or compile_db.get(path) or []
        dep_sig, dep_hashes = _dependency_signature(root, path, includes, tu_flags, compiler_id)
        cache_key = hashlib.sha256(f"{sha256}:{dep_sig}".encode("utf-8")).hexdigest()

        cached = previous_by_path.get(relative)
        if cached and cached.get("cache_key") == cache_key and cached.get("sha256") == sha256:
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
        if native_tool and ast_result is None:
            try:
                completed = subprocess.run([str(native_tool), str(path)], capture_output=True, text=True,
                                           timeout=5, check=False, shell=False)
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
        })

    names = {function for entry in files for function in entry["functions"]}
    indexed_paths = {entry["path"] for entry in files}
    source_by_file: dict[str, str] = {}
    for entry in files:
        try:
            source_by_file[entry["path"]] = (root / entry["path"]).read_text(encoding="utf-8", errors="replace")
        except OSError:
            source_by_file[entry["path"]] = ""

    edges: list[dict[str, Any]] = []
    for entry in files:
        body = source_by_file[entry["path"]]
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
    limitations = []
    if not compile_db_path:
        limitations.append("No compile_commands.json compilation database was detected; Clang AST uses -std=c++17 defaults.")
    if mode != "clang_ast_json":
        limitations.append("Some or all files used lexical fallback rather than full semantic AST resolution.")

    return {
        "root": str(root),
        "mode": mode,
        "compile_database": str(compile_db_path) if compile_db_path else None,
        "compile_database_entries": len(compile_db),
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
    for p in removed_files + modified_files:
        changed_symbols.update(prev_files[p].get("functions") or [])
        changed_symbols.update(prev_files[p].get("classes") or [])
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
        defined = set(f.get("functions") or []) | set(f.get("classes") or []) | set(f.get("methods") or [])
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
    try:
        lines = (root / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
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
            ast_sigs = [fn.get("qualified_type") for fn in ((f.get("ast") or {}).get("functions") or []) if fn.get("qualified_type")]
            scored.append((score, {
                "path": f["path"],
                "score": score,
                "match_kind": "semantic_ast" if f.get("ast") else "lexical_fallback",
                "matched_symbols": matched_syms,
                "signatures": ast_sigs[:8],
                "functions": f.get("functions", []),
                "classes": f.get("classes", []),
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
