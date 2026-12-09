from __future__ import annotations

from collections import deque
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .ast_lock import find_clangxx, index_translation_unit


CPP_EXTENSIONS = {".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
FUNCTION_RE = re.compile(r"(?:[A-Za-z_][\w:<>&*\s]*?)\s+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?\{")
INCLUDE_RE = re.compile(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", re.MULTILINE)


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
    lower = relative_path.casefold()
    parts = lower.split("/")
    name = parts[-1]
    return "test" in parts or "tests" in parts or name.startswith("test_") or name.endswith(("_test.cpp", "_tests.cpp", ".test.cpp"))


def index_repository(
    root: Path,
    *,
    max_files: int = 2_000,
    max_bytes: int = 32_000_000,
    max_ast_files: int = 100,
    ast_time_budget_seconds: int = 30,
    previous_index: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bounded RepoGraph: compiler AST + incremental hash cache + test/call/include edges."""
    project_root = Path(__file__).resolve().parents[2]
    native_tool = _find_native_indexer(project_root)
    clang_available = bool(find_clangxx())
    compile_db_path = next((p for p in (root / "compile_commands.json", root / "build" / "compile_commands.json",
                                        root / "build" / "linux" / "compile_commands.json") if p.is_file()), None)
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
        if any(part in {".git", "node_modules", "build", "build-mingw", "dist", ".venv", "third_party"} for part in path.parts):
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
        relative = path.relative_to(root).as_posix()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()

        cached = previous_by_path.get(relative)
        if cached and cached.get("sha256") == sha256:
            files.append(cached)
            cache_hits += 1
            if cached.get("ast"):
                semantic_files += 1
            continue

        functions = sorted(set(FUNCTION_RE.findall(text)))
        ast_result = None
        if clang_available and ast_attempts < max_ast_files and time.monotonic() < ast_deadline:
            ast_attempts += 1
            try:
                candidate_ast = index_translation_unit(path, timeout_seconds=5)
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
            "includes": INCLUDE_RE.findall(text),
        })

    names = {function for entry in files for function in entry["functions"]}
    file_basenames = {Path(entry["path"]).name: entry["path"] for entry in files}
    source_by_file: dict[str, str] = {}
    for entry in files:
        try:
            source_by_file[entry["path"]] = (root / entry["path"]).read_text(encoding="utf-8", errors="replace")
        except OSError:
            source_by_file[entry["path"]] = ""

    edges: list[dict[str, Any]] = []
    for entry in files:
        body = source_by_file[entry["path"]]
        for inc in entry.get("includes", []):
            inc_name = Path(inc).name
            if inc_name in file_basenames:
                edges.append({"from_file": entry["path"], "to_file": file_basenames[inc_name],
                              "type": "INCLUDES", "confidence": "header_match"})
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
    """Traverse reverse call/include edges to identify impacted files and affected tests."""
    targets = set(target_symbols)
    files = index.get("files", [])
    edges = index.get("edges", [])

    directly_defining: set[str] = set()
    for f in files:
        defined = set(f.get("functions") or []) | set(f.get("classes") or []) | set(f.get("methods") or [])
        if defined & targets:
            directly_defining.add(f["path"])

    impacted_files: set[str] = set(directly_defining)
    for edge in edges:
        if edge.get("to_symbol") in targets:
            impacted_files.add(edge["from_file"])

    # Propagate through INCLUDES edges
    queue: deque[str] = deque(impacted_files)
    while queue:
        current = queue.popleft()
        for edge in edges:
            if edge.get("type") == "INCLUDES" and edge.get("to_file") == current:
                if edge["from_file"] not in impacted_files:
                    impacted_files.add(edge["from_file"])
                    queue.append(edge["from_file"])

    test_files = {f["path"] for f in files if f.get("is_test")}
    affected_tests = sorted(p for p in impacted_files if p in test_files)
    return {
        "target_symbols": sorted(targets),
        "defining_files": sorted(directly_defining),
        "impacted_files": sorted(impacted_files),
        "affected_tests": affected_tests,
    }


def retrieve_relevant_context(index: dict[str, Any], query: str, *, max_files: int = 8) -> dict[str, Any]:
    """Retrieve repository files and symbols matching a task description or symbol query."""
    tokens = {tok for tok in re.findall(r"[A-Za-z_]\w+", query.casefold()) if len(tok) >= 2}
    scored: list[tuple[int, dict[str, Any]]] = []
    for f in index.get("files", []):
        syms = [s.casefold() for s in (f.get("functions") or []) + (f.get("classes") or []) + (f.get("methods") or [])]
        path_tokens = set(re.findall(r"[A-Za-z_]\w+", f["path"].casefold()))
        score = sum(3 for sym in syms if sym in tokens) + sum(1 for pt in path_tokens if pt in tokens)
        if score > 0:
            scored.append((score, {
                "path": f["path"],
                "score": score,
                "functions": f.get("functions", []),
                "classes": f.get("classes", []),
                "includes": f.get("includes", []),
            }))
    scored.sort(key=lambda row: (-row[0], row[1]["path"]))
    return {"query": query, "matches": [row[1] for row in scored[:max_files]]}
