"""Create a reproducible, hash-verified VeriSpec release archive excluding binaries, venvs, and weights."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT_ZIP = ROOT / "VeriSpec-complete-verifiable.zip"

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "build",
    "build-mingw",
    "build-win",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".cache",
    ".hypothesis",
    "data",
    "models",
    "dist",
    "artifacts",
    "verispec.egg-info",
}
EXCLUDED_FILES = {
    ".env",
    "FILE_MANIFEST.json",
    "VeriSpec-complete-verifiable.zip",
    "VeriSpec-complete-verifiable(2).zip",
    "tsconfig.tsbuildinfo",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def should_include(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(p in EXCLUDED_DIRS or p.endswith(".egg-info") for p in parts):
        if rel_posix.startswith("artifacts/veribench/") and parts[-1].endswith((".json", ".csv", ".svg", ".md")):
            return True
        return False
    name = parts[-1]
    if name in EXCLUDED_FILES or name.endswith((".pyc", ".sqlite3", ".gguf", ".zip")):
        return False
    return True


def classify(rel_posix: str) -> str:
    top = rel_posix.split("/", 1)[0]
    return {
        "src": "python_engine",
        "native": "native_cpp17",
        "tests": "test_suite",
        "frontend": "frontend_workspace",
        "scripts": "automation_scripts",
        "docs": "documentation",
        "audit": "audit_evidence",
        "benchmarks": "benchmarks_and_results",
        "artifacts": "veribench_artifacts",
        "config": "runtime_config",
        "licenses": "third_party_licenses",
        ".github": "ci_workflows",
    }.get(top, "root_project_metadata")


def main() -> int:
    git_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    pass1 = json.loads((ROOT / "audit" / "pass_1_functional.json").read_text(encoding="utf-8"))
    meta = pass1.get("metadata", {})

    files_to_pack: list[tuple[str, Path]] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if should_include(rel):
            files_to_pack.append((rel, path))

    manifest_entries: list[dict[str, object]] = []
    total_bytes = 0
    for rel, path in files_to_pack:
        raw = path.read_bytes()
        total_bytes += len(raw)
        manifest_entries.append({
            "path": rel,
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "category": classify(rel),
        })

    manifest = {
        "project": "VeriSpec",
        "version": "v0.1.0",
        "git_commit": git_head,
        "audited_source_commit": meta.get("git_commit"),
        "archive_root": "VeriSpec",
        "verified_source_hash": {
            "algorithm": "SHA-256",
            "value": meta.get("source_hash"),
            "file_count": meta.get("file_count_hashed"),
        },
        "omitted_large_or_local_paths": [
            "models/*.gguf (~4.68 GB quantized local LLM weights; Apache-2.0 Qwen2.5-Coder-7B-Instruct)",
            "artifacts/release/verispec-offline-linux-v1* (local Linux deploy tarball)",
            ".venv/, frontend/node_modules/, build/, build-mingw/, build-win/, data/, .env, caches",
        ],
        "file_count_excluding_manifest": len(manifest_entries),
        "total_uncompressed_bytes_excluding_manifest": total_bytes,
        "files": manifest_entries,
    }
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")

    with zipfile.ZipFile(OUTPUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr("VeriSpec/FILE_MANIFEST.json", manifest_bytes)
        for rel, path in files_to_pack:
            zf.write(path, arcname=f"VeriSpec/{rel}")

    with zipfile.ZipFile(OUTPUT_ZIP, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            print(f"ZIP CRC error on {bad}", file=sys.stderr)
            return 1
    print(f"Built {OUTPUT_ZIP.name}: {len(manifest_entries)} files ({total_bytes} bytes raw), commit={git_head}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
