"""Command-line interface for VeriSpec server, hardware probe, indexing, verification, and benchmarks."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from dotenv import load_dotenv
import uvicorn

from .ast_lock import index_translation_unit
from .config import load_config
from .hardware import detect_hardware_capabilities
from .proofcraft import check_integer_property
from .repograph import index_repository
from .sandbox import verify_cpp
from .veribench import run_oracletrust_microbench


def _print_json(payload: Any) -> int:
    print(json.dumps(payload, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="verispec", description="VeriSpec offline code verification CLI")
    sub = parser.add_subparsers(dest="command")

    serve_cmd = sub.add_parser("serve", help="Run the local loopback FastAPI workspace server")
    serve_cmd.add_argument("--host", default=None)
    serve_cmd.add_argument("--port", type=int, default=None)

    sub.add_parser("hardware", help="Inspect CPU, RAM, GPU, acceleration backends, compilers, disk, and GGUF fit")
    sub.add_parser("config", help="Validate and print resolved YAML + environment configuration")

    ast_cmd = sub.add_parser("ast", help="Extract Clang C++17 AST symbols for a source file")
    ast_cmd.add_argument("path")

    repo_cmd = sub.add_parser("repograph", help="Index a local C++17 repository")
    repo_cmd.add_argument("path", nargs="?", default=".")

    verify_cmd = sub.add_parser("verify", help="Compile and run a C++17 file inside the Linux bubblewrap sandbox")
    verify_cmd.add_argument("path")
    verify_cmd.add_argument("--timeout", type=int, default=15)

    proof_cmd = sub.add_parser("proofcraft", help="Check a mathematical integer formula with Z3")
    proof_cmd.add_argument("--requirement", required=True)
    proof_cmd.add_argument("--property", required=True, dest="property_expression")
    proof_cmd.add_argument("--vars", required=True, help="Comma-separated variable names")
    proof_cmd.add_argument("--assumptions", default="", help="Semicolon-separated assumptions")
    proof_cmd.add_argument("--validated", action="store_true")

    sub.add_parser("bench-oracletrust", help="Run the OracleTrust evaluation microbenchmark")
    return parser


def main(argv: list[str] | None = None) -> int:
    load_dotenv(dotenv_path=Path.cwd() / ".env", override=False)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in (None, "serve"):
        cfg = load_config()
        host = getattr(args, "host", None) or cfg.app.host
        port = getattr(args, "port", None) or cfg.app.port
        uvicorn.run("verispec.api:app", host=host, port=port, reload=False)
        return 0
    if args.command == "hardware":
        return _print_json(detect_hardware_capabilities())
    if args.command == "config":
        return _print_json(load_config().model_dump())
    if args.command == "ast":
        result = index_translation_unit(Path(args.path))
        _print_json(result)
        return 0 if result.get("status") == "PASS" else 1
    if args.command == "repograph":
        return _print_json(index_repository(Path(args.path).resolve()))
    if args.command == "verify":
        source = Path(args.path).read_text(encoding="utf-8")
        result = verify_cpp(source, timeout_seconds=args.timeout)
        _print_json(result)
        return 0 if result.get("status") == "PASS" else 1
    if args.command == "proofcraft":
        vars_list = [item.strip() for item in args.vars.split(",") if item.strip()]
        assump = [item.strip() for item in args.assumptions.split(";") if item.strip()]
        result = check_integer_property(
            requirement=args.requirement,
            property_expression=args.property_expression,
            variable_names=vars_list,
            assumptions=assump,
            assumptions_validated=args.validated,
        )
        _print_json(result)
        return 0 if result.get("status") in {"VERIFIED_FOR_SPECIFIED_PROPERTY", "VERIFIED_FOR_PROPERTY"} else 1
    if args.command == "bench-oracletrust":
        return _print_json(run_oracletrust_microbench())
    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
