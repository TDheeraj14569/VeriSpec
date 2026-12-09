"""Static C++ syntax validation for the authored VeriBench candidate corpus."""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from .sandbox import find_cpp_compiler
from .veribench_tasks import TASKS, generate_argument_sets
from .testoracle import _literal


def build_corpus_syntax_translation_unit() -> tuple[str, int]:
    parts: list[str] = []
    function_count = 0
    for task in TASKS:
        function = task["specification"]["function_name"]
        for label, source in (("reference", task["corrected_source"]),
                              ("seeded_bug", task["known_buggy_source"])):
            candidate_alias = f"vs_candidate_def_{task['task_id'].replace('-', '_')}_{label}"
            reference_alias = f"vs_reference_def_{task['task_id'].replace('-', '_')}_{label}"
            candidate = re.sub(rf"\b{re.escape(function)}\s*\(", candidate_alias + "(", source, count=1)
            reference = re.sub(rf"\b{re.escape(function)}\s*\(", reference_alias + "(",
                               task["reference_source"], count=1)
            if candidate == source or reference == task["reference_source"]:
                raise ValueError(f"Corpus source for {task['task_id']} does not define {function}.")
            parts.extend([candidate, reference])
            function_count += 1
    return "\n".join(parts), function_count


def validate_corpus_cpp_syntax(*, compiler: str | None = None, timeout_seconds: int = 60) -> dict[str, Any]:
    load_dotenv(dotenv_path=Path.cwd() / ".env", override=False)
    selected_compiler = compiler or find_cpp_compiler()
    if not selected_compiler:
        return {"status": "BLOCKED", "reason": "No configured C++ compiler is available.",
                "translation_unit_count": 0, "variant_count": 0}
    source, variants = build_corpus_syntax_translation_unit()
    with tempfile.TemporaryDirectory(prefix="verispec-corpus-syntax-") as folder:
        path = Path(folder) / "veribench_corpus.cpp"
        path.write_text(source, encoding="utf-8")
        command = [selected_compiler, "-std=c++17", "-w", "-fsyntax-only", str(path)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True,
                                       timeout=timeout_seconds, check=False, shell=False)
        except subprocess.TimeoutExpired:
            return {"status": "TIMEOUT", "reason": "C++ syntax validation exceeded its bound.",
                    "compiler": selected_compiler, "command": command,
                    "translation_unit_count": 1, "variant_count": variants}
        except OSError as exc:
            return {"status": "BLOCKED", "reason": f"Compiler could not start ({type(exc).__name__}).",
                    "compiler": selected_compiler, "command": command,
                    "translation_unit_count": 1, "variant_count": variants}
    return {"status": "PASS" if completed.returncode == 0 else "FAILED",
            "reason": "Syntax-only C++17 compilation completed." if completed.returncode == 0 else "Compiler rejected the benchmark corpus.",
            "compiler": selected_compiler, "command": command, "return_code": completed.returncode,
            "stdout": completed.stdout[-8000:], "stderr": completed.stderr[-8000:],
            "translation_unit_count": 1, "task_count": len(TASKS), "variant_count": variants,
            "execution_performed": False}


def build_trusted_behavior_translation_unit() -> str:
    parts = ["#include <iostream>"]
    for task in TASKS:
        function = task["specification"]["function_name"]
        reference_name = "verispec_reference_" + task["task_id"].replace("-", "_").lower()
        reference = re.sub(rf"\b{re.escape(function)}\s*\(", reference_name + "(",
                           task["corrected_source"], count=1)
        buggy_name = "verispec_buggy_" + task["task_id"].replace("-", "_").lower()
        buggy = re.sub(rf"\b{re.escape(function)}\s*\(", buggy_name + "(",
                       task["known_buggy_source"], count=1)
        parts.extend([reference, buggy])
    lines = ["int main(){"]
    for ordinal, task in enumerate(TASKS, start=1):
        ref = "verispec_reference_" + task["task_id"].replace("-", "_").lower()
        bug = "verispec_buggy_" + task["task_id"].replace("-", "_").lower()
        param_types = task["specification"]["parameter_types"]
        for case in task["visible_examples"] + task["hidden_cases"]:
            args = ",".join(_literal(value, kind) for value, kind in zip(case["arguments"], param_types))
            expected = _literal(case["expected"], task["specification"]["return_type"])
            lines.append(f"if(!({ref}({args})=={expected})){{std::cerr<<\"{task['task_id']}_REFERENCE_EXPECTATION_FAILED\";return {ordinal};}}")
        lines.append(f"bool detected_{ordinal}=false;")
        for case in task["visible_examples"] + task["hidden_cases"]:
            args = ",".join(_literal(value, kind) for value, kind in zip(case["arguments"], param_types))
            expected = _literal(case["expected"], task["specification"]["return_type"])
            lines.append(f"if(!({bug}({args})=={expected}))detected_{ordinal}=true;")
        for arguments in generate_argument_sets(task):
            args = ",".join(_literal(value, kind) for value, kind in zip(arguments, param_types))
            lines.append(f"if(!({bug}({args})=={ref}({args})))detected_{ordinal}=true;")
        lines.append(f"if(!detected_{ordinal}){{std::cerr<<\"{task['task_id']}_SEEDED_FAULT_SURVIVED\";return {100+ordinal};}}")
    lines.extend([f"std::cout<<\"{len(TASKS)} references passed; {len(TASKS)} seeded faults detected\\n\";", "return 0;", "}"])
    return "\n".join(parts + lines)


def validate_corpus_trusted_behavior(*, compiler: str | None = None,
                                     compile_timeout_seconds: int = 60,
                                     run_timeout_seconds: int = 5) -> dict[str, Any]:
    """Run only built-in, first-party reference and seeded-bug snippets for corpus QA.

    This deliberately does not accept source from a user, API request, or model.
    Candidate code remains behind the Linux bubblewrap execution path.
    """
    load_dotenv(dotenv_path=Path.cwd() / ".env", override=False)
    selected_compiler = compiler or find_cpp_compiler()
    if not selected_compiler:
        return {"status": "BLOCKED", "reason": "No configured C++ compiler is available.",
                "task_count": len(TASKS), "executed_untrusted_code": False}
    source = build_trusted_behavior_translation_unit()
    with tempfile.TemporaryDirectory(prefix="verispec-trusted-corpus-") as folder:
        source_path = Path(folder) / "trusted_corpus.cpp"
        executable = Path(folder) / ("trusted_corpus.exe" if os.name == "nt" else "trusted_corpus")
        source_path.write_text(source, encoding="utf-8")
        compile_command = [selected_compiler, "-std=c++17", "-O0", str(source_path), "-o", str(executable)]
        try:
            compiled = subprocess.run(compile_command, capture_output=True, text=True,
                                      timeout=compile_timeout_seconds, check=False, shell=False)
        except subprocess.TimeoutExpired:
            return {"status": "TIMEOUT", "reason": "Trusted corpus compilation exceeded its bound.",
                    "task_count": len(TASKS), "executed_untrusted_code": False}
        except OSError as exc:
            return {"status": "BLOCKED", "reason": f"Compiler could not start ({type(exc).__name__}).",
                    "task_count": len(TASKS), "executed_untrusted_code": False}
        if compiled.returncode != 0:
            return {"status": "FAILED", "reason": "C++ compiler rejected the first-party corpus harness.",
                    "compiler": selected_compiler, "return_code": compiled.returncode,
                    "stderr": compiled.stderr[-8000:], "task_count": len(TASKS),
                    "executed_untrusted_code": False}
        child_env = os.environ.copy()
        compiler_directory = str(Path(selected_compiler).resolve().parent)
        child_env["PATH"] = compiler_directory + os.pathsep + child_env.get("PATH", "")
        try:
            executed = subprocess.run([str(executable)], capture_output=True, text=True,
                                      timeout=run_timeout_seconds, check=False, shell=False,
                                      env=child_env)
        except subprocess.TimeoutExpired:
            return {"status": "TIMEOUT", "reason": "Trusted deterministic corpus checks exceeded their bound.",
                    "compiler": selected_compiler, "task_count": len(TASKS),
                    "executed_untrusted_code": False}
        except OSError as exc:
            return {"status": "BLOCKED", "reason": f"Trusted corpus executable could not start ({type(exc).__name__}).",
                    "compiler": selected_compiler, "task_count": len(TASKS),
                    "executed_untrusted_code": False}
    return {"status": "PASS" if executed.returncode == 0 else "FAILED",
            "reason": "Trusted reference outputs matched authored expectations and every seeded fault was detected." if executed.returncode == 0 else "A reference or seeded-fault check failed.",
            "compiler": selected_compiler, "compile_return_code": compiled.returncode,
            "run_return_code": executed.returncode, "stdout": executed.stdout[-8000:],
            "stderr": executed.stderr[-8000:], "task_count": len(TASKS),
            "references_passed": len(TASKS) if executed.returncode == 0 else None,
            "seeded_faults_detected": len(TASKS) if executed.returncode == 0 else None,
            "executed_untrusted_code": False,
            "scope_note": "This is a native developer smoke check of fixed first-party benchmark code only; it is not a sandbox test and never accepts model/user source."}


def main() -> int:
    syntax = validate_corpus_cpp_syntax()
    behavior = validate_corpus_trusted_behavior()
    print(json.dumps({"syntax": syntax, "trusted_behavior": behavior}, indent=2))
    return 0 if syntax["status"] == behavior["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
