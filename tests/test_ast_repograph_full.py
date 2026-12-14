"""Unit and integration tests for AST-Lock semantic validation and RepoGraph indexing."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from verispec.ast_lock import (
    find_clangxx,
    index_translation_unit,
    validate_generated_against_index,
)
from verispec.repograph import (
    analyze_impact,
    detect_changed_symbols,
    index_repository,
    retrieve_relevant_context,
)


class AstLockSemanticTests(unittest.TestCase):
    def setUp(self) -> None:
        if not find_clangxx():
            self.skipTest("clang++ is not available in PATH or VERISPEC_CLANGXX")

    def test_extracts_namespaces_records_methods_fields_and_references(self):
        source = """
#include <vector>
namespace mathx {
struct Accumulator {
    int total = 0;
    void add(int v) { total += v; }
};
int sum_pair(int a, int b) {
    Accumulator acc;
    acc.add(a);
    return acc.total + b;
}
}
"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            path = Path(tmp) / "sample.cpp"
            path.write_text(source, encoding="utf-8")
            ast = index_translation_unit(path)
        self.assertEqual(ast["status"], "PASS")
        self.assertTrue(ast["semantic_ast"])
        self.assertIn("mathx", [ns["name"] for ns in ast["namespaces"]])
        self.assertIn("Accumulator", [r["name"] for r in ast["records"]])
        self.assertIn("total", [f["name"] for f in ast["records"][0]["fields"]])
        self.assertIn("add", [m["name"] for m in ast["methods"]])
        self.assertIn("sum_pair", [f["name"] for f in ast["functions"]])
        self.assertTrue(any(r["name"] == "add" for r in ast["references"]))

    def test_validate_generated_detects_signature_mismatch_and_unknown_symbols(self):
        spec = {"function_name": "clamp_val", "parameter_types": ["int", "int", "int"], "return_type": "int"}
        good_code = "int clamp_val(int x, int lo, int hi) { return x < lo ? lo : (x > hi ? hi : x); }"
        good_res = validate_generated_against_index(good_code, specification=spec)
        self.assertEqual(good_res["status"], "PASS")
        self.assertEqual(good_res["signature_mismatches"], [])

        wrong_sig = "double clamp_val(int x, int lo) { return static_cast<double>(x + lo); }"
        bad_res = validate_generated_against_index(wrong_sig, specification=spec)
        self.assertEqual(bad_res["status"], "SIGNATURE_MISMATCH")
        self.assertTrue(bad_res["signature_mismatches"])

        unknown_sym_code = """
int helper(int v);
int clamp_val(int x, int lo, int hi) { return missing_api(x) + lo + hi; }
"""
        bad_compile = validate_generated_against_index(unknown_sym_code, specification=spec)
        self.assertEqual(bad_compile["status"], "PARSE_FAILED")
        self.assertIn("missing_api", bad_compile["diagnostics"])

        malformed = "int broken( { return ;;;"
        malformed_res = validate_generated_against_index(malformed, specification=spec)
        self.assertEqual(malformed_res["status"], "PARSE_FAILED")


class RepoGraphTests(unittest.TestCase):
    def test_incremental_indexing_impact_analysis_and_context_retrieval(self):
        tmp = Path(tempfile.mkdtemp(prefix="verispec-repograph-"))
        try:
            (tmp / "math_ops.hpp").write_text("int add_safe(int a, int b);\n", encoding="utf-8")
            (tmp / "math_ops.cpp").write_text(
                '#include "math_ops.hpp"\nint add_safe(int a, int b) { return a + b; }\n',
                encoding="utf-8",
            )
            (tmp / "engine.cpp").write_text(
                '#include "math_ops.hpp"\nint compute_total(int x) { return add_safe(x, 1); }\n',
                encoding="utf-8",
            )
            (tmp / "tests").mkdir()
            (tmp / "tests" / "test_math.cpp").write_text(
                '#include "../math_ops.hpp"\nint run_test() { return compute_total(5) == 6 ? 0 : 1; }\n',
                encoding="utf-8",
            )
            (tmp / "broken.cpp").write_text("int oops( { return ;", encoding="utf-8")

            first = index_repository(tmp, max_ast_files=20, ast_time_budget_seconds=15)
            self.assertEqual(first["file_count"], 5)
            self.assertTrue(first["limitations"])

            # Incremental second pass without changes should hit cache for all 5 files
            second = index_repository(tmp, max_ast_files=20, ast_time_budget_seconds=15, previous_index=first)
            self.assertEqual(second["incremental_cache_hits"], 5)

            # Modify math_ops.cpp -> detect_changed_symbols should detect add_safe
            (tmp / "math_ops.cpp").write_text(
                '#include "math_ops.hpp"\nint add_safe(int a, int b) { return (a + b) * 1; }\n',
                encoding="utf-8",
            )
            third = index_repository(tmp, max_ast_files=20, ast_time_budget_seconds=15, previous_index=second)
            diff = detect_changed_symbols(second, third)
            self.assertEqual(diff["modified_files"], ["math_ops.cpp"])
            self.assertIn("add_safe", diff["changed_symbols"])

            impact = analyze_impact(third, ["compute_total", "add_safe"])
            self.assertIn("tests/test_math.cpp", impact["affected_tests"])
            self.assertIn("engine.cpp", impact["impacted_files"])

            context = retrieve_relevant_context(third, "need compute_total and add_safe")
            matched_paths = [m["path"] for m in context["matches"]]
            self.assertIn("engine.cpp", matched_paths)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_parent_relative_include_resolution_with_duplicate_basenames(self):
        tmp = Path(tempfile.mkdtemp(prefix="verispec-repograph-inc-"))
        try:
            (tmp / "include" / "util").mkdir(parents=True)
            (tmp / "src" / "sub" / "deep").mkdir(parents=True)
            (tmp / "include" / "util" / "helper.hpp").write_text("int util_v();\n", encoding="utf-8")
            (tmp / "src" / "common.hpp").write_text("int root_common();\n", encoding="utf-8")
            (tmp / "src" / "sub" / "common.hpp").write_text("int sub_common();\n", encoding="utf-8")
            (tmp / "src" / "sub" / "impl.cpp").write_text(
                '#include "../common.hpp"\nint use_parent() { return root_common(); }\n',
                encoding="utf-8",
            )
            (tmp / "src" / "sub" / "deep" / "leaf.cpp").write_text(
                '#include "../../common.hpp"\n#include "util/helper.hpp"\nint leaf() { return root_common(); }\n',
                encoding="utf-8",
            )
            (tmp / "compile_commands.json").write_text(
                json.dumps([
                    {
                        "directory": str(tmp),
                        "file": str(tmp / "src" / "sub" / "deep" / "leaf.cpp"),
                        "arguments": ["clang++", "-std=c++17", f"-I{tmp / 'include'}", "-c", "src/sub/deep/leaf.cpp"],
                    }
                ]),
                encoding="utf-8",
            )
            idx = index_repository(tmp, max_ast_files=20, ast_time_budget_seconds=15)
            edges = {
                (e["from_file"], e["to_file"])
                for e in idx.get("edges", [])
                if e.get("type") == "INCLUDES"
            }
            self.assertIn(("src/sub/impl.cpp", "src/common.hpp"), edges)
            self.assertNotIn(("src/sub/impl.cpp", "src/sub/common.hpp"), edges)
            self.assertIn(("src/sub/deep/leaf.cpp", "src/common.hpp"), edges)
            self.assertIn(("src/sub/deep/leaf.cpp", "include/util/helper.hpp"), edges)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
