from __future__ import annotations

import os
import platform
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from verispec.database import Database
from verispec.oracletrust import EvidenceClass, FaultClass, classify_evidence, classify_fault_contamination
from verispec.repograph import index_repository
from verispec.sandbox import _is_bubblewrap_error, _sanitizer_initialization_failed, verify_cpp
from verispec.schemas import EvidenceCreate, EvidenceType, RelationType, SpecCreate
from verispec.specification import build_spec, infer_ambiguities
from verispec.strataroute import plan_verification
from verispec.veribench import run_oracletrust_microbench


class SpecificationTests(unittest.TestCase):
    def test_hash_is_stable_and_ambiguity_is_visible(self):
        payload = SpecCreate(title="Ring buffer", description="Handle duplicate values and empty input", output_contract="Preserve FIFO order")
        first, _ = build_spec(payload)
        second, _ = build_spec(payload)
        self.assertEqual(first.content_hash, second.content_hash)
        self.assertTrue(any("empty input" in item for item in first.ambiguity_items))
        self.assertTrue(any("duplicate" in item for item in first.ambiguity_items))

    def test_missing_contract_is_reported(self):
        spec, issues = build_spec(SpecCreate(title="x", description="do x"))
        self.assertTrue(issues)
        self.assertEqual(spec.origin, "user")

    def test_ambiguity_scanner_is_bounded_to_listed_cases(self):
        self.assertEqual(infer_ambiguities("Compute a checksum"), [])

    def test_nonnegative_language_does_not_create_negative_input_ambiguity(self):
        self.assertEqual(infer_ambiguities("Return the factorial of a non-negative integer."), [])
        self.assertEqual(infer_ambiguities("Round the quotient towards negative infinity."), [])
        self.assertEqual(infer_ambiguities("Negative inputs may be supplied."), [
            "Specify whether negative values are valid and how they are handled.",
        ])


class OracleTrustTests(unittest.TestCase):
    def test_confirmed_requires_independent_contract(self):
        args = {"buggy_compile": True, "corrected_compile": True, "test_on_buggy": "PASS", "test_on_corrected": "FAIL", "exercises_relevant_behavior": True}
        result = classify_fault_contamination(**args, independent_contract=False)
        self.assertEqual(result.classification, FaultClass.SUSPECTED_FAULT_ENFORCING)
        result = classify_fault_contamination(**args, independent_contract=True)
        self.assertEqual(result.classification, FaultClass.CONFIRMED_FAULT_ENFORCING)

    def test_evidence_needs_validated_explicit_edge(self):
        node = EvidenceCreate(node_type=EvidenceType.TEST_ASSERTION, content="result is 4", source="test.cpp", origin="test")
        edge = SimpleNamespace(relationship_type=RelationType.SUPPORTS, validation_state="UNVERIFIED", direction="incoming")
        self.assertEqual(classify_evidence(node, [edge]), EvidenceClass.UNVERIFIED)
        validated = SimpleNamespace(relationship_type=RelationType.SUPPORTS, validation_state="VALIDATED", direction="incoming")
        node = node.model_copy(update={"validation_state": "VALIDATED"})
        self.assertEqual(classify_evidence(node, [validated]), EvidenceClass.SUPPORTED)

    def test_decision_table_microbench_runs(self):
        result = run_oracletrust_microbench()
        self.assertEqual(result["sample_count"], 7)
        self.assertEqual(result["passed"], 7)
        self.assertEqual(result["failed"], 0)


class PlannerAndStorageTests(unittest.TestCase):
    def test_planner_keeps_baseline_and_respects_budget(self):
        result = plan_verification(source="int main(){ return 0; }", specification_complete=True,
                                   time_budget_seconds=45, available_tools={"compile", "static", "unit", "boundary", "fuzz"})
        self.assertEqual([action["name"] for action in result["actions"]], ["compile", "static", "unit", "boundary"])
        self.assertLessEqual(result["estimated_selected_seconds"], 45)
        self.assertFalse(result["complete"])

    def test_database_foreign_keys_and_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "state.sqlite3")
            db.initialize()
            with db.connect() as connection:
                self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT version FROM schema_meta").fetchone()[0], 6)
                self.assertIn("artifact_replays", {row["name"] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")})
                with self.assertRaises(sqlite3.IntegrityError):
                    connection.execute("INSERT INTO evidence_relationships (id,source_node,target_node,relationship_type,justification,validation_state,created_at) VALUES ('x','missing','also-missing','SUPPORTS','why','UNVERIFIED','now')")

    def test_database_upgrades_v1_relationship_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "old.sqlite3"
            connection = sqlite3.connect(path)
            try:
                connection.executescript("CREATE TABLE schema_meta(version INTEGER NOT NULL); INSERT INTO schema_meta VALUES(1); CREATE TABLE evidence_relationships(id TEXT PRIMARY KEY, source_node TEXT NOT NULL, target_node TEXT NOT NULL, relationship_type TEXT NOT NULL, justification TEXT NOT NULL, evidence_reference TEXT, validation_state TEXT NOT NULL, created_at TEXT NOT NULL);")
            finally:
                connection.close()
            db = Database(path)
            db.initialize()
            with db.connect() as connection:
                self.assertEqual(connection.execute("SELECT version FROM schema_meta").fetchone()[0], 6)
                columns = {row["name"] for row in connection.execute("PRAGMA table_info(evidence_relationships)")}
                self.assertTrue({"reviewer", "review_note", "reviewed_at"}.issubset(columns))
                job_columns = {row["name"] for row in connection.execute("PRAGMA table_info(jobs)")}
                self.assertIn("progress_json", job_columns)
                replay_columns = {row["name"] for row in connection.execute("PRAGMA table_info(artifact_replays)")}
                self.assertTrue({"job_id", "receipt_id", "artifact_sha256", "result_json"}.issubset(replay_columns))

    def test_repo_index_identifies_reduced_mode_honestly(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "main.cpp").write_text("#include <vector>\nint run(){return 1;}\nint main(){return run();}\n")
            with mock.patch("verispec.repograph.find_clangxx", return_value=None), \
                 mock.patch.dict(os.environ, {"VERISPEC_NATIVE_INDEXER": str(root / "missing-indexer")}):
                result = index_repository(root)
            self.assertEqual(result["mode"], "reduced_lexical")
            self.assertFalse(result["semantic_ast"])
            self.assertEqual(result["file_count"], 1)

    def test_repo_index_integrates_native_lexical_fallback_when_built(self):
        env_bin = os.getenv("VERISPEC_NATIVE_INDEXER", "").strip()
        if env_bin:
            binary = Path(env_bin)
        elif platform.system() == "Windows":
            binary = Path(__file__).parents[1] / "build-mingw" / "native" / "indexer" / "verispec-indexer.exe"
            if not binary.is_file():
                alt = Path(__file__).parents[1] / "build-win" / "native" / "indexer" / "Release" / "verispec-indexer.exe"
                if alt.is_file():
                    binary = alt
        else:
            binary = Path(__file__).parents[1] / "build" / "linux" / "native" / "indexer" / "verispec-indexer"
        if not binary.is_file():
            if os.getenv("VERISPEC_REQUIRE_NATIVE_TESTS", "").strip().lower() in {"1", "true", "yes"}:
                self.fail(f"Expected built native indexer at {binary} when VERISPEC_REQUIRE_NATIVE_TESTS=1.")
            self.skipTest(f"native indexer has not been built at {binary}")
        src_main = Path(__file__).parents[1] / "native" / "indexer" / "main.cpp"
        if src_main.is_file() and binary.stat().st_mtime < src_main.stat().st_mtime:
            self.skipTest(f"native indexer at {binary} is older than {src_main}; rebuild native targets.")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sample.cpp").write_text("int twice(int n) { return n * 2; }\n")
            previous = os.environ.get("VERISPEC_NATIVE_INDEXER")
            os.environ["VERISPEC_NATIVE_INDEXER"] = str(binary)
            try:
                with mock.patch("verispec.repograph.find_clangxx", return_value=None):
                    result = index_repository(root)
            finally:
                if previous is None:
                    os.environ.pop("VERISPEC_NATIVE_INDEXER", None)
                else:
                    os.environ["VERISPEC_NATIVE_INDEXER"] = previous
            self.assertEqual(result["mode"], "reduced_lexical_native")
            self.assertFalse(result["semantic_ast"])
            self.assertIn("twice", result["files"][0]["functions"])

    def test_clang_ast_lock_extracts_semantic_symbols_when_configured(self):
        if os.name == "posix" and getattr(os, "geteuid", lambda: 1)() == 0:
            self.skipTest("Bubblewrap AST confinement cannot start as POSIX root (uid 0)")
        from verispec.ast_lock import find_clangxx, index_translation_unit
        compiler = find_clangxx()
        if not compiler:
            self.skipTest("Clang frontend is not present")
        with mock.patch.dict(os.environ, {"VERISPEC_CLANGXX": compiler}):
            result = index_translation_unit(Path(__file__).parent / "fixtures" / "native_sample.cpp")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["semantic_ast"])
        self.assertIn("twice", {item["name"] for item in result["functions"]})
        self.assertTrue(any(call["name"] == "twice" and call["known_local_symbol"] for call in result["calls"]))


class SandboxTests(unittest.TestCase):
    def test_bubblewrap_startup_failure_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            error_file = Path(directory) / "stderr.log"
            error_file.write_text("bwrap: Creating new namespace: Operation not permitted\n")
            self.assertTrue(_is_bubblewrap_error(error_file))
            error_file.write_text("main.cpp:1: error: expected expression\n")
            self.assertFalse(_is_bubblewrap_error(error_file))

    def test_sanitizer_initialization_failure_is_not_a_code_finding(self):
        self.assertTrue(_sanitizer_initialization_failed(
            "ERROR: AddressSanitizer failed to allocate shadow memory"))
        self.assertTrue(_sanitizer_initialization_failed(
            "FATAL: ThreadSanitizer: unexpected memory mapping"))
        self.assertFalse(_sanitizer_initialization_failed(
            "ERROR: AddressSanitizer: heap-buffer-overflow"))

    def test_unsafe_or_unsupported_environment_fails_closed(self):
        result = verify_cpp("int main(){return 0;}")
        if platform.system() != "Linux":
            self.assertEqual(result["status"], "BLOCKED")
        else:
            self.assertIn(result["status"], {"BLOCKED", "PASS"})

    def test_configured_missing_compiler_is_reported_clearly(self):
        with mock.patch.dict(os.environ, {"VERISPEC_CPP_COMPILER": "Z:/missing/verispec-cxx.exe"}):
            result = verify_cpp("int main(){return 0;}")
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn("VERISPEC_CPP_COMPILER", result["reason"])

    @unittest.skipUnless(Path(r"C:\mingw64\bin\g++.exe").is_file(), "host MinGW compiler not present")
    def test_configured_compiler_is_found_even_when_outside_path(self):
        compiler_path = r"C:\mingw64\bin\g++.exe"
        with mock.patch.dict(os.environ, {"VERISPEC_CPP_COMPILER": compiler_path}):
            from verispec.sandbox import find_cpp_compiler
            self.assertEqual(find_cpp_compiler(), str(Path(compiler_path).resolve()))


if __name__ == "__main__":
    unittest.main()
