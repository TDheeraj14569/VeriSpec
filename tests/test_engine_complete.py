"""Comprehensive unit tests covering config, GGUF metadata, hardware, CLI, specs, mutations, ProofCraft, StrataRoute, repair, and receipts."""
from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from verispec.cli import main as cli_main
from verispec.config import load_config
from verispec.gguf_meta import inspect_gguf_file
from verispec.hardware import detect_hardware_capabilities
from verispec.proofcraft import check_integer_property
from verispec.receipt import build_proof_receipt
from verispec.repair import bounded_repair, validate_patch_structure
from verispec.schemas import SpecCreate
from verispec.specification import build_spec, classify_requirement_provenance, detect_spec_contradictions
from verispec.strataroute import compare_planner_strategies, escalate_on_failure
from verispec.testoracle import generate_mutations, generate_standard_boundary_inputs


class ConfigGgufHardwareCliTests(unittest.TestCase):
    def test_yaml_config_loads_and_validates(self):
        cfg = load_config()
        self.assertEqual(cfg.model.runtime, "llama.cpp")
        self.assertFalse(cfg.model.speculative_decoding.enabled)
        self.assertTrue(cfg.sandbox.require_bubblewrap)
        self.assertEqual(cfg.verification.max_repair_attempts, 3)

    def test_gguf_parser_validates_synthetic_and_rejects_bad_magic(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "not_gguf.bin"
            bad.write_bytes(b"NOPE0123456789")
            bad_res = inspect_gguf_file(bad)
            self.assertFalse(bad_res["compatible"])

            good = Path(tmp) / "tiny.gguf"
            # Construct minimal valid GGUF v3 with 1 KV entry + 1 F32 scalar tensor + 32-byte aligned 4-byte payload
            key = b"general.architecture"
            val = b"qwen2"
            tname = b"w.weight"
            header_and_kv = (
                b"GGUF"
                + struct.pack("<IQQ", 3, 1, 1)
                + struct.pack("<Q", len(key)) + key
                + struct.pack("<I", 8)
                + struct.pack("<Q", len(val)) + val
                + struct.pack("<Q", len(tname)) + tname
                + struct.pack("<IQ", 1, 1)
                + struct.pack("<IQ", 0, 0)
            )
            pad_len = (-len(header_and_kv)) % 32
            good.write_bytes(header_and_kv + (b"\x00" * pad_len) + struct.pack("<f", 1.0))
            good_res = inspect_gguf_file(good)
            self.assertTrue(good_res["compatible"])
            self.assertTrue(good_res["tensor_table_valid"])
            self.assertEqual(good_res["architecture"], "qwen2")

    def test_hardware_detection_and_cli_subcommands(self):
        hw = detect_hardware_capabilities()
        self.assertIn("cpu", hw)
        self.assertIn("memory", hw)
        self.assertIn("capabilities", hw)
        self.assertEqual(cli_main(["config"]), 0)
        self.assertEqual(cli_main(["hardware"]), 0)
        self.assertEqual(cli_main([
            "proofcraft",
            "--requirement", "Bounded successor",
            "--property", "x + 1 > x",
            "--vars", "x",
        ]), 0)


class SpecMutationProofCraftTests(unittest.TestCase):
    def test_spec_contradiction_detection_and_provenance_classification(self):
        contradictory = SpecCreate(
            title="check_vec",
            description="Check vector items; values in [10, 5] and case-sensitive and case-insensitive. Never throws.",
            function_name="check_vec",
            interface="int check_vec(int a)",
            parameter_types=["int", "int"],
            return_type="int",
            error_conditions=["Throws std::invalid_argument on error."],
        )
        contradictions = detect_spec_contradictions(contradictory)
        self.assertGreaterEqual(len(contradictions), 3)

        spec, _ = build_spec(SpecCreate(
            title="sum_pos",
            description="Sum non-negative ints",
            function_name="sum_pos",
            interface="int sum_pos(int a)",
            parameter_types=["int"],
            return_type="int",
            origin="model",
            output_contract="returns a",
            model_assumptions=["Assume a >= 0"],
            user_confirmed_decisions=["Confirm empty returns 0"],
            source_references=["ev-1", "ev-fabricated"],
        ))
        prov = classify_requirement_provenance(
            spec,
            available_evidence=[
                {
                    "node_id": "ev-doc",
                    "node_type": "DOCUMENTATION",
                    "validation_state": "VALIDATED",
                    "specification_id": spec.specification_id,
                    "function_name": "sum_pos",
                },
                {
                    "node_id": "ev-1",
                    "node_type": "CONTRACT",
                    "validation_state": "VALIDATED",
                    "specification_id": spec.specification_id,
                    "function_name": "sum_pos",
                },
            ],
            relationships=[
                {
                    "relationship_id": "r-ev-1",
                    "source_node": "ev-doc",
                    "target_node": "ev-1",
                    "relationship_type": "SUPPORTS",
                    "validation_state": "VALIDATED",
                }
            ],
        )
        self.assertEqual(prov["explicit_user_requirements"], ['Confirm empty returns 0'])
        self.assertEqual(prov["evidence_supported_requirements"], ["ev-1"])
        self.assertEqual(prov["rejected_source_references"], ["ev-fabricated"])
        self.assertIn("returns a", prov["model_inferred_assumptions"])
        self.assertEqual(prov["model_inferred_assumptions"], ["Assume a >= 0", "returns a"])

    def test_mutation_all_six_operators_and_boundary_inputs(self):
        src = """
int compute(int x, bool flag) {
    int acc = x + 1;
    acc = x;
    if (acc >= 0 && flag) {
        return acc;
    }
    return 0;
}
"""
        muts = generate_mutations(src, limit=50)
        categories = {m.operator for m in muts}
        self.assertTrue({"relational", "arithmetic", "boolean", "boundary", "return_value", "statement_deletion"} <= categories)

        boundaries = generate_standard_boundary_inputs({
            "function_name": "mix",
            "parameter_types": ["const std::vector<int>&", "std::string", "bool"],
            "return_type": "int",
        })
        self.assertTrue(any(row[0] == [] and row[1] == "" for row in boundaries))

    def test_proofcraft_array_bounds_check_and_counterexample(self):
        safe = check_integer_property(
            requirement="In-bounds element access",
            property_expression="idx >= 0 and idx < n",
            variable_names=["idx", "n"],
            assumptions=["idx == 0", "n >= 1"],
            assumptions_validated=True,
            array_bounds={"arr": {"index": "idx", "length": "n"}},
        )
        self.assertEqual(safe["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")
        self.assertEqual(safe["intermediate_representation"]["kind"], "RestrictedIntegerAndBoundsIR-v1")
        self.assertIn("smt2", safe["intermediate_representation"])

        oob = check_integer_property(
            requirement="Unchecked index",
            property_expression="n >= 1",
            variable_names=["idx", "n"],
            assumptions=["idx == n", "n >= 1"],
            assumptions_validated=True,
            array_bounds={"arr": {"index": "idx", "length": "n"}},
        )
        self.assertEqual(oob["status"], "COUNTEREXAMPLE_FOUND")


class StrataRouteRepairReceiptTests(unittest.TestCase):
    def test_strataroute_escalation_and_four_strategy_comparison(self):
        esc_no_min = escalate_on_failure(
            "RUN_FAILED",
            remaining_budget_seconds=100,
            already_executed={"compile", "static"},
            available_tools={"static", "ubsan", "asan"},
        )
        self.assertEqual(esc_no_min, ["ubsan", "asan"])
        esc = escalate_on_failure(
            "RUN_FAILED",
            remaining_budget_seconds=100,
            already_executed={"compile", "static"},
            available_tools={"static", "ubsan", "asan", "minimizer"},
        )
        self.assertEqual(esc, ["ubsan", "asan", "minimizer"])
        cmp_report = compare_planner_strategies(budget_seconds=120.0, seed=7)
        self.assertEqual(cmp_report["case_count"], 6)
        strategies = {row["strategy"]: row for row in cmp_report["strategies"]}
        self.assertGreaterEqual(
            strategies["strataroute_adaptive"]["defects_detected"],
            strategies["fixed"]["defects_detected"],
        )

    def test_repair_rejects_unsafe_ops_and_regression_breaking_patches(self):
        unsafe_ok, _, unsafe_err = validate_patch_structure(
            "int f(int x){ return system(\"ls\"); }",
            "int f(int x){ return x; }",
            specification={"function_name": "f"},
        )
        self.assertFalse(unsafe_ok)
        self.assertIn("system()", unsafe_err)

        missing_sym_ok, _, sym_err = validate_patch_structure(
            "int renamed(int x){ return x; }",
            "int f(int x){ return x; }",
            specification={"function_name": "f"},
        )
        self.assertFalse(missing_sym_ok)
        self.assertIn("removed", sym_err)

        # Patch fixes case c2 but breaks already-passing c1 -> must be rejected for regression!
        call_count = {"n": 0}
        def test_candidate(src: str):
            call_count["n"] += 1
            if "fixed" in src:
                return {"status": "FAILED", "case_results": [{"case_id": "c1", "status": "FAIL"}, {"case_id": "c2", "status": "PASS"}]}
            return {"status": "FAILED", "case_results": [{"case_id": "c1", "status": "PASS"}, {"case_id": "c2", "status": "FAIL"}]}

        res = bounded_repair(
            specification={"function_name": "f", "content_hash": "b" * 64},
            source="int f(int x){ return x; }",
            max_attempts=1,
            test_candidate=test_candidate,
            generate_candidate=lambda s, diag, attempt: {"source_code": "int f(int x){ /* fixed */ return x; }"},
            minimize_failure=lambda base, src: {"reduced": True, "case_id": "c2"},
        )
        self.assertEqual(res["status"], "FAILED")
        self.assertEqual(res["attempts"][0]["status"], "REJECTED_REGRESSION")
        self.assertEqual(res["final_revision"], 0)

    def test_proof_receipt_structure_and_inconclusive_compile_only(self):
        receipt = build_proof_receipt(
            job_id="job-123",
            status="INCONCLUSIVE",
            scope="Compile check only",
            specification_hash="c" * 64,
            initial_source="int f() { return 1; }",
            final_source="int f() { return 1; }",
            compile_and_run={"status": "COMPILE_ONLY", "compile_flags": ["-std=c++17"], "elapsed_seconds": 0.5},
        )
        self.assertEqual(receipt["status"], "INCONCLUSIVE")
        self.assertEqual(receipt["compilation_status"], "INCONCLUSIVE")
        self.assertEqual(receipt["initial_code_hash"], receipt["final_code_hash"])
        self.assertIn("fuzzing_seed_corpus_sha256", receipt)
        self.assertIn("mutation_statistics", receipt)


if __name__ == "__main__":
    unittest.main()
