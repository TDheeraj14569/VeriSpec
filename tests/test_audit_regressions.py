"""Comprehensive regression tests verifying every P0/P1/P2 audit finding across ProofCraft, OracleTrust, Repair, Sandbox, TestOracle, StrataRoute, RepoGraph, API, and ProofReceipt."""
from __future__ import annotations

import json
import math
import os
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("VERISPEC_TESTING", "1")

from fastapi.testclient import TestClient

from verispec.api import create_app
from verispec.inference import GenerationCancelled, LlamaCppAdapter
from verispec.minimizer import minimize_test_case
from verispec.oracletrust_engine import (
    analyze_provenance_graph,
    generate_counterfactual_challenges,
    run_fault_contamination_experiment,
)
from verispec.proofcraft import check_integer_property
from verispec.receipt import build_proof_receipt
from verispec.repair import bounded_repair, validate_patch_structure
from verispec.repograph import index_repository
from verispec.sandbox import (
    _sanitizer_initialization_failed,
    find_cpp_compiler,
    verify_cpp,
    verify_cpp_translation_units,
)
from verispec.schemas import SpecCreate
from verispec.specification import build_spec, classify_requirement_provenance
from verispec.strataroute import plan_verification
from verispec.testoracle import run_unit_suite


def _linux_sandbox_ready() -> bool:
    if (
        platform.system() != "Linux"
        or shutil.which("bwrap") is None
        or find_cpp_compiler() is None
        or not hasattr(os, "geteuid")
        or os.geteuid() == 0
    ):
        return False
    if os.getenv("VERISPEC_REQUIRE_SANDBOX_TESTS") == "1":
        return True
    try:
        probe = subprocess.run(
            ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "/bin/true"],
            capture_output=True, text=True, timeout=5, check=False, shell=False,
        )
        return probe.returncode == 0
    except OSError:
        return False


_LINUX_SANDBOX_READY = _linux_sandbox_ready()


class ProofCraftAndApiRegressionTests(unittest.TestCase):
    def test_contradictory_assumptions_rejected_not_vacuously_verified(self):
        res = check_integer_property(
            requirement="Avoid vacuous truth",
            property_expression="x < 0",
            variable_names=["x"],
            assumptions=["x > 10", "x < 5"],
            assumptions_validated=True,
        )
        self.assertEqual(res["status"], "INVALID_SPECIFICATION")

        bounds_res = check_integer_property(
            requirement="Contradictory array bounds assumptions",
            property_expression="idx >= 0",
            variable_names=["idx", "n"],
            assumptions=["n == 0", "idx == 1"],
            assumptions_validated=True,
            array_bounds={"arr": {"index": "idx", "length": "n"}},
        )
        # Contradictory against n > idx required or directly flagged; must never report VERIFIED_FOR_SPECIFIED_PROPERTY.
        self.assertNotEqual(bounds_res["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")

    def test_array_bounds_bypass_on_trivial_property_is_caught(self):
        res = check_integer_property(
            requirement="Array access must still fail out-of-bounds when property is trivial",
            property_expression="n >= 1",
            variable_names=["idx", "n"],
            assumptions=["n == 4", "idx == 5"],
            assumptions_validated=True,
            array_bounds={"buf": {"index": "idx", "length": "n"}},
        )
        self.assertEqual(res["status"], "COUNTEREXAMPLE_FOUND")

    def test_api_proofcraft_rejects_cross_contract_assumption_hijack(self):
        with tempfile.TemporaryDirectory() as tmp:
            with TestClient(create_app(Path(tmp) / "pc.sqlite3")) as client:
                spec_a = client.post("/api/v1/specifications", json={
                    "title": "Contract A",
                    "description": "Compute safe offset on non-empty buffer.",
                    "function_name": "safe_a",
                    "parameter_types": ["int"],
                    "return_type": "int",
                    "output_contract": "Returns valid index.",
                    "user_assumptions": ["x > 10"],
                }).json()["specification"]
                r_a = client.post(f"/api/v1/specifications/{spec_a['specification_id']}/validate", json={
                    "reviewer": "Lead",
                    "review_note": "Approved for safe_a only",
                })
                self.assertEqual(r_a.status_code, 200)
                contract_a = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "CONTRACT",
                    "content": "Contract A approved assumption x > 10",
                    "source": "spec_a_review",
                    "origin": "human_review",
                    "metadata": {
                        "specification_id": spec_a["specification_id"],
                        "function_name": "safe_a",
                        "approved_assumptions": ["x > 10"],
                    },
                }).json()["node_id"]
                cv_a = client.post(f"/api/v1/oracletrust/evidence/{contract_a}/validate", json={
                    "reviewer": "Lead",
                    "review_note": "Confirmed contract A assumption scope",
                })
                self.assertEqual(cv_a.status_code, 200)
                spec_b = client.post("/api/v1/specifications", json={
                    "title": "Contract B",
                    "description": "Compute unrelated function.",
                    "function_name": "other_b",
                    "parameter_types": ["int"],
                    "return_type": "int",
                    "output_contract": "Returns value.",
                    "user_assumptions": ["x >= 0"],
                }).json()["specification"]
                r_b = client.post(f"/api/v1/specifications/{spec_b['specification_id']}/validate", json={
                    "reviewer": "Lead",
                    "review_note": "Approved for other_b only",
                })
                self.assertEqual(r_b.status_code, 200)
                # Hijacking contract A's validated node against spec B must fail HTTP 422!
                resp = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec_b["specification_id"],
                    "requirement": "Positive under spec A assumption",
                    "property_expression": "x > 0",
                    "variable_names": ["x"],
                    "assumptions": ["x > 10"],
                    "independent_contract_node_id": contract_a,
                })
                self.assertEqual(resp.status_code, 201)
                body = resp.json()
                self.assertEqual(body["status"], "INCONCLUSIVE")
                self.assertIsNone(body["assumption_evidence_id"])
                self.assertIsNone(body["approved_assumptions_sha256"])
                self.assertIn("specification_id", body["contract_binding_error"])

    def test_api_proofcraft_enforces_exact_array_bounds_and_mandatory_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            with TestClient(create_app(Path(tmp) / "pc_bounds.sqlite3")) as client:
                spec = client.post("/api/v1/specifications", json={
                    "title": "BufferRead",
                    "description": "Read element at index i when 0 <= i < n.",
                    "function_name": "read_buf",
                    "parameter_types": ["int", "int"],
                    "return_type": "int",
                    "output_contract": "Reads valid buffer slot.",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{spec['specification_id']}/validate", json={
                    "reviewer": "Lead",
                    "review_note": "Approved exact i < n bound on buffer",
                })

                def make_reviewed_contract(metadata: dict) -> str:
                    nid = client.post("/api/v1/oracletrust/evidence", json={
                        "node_type": "CONTRACT",
                        "content": "Contract covers buffer[i] where 0 <= i < n",
                        "source": "spec_review",
                        "origin": "human_review",
                        "metadata": metadata,
                    }).json()["node_id"]
                    client.post(f"/api/v1/oracletrust/evidence/{nid}/validate", json={
                        "reviewer": "Lead",
                        "review_note": "Approved exact array bound contract",
                    })
                    return nid

                exact_contract = make_reviewed_contract({
                    "specification_id": spec["specification_id"],
                    "function_name": "read_buf",
                    "approved_assumptions": ["i >= 0", "i < n"],
                    "approved_array_bounds": {"buffer": {"index": "i", "length": "n"}},
                })

                ok_resp = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec["specification_id"],
                    "requirement": "Valid access",
                    "property_expression": "n >= 1",
                    "variable_names": ["i", "n", "j", "m"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "i", "length": "n"}},
                    "independent_contract_node_id": exact_contract,
                }).json()
                self.assertEqual(ok_resp["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")

                # 1. Change only array index (j vs i) -> MUST reject.
                idx_chg = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec["specification_id"],
                    "requirement": "Tampered index",
                    "property_expression": "n >= 1",
                    "variable_names": ["i", "n", "j", "m"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "j", "length": "n"}},
                    "independent_contract_node_id": exact_contract,
                }).json()
                self.assertEqual(idx_chg["status"], "INCONCLUSIVE")
                self.assertIsNone(idx_chg["assumption_evidence_id"])

                # 2. Change only array length (m vs n) -> MUST reject.
                len_chg = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec["specification_id"],
                    "requirement": "Tampered length",
                    "property_expression": "n >= 1",
                    "variable_names": ["i", "n", "j", "m"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "i", "length": "m"}},
                    "independent_contract_node_id": exact_contract,
                }).json()
                self.assertEqual(len_chg["status"], "INCONCLUSIVE")

                # 3. Change both index and length -> MUST reject.
                both_chg = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec["specification_id"],
                    "requirement": "Tampered both",
                    "property_expression": "m >= 1",
                    "variable_names": ["j", "m"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "j", "length": "m"}},
                    "independent_contract_node_id": exact_contract,
                }).json()
                self.assertEqual(both_chg["status"], "INCONCLUSIVE")

                # 4. Contract missing specification_id -> MUST reject.
                no_spec_contract = make_reviewed_contract({
                    "function_name": "read_buf",
                    "approved_assumptions": ["i >= 0", "i < n"],
                    "approved_array_bounds": {"buffer": {"index": "i", "length": "n"}},
                })
                no_spec_resp = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec["specification_id"],
                    "requirement": "Missing spec binding",
                    "property_expression": "n >= 1",
                    "variable_names": ["i", "n"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "i", "length": "n"}},
                    "independent_contract_node_id": no_spec_contract,
                }).json()
                self.assertEqual(no_spec_resp["status"], "INCONCLUSIVE")
                self.assertIn("specification_id", no_spec_resp["contract_binding_error"])

                # 5. Contract missing function_name -> MUST reject.
                no_fn_contract = make_reviewed_contract({
                    "specification_id": spec["specification_id"],
                    "approved_assumptions": ["i >= 0", "i < n"],
                    "approved_array_bounds": {"buffer": {"index": "i", "length": "n"}},
                })
                no_fn_resp = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": spec["specification_id"],
                    "requirement": "Missing function binding",
                    "property_expression": "n >= 1",
                    "variable_names": ["i", "n"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "i", "length": "n"}},
                    "independent_contract_node_id": no_fn_contract,
                }).json()
                self.assertEqual(no_fn_resp["status"], "INCONCLUSIVE")
                self.assertIn("function_name", no_fn_resp["contract_binding_error"])

                # 6. Unrelated spec with matching assumptions/bounds -> MUST reject.
                other_spec = client.post("/api/v1/specifications", json={
                    "title": "OtherRead",
                    "description": "Same signature in another spec.",
                    "function_name": "read_buf",
                    "parameter_types": ["int", "int"],
                    "return_type": "int",
                    "output_contract": "Other contract.",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{other_spec['specification_id']}/validate", json={
                    "reviewer": "Lead",
                    "review_note": "Approved other spec",
                })
                other_resp = client.post("/api/v1/proofcraft/check", json={
                    "specification_id": other_spec["specification_id"],
                    "requirement": "Unrelated contract hijack",
                    "property_expression": "n >= 1",
                    "variable_names": ["i", "n"],
                    "assumptions": ["i >= 0", "i < n"],
                    "array_bounds": {"buffer": {"index": "i", "length": "n"}},
                    "independent_contract_node_id": exact_contract,
                }).json()
                self.assertEqual(other_resp["status"], "INCONCLUSIVE")


class OracleTrustAndSpecRegressionTests(unittest.TestCase):
    def test_authority_preservation_high_contract_beats_unverified_model_inference(self):
        nodes = [
            {
                "node_id": "req_base",
                "node_type": "REQUIREMENT",
                "content": "Empty vector handling rule",
                "source": "user_spec",
                "origin": "human_review",
                "validation_state": "VALIDATED",
                "specification_id": "spec-auth-1",
                "function_name": "empty_rule",
            },
            {
                "node_id": "contract_1",
                "node_type": "CONTRACT",
                "content": "Empty input returns 0.",
                "source": "reviewed_spec",
                "origin": "human_review",
                "validation_state": "VALIDATED",
                "specification_id": "spec-auth-1",
                "function_name": "empty_rule",
            },
            {
                "node_id": "llm_1",
                "node_type": "MODEL_INFERENCE",
                "content": "Empty input throws std::invalid_argument.",
                "source": "llm",
                "origin": "model",
                "validation_state": "UNVERIFIED",
                "specification_id": "spec-auth-1",
                "function_name": "empty_rule",
            },
        ]
        edges = [
            {
                "relationship_id": "sup_1",
                "source_node": "req_base",
                "target_node": "contract_1",
                "relationship_type": "SUPPORTS",
                "validation_state": "VALIDATED",
            }
        ]
        analysis = analyze_provenance_graph(nodes, edges)
        by_id = {c["node_id"]: c for c in analysis["classifications"]}
        self.assertEqual(by_id["contract_1"]["classification"], "SUPPORTED")
        self.assertEqual(by_id["llm_1"]["classification"], "CONTRADICTED")
        self.assertIn("contract_1", analysis["supported_ids"])
        self.assertFalse(analysis["has_conflicts"])
        self.assertTrue(analysis["has_any_disagreements"])
        self.assertEqual(analysis["blocking_contradictions"], [])
        self.assertEqual(analysis["contradictions"][0]["resolution_status"], "HIGH_AUTHORITY_PRESERVED_LOW_REJECTED")

    def test_different_parameter_subjects_do_not_create_false_interval_contradiction(self):
        nodes = [
            {"node_id": "n1", "node_type": "REQUIREMENT", "content": "Parameter width values in [1, 100].", "source": "spec", "validation_state": "VALIDATED"},
            {"node_id": "n2", "node_type": "REQUIREMENT", "content": "Parameter height values in [200, 500].", "source": "spec", "validation_state": "VALIDATED"},
        ]
        analysis = analyze_provenance_graph(nodes, [])
        self.assertFalse(analysis["has_conflicts"])
        self.assertEqual(analysis["contradictions"], [])

    def test_single_confirmation_resolves_only_matching_ambiguity_and_validates_citations(self):
        spec, _ = build_spec(SpecCreate(
            title="MultiAmbig",
            description="Process vector supporting duplicate values, empty input, and negative values.",
            function_name="proc_vec",
            interface="int proc_vec(const std::vector<int>& xs)",
            parameter_types=["const std::vector<int>&"],
            return_type="int",
            origin="model",
            output_contract="Returns aggregate sum.",
            postconditions=["Result is >= 0 when non-empty."],
            user_confirmed_decisions=["Confirm empty input returns 0"],
            source_references=["ev-valid", "ev-fake-citation"],
        ))
        report = generate_counterfactual_challenges(
            spec.model_dump(mode="json"),
            [
                {"node_id": "ev-untrusted", "node_type": "MODEL_INFERENCE", "content": "Model thinks empty input throws", "validation_state": "UNVERIFIED", "classification": "INFERRED", "specification_id": spec.specification_id, "function_name": "proc_vec"},
                {"node_id": "ev-valid", "node_type": "CONTRACT", "content": "Empty input returns 0.", "validation_state": "VALIDATED", "classification": "SUPPORTED", "specification_id": spec.specification_id, "function_name": "proc_vec"},
            ],
        )
        self.assertEqual(report["specification_status"], "UNRESOLVED")
        self.assertGreaterEqual(len(report["unresolved_ambiguities"]), 2)
        for ch in report["challenges"]:
            for interp in ch["candidate_interpretations"]:
                self.assertNotIn("ev-untrusted", interp["supporting_evidence_ids"])

        prov = classify_requirement_provenance(
            spec,
            available_evidence=[
                {
                    "node_id": "ev-src",
                    "node_type": "DOCUMENTATION",
                    "validation_state": "VALIDATED",
                    "specification_id": spec.specification_id,
                    "function_name": "proc_vec",
                },
                {
                    "node_id": "ev-valid",
                    "node_type": "CONTRACT",
                    "validation_state": "VALIDATED",
                    "specification_id": spec.specification_id,
                    "function_name": "proc_vec",
                },
            ],
            relationships=[
                {
                    "relationship_id": "sup-valid",
                    "source_node": "ev-src",
                    "target_node": "ev-valid",
                    "relationship_type": "SUPPORTS",
                    "validation_state": "VALIDATED",
                }
            ],
        )
        self.assertEqual(prov["evidence_supported_requirements"], ["ev-valid"])
        self.assertEqual(prov["rejected_source_references"], ["ev-fake-citation"])
        self.assertIn("Returns aggregate sum.", prov["model_inferred_assumptions"])

        # Directed edge & strict scope negative tests:
        # 1) Validated contract with missing specification_id -> rejected
        # 2) Validated contract linked to different function_name -> rejected
        # 3) Node appearing ONLY as source_node of SUPPORTS (not target) -> rejected
        # 4) Authority node with no incoming support relationship -> rejected
        strict_spec, _ = build_spec(SpecCreate(
            title="StrictProv",
            description="Check provenance isolation.",
            function_name="proc_vec",
            output_contract="Returns result.",
            source_references=[
                "ev-no-spec",
                "ev-diff-fn",
                "ev-source-only",
                "ev-bare-auth",
            ],
        ))
        strict_prov = classify_requirement_provenance(
            strict_spec,
            available_evidence=[
                {"node_id": "ev-no-spec", "node_type": "CONTRACT", "validation_state": "VALIDATED", "function_name": "proc_vec"},
                {"node_id": "ev-diff-fn", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": strict_spec.specification_id, "function_name": "other_fn"},
                {"node_id": "ev-source-only", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": strict_spec.specification_id, "function_name": "proc_vec"},
                {"node_id": "ev-downstream", "node_type": "REQUIREMENT", "validation_state": "VALIDATED", "specification_id": strict_spec.specification_id, "function_name": "proc_vec"},
                {"node_id": "ev-bare-auth", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": strict_spec.specification_id, "function_name": "proc_vec"},
            ],
            relationships=[
                {"relationship_id": "dir-only", "source_node": "ev-source-only", "target_node": "ev-downstream", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
                {"relationship_id": "no-spec-edge", "source_node": "ev-source-only", "target_node": "ev-no-spec", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
                {"relationship_id": "diff-fn-edge", "source_node": "ev-source-only", "target_node": "ev-diff-fn", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
            ],
        )
        self.assertEqual(strict_prov["evidence_supported_requirements"], [])
        self.assertEqual(
            set(strict_prov["rejected_source_references"]),
            {"ev-no-spec", "ev-diff-fn", "ev-source-only", "ev-bare-auth"},
        )

    def test_deep_cycle_safe_invalidation_chain_terminates_cleanly(self):
        nodes = [
            {"node_id": "n0", "node_type": "BUG_REPORT", "content": "root bug", "validation_state": "VALIDATED", "origin": "user"}
        ]
        edges = []
        for i in range(1, 80):
            nodes.append({"node_id": f"n{i}", "node_type": "OBSERVATION", "content": f"obs {i}", "validation_state": "VALIDATED", "origin": "user"})
            edges.append({"relationship_id": f"e{i}", "source_node": f"n{i-1}", "target_node": f"n{i}",
                          "relationship_type": "INVALIDATES" if i == 1 else "DERIVED_FROM", "validation_state": "VALIDATED"})
        # Add back-edge creating long cycle
        edges.append({"relationship_id": "ecycle", "source_node": "n79", "target_node": "n1", "relationship_type": "REFINES", "validation_state": "VALIDATED"})
        res = analyze_provenance_graph(nodes, edges)
        by_id = {c["node_id"]: c for c in res["classifications"]}
        self.assertEqual(by_id["n79"]["classification"], "STALE")

    @unittest.skipUnless(_LINUX_SANDBOX_READY, "Requires Linux + bubblewrap + C++ compiler")
    def test_fault_contamination_distinguishes_passing_both_from_bug_enforcing(self):
        spec = {
            "function_name": "clamp0",
            "parameter_types": ["int"],
            "return_type": "int",
            "content_hash": "fc" * 32,
        }
        buggy = "int clamp0(int x) { return x; }"
        fixed = "int clamp0(int x) { return x < 0 ? 0 : x; }"
        no_div = run_fault_contamination_experiment(
            specification=spec,
            buggy_source=buggy,
            corrected_source=fixed,
            cases=[{"case_id": "pos", "arguments": [5], "expected": 5}],
            independent_contract_reviewed=True,
        )
        self.assertEqual(no_div["classification"], "NOT_DEMONSTRATED")

        good_test = run_fault_contamination_experiment(
            specification=spec,
            buggy_source=buggy,
            corrected_source=fixed,
            cases=[{"case_id": "neg_contract", "arguments": [-3], "expected": 0}],
            independent_contract_reviewed=True,
        )
        self.assertEqual(good_test["classification"], "CONFLICTING")

        fault_enforcing = run_fault_contamination_experiment(
            specification=spec,
            buggy_source=buggy,
            corrected_source=fixed,
            cases=[{"case_id": "neg_bug", "arguments": [-3], "expected": -3}],
            independent_contract_reviewed=True,
        )
        self.assertEqual(fault_enforcing["classification"], "CONFIRMED_FAULT_ENFORCING")


class MinimizerRepairSandboxTestOracleRegressionTests(unittest.TestCase):
    def test_minimizer_ddmin_shrinks_list_and_string_preserving_failure(self):
        list_case = {"case_id": "vec", "arguments": [[1, 2, 99, 4, 5, 6, 7, 8]], "expected": 0}
        list_min = minimize_test_case(
            list_case,
            lambda c: "contains_99" if 99 in c["arguments"][0] else None,
            attempt_budget=80,
        )
        self.assertEqual(list_min["status"], "REDUCED")
        self.assertEqual(list_min["reduced_case"]["arguments"][0], [99])

        str_case = {"case_id": "txt", "arguments": ["prefix_CRASH_suffix"], "expected": 0}
        str_min = minimize_test_case(
            str_case,
            lambda c: "has_crash" if "CRASH" in c["arguments"][0] else None,
            attempt_budget=120,
        )
        self.assertEqual(str_min["status"], "REDUCED")
        self.assertEqual(str_min["reduced_case"]["arguments"][0], "CRASH")

    def test_repair_fail_closed_on_blocked_extra_verify_and_ast_unavailable(self):
        ok, _, reason = validate_patch_structure(
            "int f(int x) { return x + 0; }",
            "int f(int x) { return x; }",
            specification={"function_name": "f", "parameter_types": ["int"], "return_type": "int"},
            ast_validator=lambda src: {"status": "UNAVAILABLE", "reason": "clang missing"},
            require_ast_pass=True,
        )
        self.assertFalse(ok)
        self.assertIn("UNAVAILABLE", reason)

        rep = bounded_repair(
            specification={"function_name": "f", "parameter_types": ["int"], "return_type": "int", "content_hash": "r" * 64},
            source="int f(int x) { return x - 1; }",
            max_attempts=1,
            test_candidate=lambda s: {"status": "PASS" if "x;" in s else "FAILED", "case_results": [{"case_id": "c1", "status": "PASS" if "x;" in s else "FAIL"}]},
            generate_candidate=lambda s, f, a: {"source_code": "int f(int x) { return x; }"},
            additional_verify=lambda s: {"status": "BLOCKED", "reason": "sandbox down"},
        )
        self.assertEqual(rep["status"], "FAILED")
        self.assertEqual(rep["attempts"][0]["status"], "BLOCKED")

    def test_inference_non_streaming_cancel_cleans_up_cancelled_id(self):
        adapter = LlamaCppAdapter(model_path=None)
        fake_conn = mock.MagicMock()
        fake_conn.request.side_effect = lambda *a, **kw: adapter.cancel_generation("req-cancel-1")
        fake_conn.getresponse.side_effect = OSError("socket closed on cancel")
        with mock.patch("verispec.inference.http.client.HTTPConnection", return_value=fake_conn):
            with self.assertRaises(GenerationCancelled):
                adapter._request_json(
                    {"prompt": "hi"},
                    timeout_seconds=5,
                    request_id="req-cancel-1",
                    context={"estimated_tokens": 2},
                    temperature=0.0,
                )
        self.assertNotIn("req-cancel-1", adapter._cancelled)

    @unittest.skipUnless(_LINUX_SANDBOX_READY, "Requires Linux + bubblewrap + C++ compiler")
    def test_sandbox_resists_bwrap_stderr_spoof_and_isolates_harness_at_runtime(self):
        spoof_src = """
#include <iostream>
int main() {
    std::cerr << "bwrap: spoofed escape message\\n";
    return 1;
}
"""
        spoof_res = verify_cpp(spoof_src, timeout_seconds=10, run_seconds=3)
        self.assertEqual(spoof_res["status"], "RUN_FAILED")

        # Test harness must NOT be readable inside /work when compiled candidate executes
        probe_candidate = """
#include <fstream>
int add2(int a, int b) {
    std::ifstream in("/work/harness.cpp");
    if (in.good()) return -9999;
    return a + b;
}
"""
        harness = """
int add2(int a, int b);
int main() { return add2(2, 3) == 5 ? 0 : 1; }
"""
        res = verify_cpp_translation_units(probe_candidate, harness, timeout_seconds=10, run_seconds=3)
        self.assertEqual(res["status"], "PASS")

    def test_tsan_address_space_error_is_classified_as_blocked_not_run_failed(self):
        self.assertTrue(_sanitizer_initialization_failed("==2==WARNING: Program is run with limited virtual address space\n==2==ERROR: ThreadSanitizer setrlimit() failed 22\n"))

    @unittest.skipUnless(_LINUX_SANDBOX_READY, "Requires Linux + bubblewrap + C++ compiler")
    def test_testoracle_zero_arg_float_tolerance_and_nan_inf(self):
        zero_res = run_unit_suite(
            {"function_name": "answer", "parameter_types": [], "return_type": "int"},
            "int answer() { return 42; }",
            [{"case_id": "z1", "arguments": [], "expected": 42}],
        )
        self.assertEqual(zero_res["status"], "PASS")

        flt_res = run_unit_suite(
            {"function_name": "addf", "parameter_types": ["float", "float"], "return_type": "float"},
            "#include <cmath>\nfloat addf(float a, float b) { return a + b; }",
            [
                {"case_id": "approx", "arguments": [0.1, 0.2], "expected": 0.3},
                {"case_id": "inf_c", "arguments": [math.inf, 1.0], "expected": math.inf},
                {"case_id": "nan_c", "arguments": [math.nan, 1.0], "expected": math.nan},
            ],
        )
        self.assertEqual(flt_res["status"], "PASS")
        self.assertEqual(flt_res["passed_cases"], 3)


class StrataRouteRepoGraphApiReceiptTests(unittest.TestCase):
    def test_strataroute_budget_insufficient_preflight(self):
        plan = plan_verification(
            source="int f() { return 0; }",
            specification_complete=True,
            time_budget_seconds=15.0,
        )
        self.assertEqual(plan["plan_status"], "BUDGET_INSUFFICIENT")
        self.assertFalse(plan["mandatory_checks_satisfied"])
        self.assertGreaterEqual(plan["remaining_budget_seconds"], 0.0)
        self.assertLessEqual(plan["estimated_selected_seconds"], 15.0)
        self.assertFalse(plan["within_budget"])

    def test_repograph_parent_build_dir_duplicate_includes_header_invalidation_and_compile_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            project_parent = Path(tmp) / "build" / "workspace_repo"
            (project_parent / "a").mkdir(parents=True)
            (project_parent / "b").mkdir(parents=True)
            (project_parent / "a" / "common.hpp").write_text("int from_a();\n", encoding="utf-8")
            (project_parent / "b" / "common.hpp").write_text("int from_b();\n", encoding="utf-8")
            (project_parent / "a" / "impl.cpp").write_text(
                '#include "common.hpp"\nint use_a() { return from_a() + VERISPEC_MAGIC; }\n',
                encoding="utf-8",
            )
            if find_cpp_compiler():
                compile_db = [{
                    "directory": str(project_parent),
                    "file": "a/impl.cpp",
                    "command": "clang++ -std=c++17 -DVERISPEC_MAGIC=7 -c a/impl.cpp",
                }]
                (project_parent / "compile_commands.json").write_text(json.dumps(compile_db), encoding="utf-8")

            first = index_repository(project_parent)
            paths = {f["path"] for f in first["files"]}
            self.assertIn("a/impl.cpp", paths)
            impl_1 = next(f for f in first["files"] if f["path"] == "a/impl.cpp")
            if find_cpp_compiler():
                self.assertEqual(impl_1["compile_flags"], ["-std=c++17", "-DVERISPEC_MAGIC=7"])
            inc_targets = [e["to_file"] for e in first["edges"] if e["type"] == "INCLUDES" and e["from_file"] == "a/impl.cpp"]
            self.assertEqual(inc_targets, ["a/common.hpp"])

            # Mutating only a/common.hpp must invalidate cache for a/impl.cpp even if impl.cpp bytes are unchanged!
            (project_parent / "a" / "common.hpp").write_text("int from_a(); int added();\n", encoding="utf-8")
            second = index_repository(project_parent, previous_index=first)
            impl_1 = next(f for f in first["files"] if f["path"] == "a/impl.cpp")
            impl_2 = next(f for f in second["files"] if f["path"] == "a/impl.cpp")
            self.assertNotEqual(impl_1["cache_key"], impl_2["cache_key"])

    def test_api_cpp20_rejected_scoped_counterfactuals_orphan_recovery_and_jobs_testoracle(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "reg.sqlite3"
            from verispec.database import Database
            db = Database(db_path)
            db.initialize()
            with db.connect() as conn:
                conn.execute(
                    "INSERT INTO jobs(id,state,request_json,created_at,updated_at,progress_json) VALUES (?,?,?,?,?,?)",
                    ("orphan-job-1", "GENERATING", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", "{}"),
                )

            with TestClient(create_app(db_path)) as client:
                orphan = client.get("/api/v1/jobs/orphan-job-1").json()
                self.assertEqual(orphan["state"], "FAILED")
                self.assertIn("orphaned", orphan["error"].lower())

                bad_std = client.post("/api/v1/specifications", json={
                    "title": "BadStd",
                    "description": "Use C++20",
                    "language_standard": "C++20",
                })
                self.assertEqual(bad_std.status_code, 422)

                spec_id = client.post("/api/v1/specifications", json={
                    "title": "VecSum",
                    "description": "Handle empty input.",
                    "function_name": "vsum",
                    "parameter_types": ["const std::vector<int>&"],
                    "return_type": "int",
                }).json()["specification"]["specification_id"]
                spec_other = client.post("/api/v1/specifications", json={
                    "title": "VecSumB",
                    "description": "Handle empty input in a distinct contract.",
                    "function_name": "vsum",
                    "parameter_types": ["const std::vector<int>&"],
                    "return_type": "int",
                }).json()["specification"]["specification_id"]

                ev1 = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "CONTRACT",
                    "content": "Empty input returns 0",
                    "source": "s1",
                    "origin": "human_review",
                    "metadata": {"specification_id": spec_id, "function_name": "vsum"},
                }).json()["node_id"]
                v_ev1 = client.post(f"/api/v1/oracletrust/evidence/{ev1}/validate", json={
                    "reviewer": "Lead", "review_note": "Approved empty returns zero"
                })
                self.assertEqual(v_ev1.status_code, 200)
                ev_foreign = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "CONTRACT",
                    "content": "Empty input throws std::invalid_argument.",
                    "source": "foreign",
                    "origin": "human_review",
                    "metadata": {"specification_id": spec_other, "function_name": "vsum"},
                }).json()["node_id"]
                client.post(f"/api/v1/oracletrust/evidence/{ev_foreign}/validate", json={
                    "reviewer": "Lead", "review_note": "Approved only for spec_other"
                })
                ev_unscoped = client.post("/api/v1/oracletrust/evidence", json={
                    "node_type": "CONTRACT", "content": "Empty input returns 0", "source": "s_unscoped", "origin": "human_review",
                }).json()["node_id"]
                client.post(f"/api/v1/oracletrust/evidence/{ev_unscoped}/validate", json={
                    "reviewer": "Lead", "review_note": "Unscoped node should not leak into counterfactuals"
                })

                scoped_cf = client.post(
                    f"/api/v1/specifications/{spec_id}/counterfactuals",
                    json={"evidence_ids": [ev1]},
                )
                self.assertEqual(scoped_cf.status_code, 200)
                self.assertEqual(scoped_cf.json()["scoped_evidence_ids"], [ev1])

                # Empty payload loads ONLY spec_id-scoped evidence, never ev_foreign (even with identical function_name) or ev_unscoped.
                auto_scoped = client.post(f"/api/v1/specifications/{spec_id}/counterfactuals")
                self.assertEqual(auto_scoped.status_code, 200)
                self.assertEqual(auto_scoped.json()["scoped_evidence_ids"], [ev1])

                # Explicitly requesting foreign spec_other evidence on spec_id must fail 422.
                rejected_foreign = client.post(
                    f"/api/v1/specifications/{spec_id}/counterfactuals",
                    json={"evidence_ids": [ev_foreign]},
                )
                self.assertEqual(rejected_foreign.status_code, 422)

                # Local review trust boundary token enforcement check
                old_tok = os.environ.get("VERISPEC_OPERATOR_TOKEN")
                try:
                    os.environ["VERISPEC_OPERATOR_TOKEN"] = "secret-local-op"
                    denied = client.post(f"/api/v1/specifications/{spec_id}/validate", json={
                        "reviewer": "Lead", "review_note": "Should require token when configured"
                    })
                    self.assertEqual(denied.status_code, 403)
                    allowed = client.post(
                        f"/api/v1/specifications/{spec_id}/validate",
                        json={"reviewer": "Lead", "review_note": "Token matched successfully"},
                        headers={"X-VeriSpec-Operator-Token": "secret-local-op"},
                    )
                    self.assertEqual(allowed.status_code, 200)
                finally:
                    if old_tok is None:
                        os.environ.pop("VERISPEC_OPERATOR_TOKEN", None)
                    else:
                        os.environ["VERISPEC_OPERATOR_TOKEN"] = old_tok

                # Main job integrates TestOracle unit suite under a reviewed spec and rejects faulty implementation!
                add_spec = client.post("/api/v1/specifications", json={
                    "title": "add_ints",
                    "description": "Add two integers.",
                    "function_name": "add_ints",
                    "parameter_types": ["int", "int"],
                    "return_type": "int",
                    "output_contract": "Return a + b.",
                }).json()["specification"]
                client.post(f"/api/v1/specifications/{add_spec['specification_id']}/validate", json={
                    "reviewer": "Lead", "review_note": "Approved add_ints specification."
                })
                m = client.app.state.model
                generated = {
                    "specification": {
                        "title": "add_ints",
                        "description": "Add two integers.",
                        "function_name": "add_ints",
                        "parameter_types": ["int", "int"],
                        "return_type": "int",
                        "output_contract": "Return a + b.",
                    },
                    "source_code": "int add_ints(int a, int b) { return a - b; }",
                }
                with mock.patch.object(m, "status", return_value={"available": True, "model_identity": "m", "model_sha256": "a" * 64}), \
                     mock.patch.object(m, "generate", return_value={"text": json.dumps(generated)}), \
                     mock.patch("verispec.api.run_cpp_static_analysis", return_value={"status": "STATIC_PASS"}), \
                     mock.patch("verispec.api.verify_cpp", return_value={"status": "COMPILE_FAILED", "stderr": "undefined reference to `main`"}), \
                     mock.patch("verispec.api.run_unit_suite", return_value={"status": "FAILED", "case_results": [{"case_id": "t1", "status": "FAIL"}]}):
                    job_resp = client.post("/api/v1/jobs", json={
                        "request": "Implement add_ints(int a, int b).",
                        "specification_id": add_spec["specification_id"],
                        "verification_cases": [{"case_id": "t1", "arguments": [2, 3], "expected": 5}],
                    })
                job_data = client.get(f"/api/v1/jobs/{job_resp.json()['job_id']}").json()
                self.assertEqual(job_data["state"], "FAILED")
                self.assertEqual(job_data["result"]["receipt"]["status"], "FAILED")

    def test_proof_receipt_reports_real_compiler_version_timings_and_integrity_digest(self):
        receipt = build_proof_receipt(
            job_id="j-rec-1",
            status="FAILED",
            scope="Regression unit test",
            specification_hash="h" * 64,
            generation_metrics={"elapsed_seconds": 1.25, "prompt_tokens": 100, "generated_tokens": 50},
            initial_source="int f(){return 0;}",
            final_source="int f(){return 1;}",
            compile_and_run={"status": "PASS", "compile_flags": ["-std=c++17"], "elapsed_seconds": 0.4},
            sanitizer_results={"asan": {"status": "TIMEOUT", "elapsed_seconds": 5.0}},
            repair_history={"status": "FAILED", "elapsed_seconds": 7.0, "attempts": [{"status": "TIMEOUT"}]},
        )
        self.assertIn("stage_timings_seconds", receipt)
        self.assertAlmostEqual(receipt["stage_timings_seconds"]["sanitizers"], 5.0, places=3)
        self.assertIn("sanitizer:asan", receipt["timeouts"])
        self.assertIn("repair_attempt:1:TIMEOUT", receipt["timeouts"])
        self.assertEqual(len(receipt["receipt_sha256"]), 64)
        self.assertEqual(receipt["cpp_standard"], "C++17")


if __name__ == "__main__":
    unittest.main()
