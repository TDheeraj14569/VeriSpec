"""Comprehensive unit and sandbox integration tests for OracleTrust evidence provenance & algorithms."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import unittest

from verispec.oracletrust_engine import (
    AUTHORITY_TIER,
    analyze_provenance_graph,
    detect_claim_contradictions,
    generate_counterfactual_challenges,
    run_fault_contamination_experiment,
)
from verispec.oracletrust_eval import (
    build_labeled_oracletrust_scenarios,
    run_oracletrust_baseline_comparison,
)
from verispec.sandbox import find_cpp_compiler


class OracleTrustProvenanceTests(unittest.TestCase):
    def test_all_nine_node_types_and_authority_tiers_exist(self):
        expected = {
            "REQUIREMENT",
            "DOCUMENTATION",
            "TEST_ASSERTION",
            "OBSERVATION",
            "MODEL_INFERENCE",
            "BUG_REPORT",
            "IMPLEMENTATION_VERSION",
            "REFERENCE_BEHAVIOUR",
            "CONTRACT",
        }
        self.assertEqual(set(AUTHORITY_TIER.keys()), expected)
        self.assertLess(AUTHORITY_TIER["CONTRACT"], AUTHORITY_TIER["REQUIREMENT"])
        self.assertLess(AUTHORITY_TIER["REQUIREMENT"], AUTHORITY_TIER["TEST_ASSERTION"])
        self.assertLess(AUTHORITY_TIER["TEST_ASSERTION"], AUTHORITY_TIER["MODEL_INFERENCE"])

    def test_transitive_invalidation_and_stale_propagation_with_cycles(self):
        nodes = [
            {"node_id": "bug", "node_type": "BUG_REPORT", "content": "Empty array crashes v1", "validation_state": "VALIDATED", "origin": "user"},
            {"node_id": "v1", "node_type": "IMPLEMENTATION_VERSION", "content": "Legacy impl v1", "validation_state": "VALIDATED", "origin": "user"},
            {"node_id": "obs", "node_type": "OBSERVATION", "content": "Runtime returned -1 on v1", "validation_state": "VALIDATED", "origin": "user"},
            {"node_id": "tst", "node_type": "TEST_ASSERTION", "content": "assert f([]) == -1", "validation_state": "VALIDATED", "origin": "user"},
            {"node_id": "ref", "node_type": "CONTRACT", "content": "Empty array returns 0", "validation_state": "VALIDATED", "origin": "human_review"},
            {"node_id": "good_tst", "node_type": "TEST_ASSERTION", "content": "assert f([]) == 0", "validation_state": "VALIDATED", "origin": "user"},
            {"node_id": "llm", "node_type": "MODEL_INFERENCE", "content": "Model guess", "validation_state": "UNVERIFIED", "origin": "model"},
        ]
        relationships = [
            {"relationship_id": "r1", "source_node": "bug", "target_node": "v1", "relationship_type": "INVALIDATES", "validation_state": "VALIDATED"},
            {"relationship_id": "r2", "source_node": "v1", "target_node": "obs", "relationship_type": "DERIVED_FROM", "validation_state": "VALIDATED"},
            {"relationship_id": "r3", "source_node": "obs", "target_node": "tst", "relationship_type": "REFINES", "validation_state": "VALIDATED"},
            # Deliberate cycle obs <-> tst to confirm cycle-safe traversal
            {"relationship_id": "r4", "source_node": "tst", "target_node": "obs", "relationship_type": "DERIVED_FROM", "validation_state": "VALIDATED"},
            {"relationship_id": "r5", "source_node": "ref", "target_node": "good_tst", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
            {"relationship_id": "r6", "source_node": "good_tst", "target_node": "v1", "relationship_type": "TESTS_VERSION", "validation_state": "VALIDATED"},
            {"relationship_id": "r7", "source_node": "llm", "target_node": "good_tst", "relationship_type": "ASSUMES", "validation_state": "UNVERIFIED"},
        ]
        analysis = analyze_provenance_graph(nodes, relationships)
        by_id = {c["node_id"]: c for c in analysis["classifications"]}
        self.assertEqual(by_id["v1"]["classification"], "STALE")
        self.assertEqual(by_id["obs"]["classification"], "STALE")
        self.assertEqual(by_id["tst"]["classification"], "STALE")
        self.assertEqual(by_id["good_tst"]["classification"], "SUPPORTED")
        self.assertEqual(by_id["llm"]["classification"], "INFERRED")
        self.assertIn("good_tst", analysis["supported_ids"])

    def test_structural_claim_contradictions_intervals_polarity_and_assertions(self):
        nodes = [
            {"node_id": "r1", "node_type": "REQUIREMENT", "content": "Empty input throws std::invalid_argument.", "source": "req", "validation_state": "VALIDATED", "specification_id": "spec-s1", "function_name": "f_empty"},
            {"node_id": "t1", "node_type": "TEST_ASSERTION", "content": "Empty input returns 0.", "source": "test", "validation_state": "VALIDATED", "specification_id": "spec-s1", "function_name": "f_empty"},
            {"node_id": "r2", "node_type": "DOCUMENTATION", "content": "Values must be in [0, 50].", "source": "doc", "validation_state": "VALIDATED", "specification_id": "spec-s2"},
            {"node_id": "t2", "node_type": "TEST_ASSERTION", "content": "Values in [100, 200] are used.", "source": "test", "validation_state": "VALIDATED", "specification_id": "spec-s2"},
            {"node_id": "a1", "node_type": "CONTRACT", "content": "assert fn(3) == 9", "source": "spec", "validation_state": "VALIDATED", "specification_id": "spec-s3", "function_name": "fn"},
            {"node_id": "a2", "node_type": "TEST_ASSERTION", "content": "assert fn(3) == 12", "source": "old", "validation_state": "VALIDATED", "specification_id": "spec-s3", "function_name": "fn"},
        ]
        conflicts = detect_claim_contradictions(nodes)
        kinds = {c["kind"] for c in conflicts}
        self.assertIn("STRUCTURAL_CLAIM_CONFLICT", kinds)
        self.assertIn("DOMAIN_INTERVAL_CONFLICT", kinds)
        self.assertIn("ORACLE_ASSERTION_MISMATCH", kinds)

    def test_unknown_scope_prevents_false_blocking_contradictions(self):
        # 1. Both nodes missing specification_id and function_name -> unscoped potential disagreement, no blocking conflict, validated SUPPORTED preserved.
        unscoped_nodes = [
            {"node_id": "req_root", "node_type": "REQUIREMENT", "content": "General contract root", "source": "root", "origin": "human_review", "validation_state": "VALIDATED"},
            {"node_id": "c1", "node_type": "CONTRACT", "content": "Empty input returns 0.", "source": "a", "origin": "human_review", "validation_state": "VALIDATED"},
            {"node_id": "c2", "node_type": "CONTRACT", "content": "Empty input throws std::invalid_argument.", "source": "b", "origin": "human_review", "validation_state": "VALIDATED"},
        ]
        support_edges = [
            {"relationship_id": "s1", "source_node": "req_root", "target_node": "c1", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
            {"relationship_id": "s2", "source_node": "req_root", "target_node": "c2", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
        ]
        res_unscoped = analyze_provenance_graph(unscoped_nodes, support_edges)
        self.assertFalse(res_unscoped["has_conflicts"])
        self.assertEqual(res_unscoped["blocking_contradictions"], [])
        self.assertEqual(res_unscoped["contradictions"], [])
        self.assertEqual(len(res_unscoped["unscoped_potential_disagreements"]), 1)
        by_id = {c["node_id"]: c["classification"] for c in res_unscoped["classifications"]}
        self.assertEqual(by_id["c1"], "SUPPORTED")
        self.assertEqual(by_id["c2"], "SUPPORTED")

        # 2. Only one node missing specification_id -> still UNKNOWN_SCOPE, never downgraded.
        one_scoped = [
            {"node_id": "c1", "node_type": "CONTRACT", "content": "Empty input returns 0.", "source": "a", "origin": "human_review", "validation_state": "VALIDATED", "specification_id": "spec-1"},
            {"node_id": "c2", "node_type": "CONTRACT", "content": "Empty input throws std::invalid_argument.", "source": "b", "origin": "human_review", "validation_state": "VALIDATED"},
        ]
        res_partial = analyze_provenance_graph(one_scoped, [])
        self.assertFalse(res_partial["has_conflicts"])
        self.assertEqual(len(res_partial["unscoped_potential_disagreements"]), 1)

        # 3. Same function under different specifications -> INCOMPATIBLE scope (zero conflicts & zero unscoped).
        diff_specs = [
            {"node_id": "c1", "node_type": "CONTRACT", "content": "Empty input returns 0.", "source": "a", "origin": "human_review", "validation_state": "VALIDATED", "specification_id": "spec-1", "function_name": "agg"},
            {"node_id": "c2", "node_type": "CONTRACT", "content": "Empty input throws std::invalid_argument.", "source": "b", "origin": "human_review", "validation_state": "VALIDATED", "specification_id": "spec-2", "function_name": "agg"},
        ]
        res_diff_specs = analyze_provenance_graph(diff_specs, [])
        self.assertFalse(res_diff_specs["has_conflicts"])
        self.assertEqual(res_diff_specs["contradictions"], [])
        self.assertEqual(res_diff_specs["unscoped_potential_disagreements"], [])

        # 4. Different function names -> INCOMPATIBLE scope.
        diff_fns = [
            {"node_id": "c1", "node_type": "CONTRACT", "content": "Empty input returns 0.", "source": "a", "origin": "human_review", "validation_state": "VALIDATED", "function_name": "fn_a"},
            {"node_id": "c2", "node_type": "CONTRACT", "content": "Empty input throws std::invalid_argument.", "source": "b", "origin": "human_review", "validation_state": "VALIDATED", "function_name": "fn_b"},
        ]
        res_diff_fns = analyze_provenance_graph(diff_fns, [])
        self.assertFalse(res_diff_fns["has_conflicts"])
        self.assertEqual(res_diff_fns["contradictions"], [])

        # 5. Same specification and function -> genuine blocking contradiction.
        same_scope = [
            {"node_id": "c1", "node_type": "CONTRACT", "content": "Empty input returns 0.", "source": "a", "origin": "human_review", "validation_state": "VALIDATED", "specification_id": "spec-1", "function_name": "agg"},
            {"node_id": "c2", "node_type": "CONTRACT", "content": "Empty input throws std::invalid_argument.", "source": "b", "origin": "human_review", "validation_state": "VALIDATED", "specification_id": "spec-1", "function_name": "agg"},
        ]
        res_same = analyze_provenance_graph(same_scope, [])
        self.assertTrue(res_same["has_conflicts"])
        self.assertEqual(len(res_same["blocking_contradictions"]), 1)

    def test_counterfactual_challenges_identify_unresolved_ambiguity(self):
        spec = {
            "specification_id": "spec-cf-1",
            "function_name": "safe_average",
            "parameter_types": ["const std::vector<int>&"],
            "return_type": "int",
            "description": "Compute vector average including negative values and duplicates; handle empty vector.",
            "ambiguity_items": ["Specify empty input behavior."],
            "user_confirmed_decisions": [],
            "validation_state": "DRAFT",
        }
        evidence = [
            {"node_id": "req_root", "node_type": "REQUIREMENT", "validation_state": "VALIDATED", "specification_id": "spec-cf-1", "function_name": "safe_average", "content": "Specification root for empty input."},
            {"node_id": "ev1", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": "spec-cf-1", "function_name": "safe_average", "content": "Empty vector should return 0."},
            {"node_id": "ev2", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": "spec-cf-1", "function_name": "safe_average", "content": "Throw std::invalid_argument on empty array."},
            {"node_id": "ev_neg", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": "spec-cf-1", "function_name": "safe_average", "content": "Empty vector throws std::invalid_argument, not 0."},
            {"node_id": "ev_ambig", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": "spec-cf-1", "function_name": "safe_average", "content": "Either return 0 or throw std::invalid_argument."},
            {"node_id": "ev_foreign", "node_type": "CONTRACT", "validation_state": "VALIDATED", "specification_id": "OTHER_SPEC", "function_name": "safe_average", "content": "Empty vector returns 0."},
        ]
        relationships = [
            {"relationship_id": "r1", "source_node": "req_root", "target_node": "ev1", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED", "justification": "Supports returning zero."},
            {"relationship_id": "r2", "source_node": "req_root", "target_node": "ev2", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED", "justification": "Supports throwing exception."},
            {"relationship_id": "r3", "source_node": "req_root", "target_node": "ev_neg", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED", "justification": "Explicitly requires throwing instead of returning 0."},
            {"relationship_id": "r4", "source_node": "req_root", "target_node": "ev_ambig", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED", "justification": "Mentions both interpretations without resolving."},
        ]
        result = generate_counterfactual_challenges(spec, evidence, relationships=relationships)
        self.assertEqual(result["specification_status"], "UNRESOLVED")
        challenge_ids = {c["challenge_id"] for c in result["challenges"]}
        self.assertIn("CF-EMPTY-INPUT", challenge_ids)
        self.assertIn("CF-NEGATIVE-DOMAIN", challenge_ids)
        self.assertIn("CF-DUPLICATES", challenge_ids)
        empty_ch = next(c for c in result["challenges"] if c["challenge_id"] == "CF-EMPTY-INPUT")
        zero_ids = empty_ch["candidate_interpretations"][0]["supporting_evidence_ids"]
        throw_ids = empty_ch["candidate_interpretations"][1]["supporting_evidence_ids"]
        self.assertIn("ev1", zero_ids)
        self.assertNotIn("ev_neg", zero_ids)
        self.assertIn("ev_neg", throw_ids)
        self.assertNotIn("ev_ambig", zero_ids)
        self.assertNotIn("ev_ambig", throw_ids)
        cited = [eid for row in empty_ch["candidate_interpretations"] for eid in row["supporting_evidence_ids"]]
        self.assertNotIn("ev_foreign", cited)

    def test_oracletrust_50_scenario_5_baseline_evaluation(self):
        scenarios = build_labeled_oracletrust_scenarios()
        self.assertEqual(len(scenarios), 50)
        report = run_oracletrust_baseline_comparison()
        self.assertEqual(report["scenario_count"], 50)
        by_name = {row["baseline"]: row for row in report["baselines"]}
        self.assertEqual(
            set(by_name.keys()),
            {"existing_test_only", "documentation_only", "llm_only", "evidence_rule_basic", "oracletrust_complete"},
        )
        # Complete OracleTrust must strictly outperform naïve baselines on exact accuracy & false acceptance.
        complete = by_name["oracletrust_complete"]
        naive = by_name["existing_test_only"]
        llm = by_name["llm_only"]
        self.assertGreater(complete["exact_accuracy"], naive["exact_accuracy"])
        self.assertGreater(complete["exact_accuracy"], llm["exact_accuracy"])
        self.assertLess(complete["false_acceptance_rate"], naive["false_acceptance_rate"])
        self.assertGreater(complete["fault_contamination_detection"]["f1"], naive["fault_contamination_detection"]["f1"])


class OracleTrustSandboxExperimentTests(unittest.TestCase):
    def test_fault_contamination_experiment_buggy_vs_corrected(self):
        ready = (
            platform.system() == "Linux"
            and shutil.which("bwrap") is not None
            and shutil.which("systemd-run") is not None
            and getattr(os, "geteuid", lambda: 0)() != 0
            and find_cpp_compiler() is not None
        )
        if ready and os.getenv("VERISPEC_REQUIRE_SANDBOX_TESTS") != "1":
            try:
                probe = subprocess.run(
                    ["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "/bin/true"],
                    capture_output=True, text=True, timeout=5, check=False, shell=False,
                )
                ready = probe.returncode == 0
            except OSError:
                ready = False
        if not ready:
            self.skipTest("requires verified Linux bubblewrap sandbox")
        spec = {
            "specification_id": "spec-fc-1",
            "function_name": "clamp_zero",
            "parameter_types": ["int"],
            "return_type": "int",
        }
        # Buggy returns x even when x < 0; corrected returns 0 when x < 0.
        buggy = "int clamp_zero(int x) { return x; }"
        corrected = "int clamp_zero(int x) { return x < 0 ? 0 : x; }"
        legacy_fault_enforcing_cases = [{"case_id": "c1", "arguments": [-5], "expected": -5}]

        unreviewed = run_fault_contamination_experiment(
            specification=spec,
            buggy_source=buggy,
            corrected_source=corrected,
            cases=legacy_fault_enforcing_cases,
            independent_contract_reviewed=False,
        )
        self.assertEqual(unreviewed["status"], "COMPLETED")
        self.assertEqual(unreviewed["classification"], "SUSPECTED_FAULT_ENFORCING")

        reviewed = run_fault_contamination_experiment(
            specification=spec,
            buggy_source=buggy,
            corrected_source=corrected,
            cases=legacy_fault_enforcing_cases,
            independent_contract_reviewed=True,
            contract_evidence_id="contract-1",
        )
        self.assertEqual(reviewed["status"], "COMPLETED")
        self.assertEqual(reviewed["classification"], "CONFIRMED_FAULT_ENFORCING")


if __name__ == "__main__":
    unittest.main()
