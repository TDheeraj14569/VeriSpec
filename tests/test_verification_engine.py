from __future__ import annotations

import unittest

from verispec.expressions import ExpressionError, to_cpp_expression
from verispec.minimizer import minimize_test_case
from verispec.proofcraft import check_integer_property
from verispec.repair import bounded_repair, rollback_revision
from verispec.resources import ResourceCoordinator
from verispec.testoracle import (TestOracleError, build_property_harness, build_unit_harness,
                                 generate_integer_examples)
from verispec.veribench_tasks import TASKS, build_generation_prompt, generate_argument_sets


SPEC = {"function_name": "sum", "parameter_types": ["int", "int"], "return_type": "int",
        "content_hash": "a" * 64}


class RestrictedExpressionTests(unittest.TestCase):
    def test_chained_comparisons_are_supported(self):
        self.assertEqual(to_cpp_expression("0 <= arg0 < 10", {"arg0"}), "((0 <= arg0) && (arg0 < 10))")

    def test_calls_and_unknown_symbols_are_rejected(self):
        with self.assertRaises(ExpressionError):
            to_cpp_expression("__import__('os').system('whoami')", set())
        with self.assertRaises(ExpressionError):
            to_cpp_expression("result == secret", {"result"})


class TestOracleConstructionTests(unittest.TestCase):
    def test_unit_harness_uses_nonce_and_rejects_wrong_argument_types(self):
        harness, nonce = build_unit_harness(SPEC, [{"case_id": "one", "arguments": [2, 3], "expected": 5}])
        self.assertIn(f"VSPEC_{nonce}_0_PASS", harness)
        self.assertIn("int main()", harness)
        with self.assertRaises(TestOracleError):
            build_unit_harness(SPEC, [{"case_id": "bad", "arguments": ["injected", 3], "expected": 5}])

    def test_hypothesis_examples_are_seed_reproducible_and_property_source_is_safe(self):
        ranges = [{"minimum": -8, "maximum": 8}, {"minimum": -8, "maximum": 8}]
        first = generate_integer_examples(ranges, examples=24, seed=91)
        second = generate_integer_examples(ranges, examples=24, seed=91)
        self.assertEqual(first, second)
        harness, _ = build_property_harness(SPEC, first, "result == arg0 + arg1")
        self.assertIn("sum(vs_arg0_0, vs_arg1_0)", harness)
        with self.assertRaises(TestOracleError):
            build_property_harness(SPEC, first, "result == system('whoami')")


class ProofCraftTests(unittest.TestCase):
    def test_integer_property_proof_and_counterexample(self):
        verified = check_integer_property(requirement="Positive successor", property_expression="x + 1 > x",
                                          variable_names=["x"])
        self.assertEqual(verified["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")
        counterexample = check_integer_property(requirement="Always positive", property_expression="x > 0",
                                                variable_names=["x"])
        self.assertEqual(counterexample["status"], "COUNTEREXAMPLE_FOUND")
        self.assertIn("scope", verified)

    def test_unreviewed_assumptions_prevent_proof(self):
        result = check_integer_property(requirement="Positive", property_expression="x > 0",
            variable_names=["x"], assumptions=["x > 0"], assumptions_validated=False)
        self.assertEqual(result["status"], "INCONCLUSIVE")


class MinimizerAndRepairTests(unittest.TestCase):
    def test_minimizer_preserves_failure_class(self):
        initial = {"case_id": "large", "arguments": [997], "expected": 0}
        result = minimize_test_case(initial,
            lambda case: "assertion_failure" if case["arguments"][0] > 0 else None,
            attempt_budget=100)
        self.assertEqual(result["status"], "REDUCED")
        self.assertEqual(result["reduced_case"]["arguments"], [1])
        self.assertEqual(result["failure_class"], "assertion_failure")

    def test_repair_is_bounded_and_rollback_exports_without_mutation(self):
        initial = "int sum(int a, int b) { return a - b; }"
        candidates = ["int sum(int a, int b) { return a + b; }"]
        calls = {"count": 0}

        def test_candidate(source: str) -> dict:
            return {"status": "PASS" if "a + b" in source else "FAILED"}

        def generate_candidate(previous: str, failure: dict, attempt: int) -> dict:
            calls["count"] += 1
            return {"source_code": candidates[0], "patch_summary": "Use addition"}

        result = bounded_repair(specification=SPEC, source=initial, max_attempts=3,
                                test_candidate=test_candidate, generate_candidate=generate_candidate)
        exported = rollback_revision(result, 0)
        self.assertEqual(result["status"], "REPAIRED")
        self.assertLessEqual(calls["count"], 3)
        self.assertEqual(exported["source_code"], initial)
        self.assertEqual(initial, "int sum(int a, int b) { return a - b; }")


class ResourceCoordinatorTests(unittest.TestCase):
    def test_resource_measurements_are_finalized(self):
        coordinator = ResourceCoordinator(max_parallel=1, minimum_available_bytes=0)
        with coordinator.track("small-test") as metrics:
            self.assertEqual(coordinator.state()["active_verifications"], 1)
        self.assertEqual(coordinator.state()["active_verifications"], 0)
        self.assertGreaterEqual(metrics["elapsed_seconds"], 0)


class VeriBenchCorpusTests(unittest.TestCase):
    def test_candidate_corpus_has_40_tasks_and_separated_splits(self):
        self.assertEqual(len(TASKS), 40)
        self.assertEqual(len({task["task_id"] for task in TASKS}), 40)
        self.assertEqual(sum(task["split"] == "development" for task in TASKS), 20)
        self.assertEqual(sum(task["split"] == "validation" for task in TASKS), 10)
        self.assertEqual(sum(task["split"] == "held_out" for task in TASKS), 10)

    def test_task_generators_are_seeded_and_prompts_exclude_oracles(self):
        for task in TASKS:
            self.assertEqual(generate_argument_sets(task), generate_argument_sets(task))
            prompt = build_generation_prompt(task)
            self.assertIn(task["specification"]["function_name"], prompt)
            self.assertNotIn(task["reference_source"], prompt)
            self.assertNotIn(task["known_buggy_source"], prompt)
            self.assertNotIn(task["corrected_source"], prompt)
            self.assertNotIn("hidden_cases", prompt)


if __name__ == "__main__":
    unittest.main()
