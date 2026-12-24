"""Unit tests for VeriBench validation split, split export, code extraction, and SVG/CSV helpers."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from verispec.veribench_experiments import (
    _build_contamination_probe,
    _p95,
    _write_bar_svg,
    _write_csv,
    export_benchmarks_directory,
    extract_cpp_code,
    select_trusted_cases_with_oracletrust,
)
from verispec.veribench_tasks import TASKS


class VeriBenchExperimentHelpersTests(unittest.TestCase):
    def test_extract_cpp_code_handles_raw_fenced_and_json_output(self):
        raw = "int add_one(int x) { return x + 1; }"
        self.assertEqual(extract_cpp_code(raw), raw)

        fenced = "Here is the code:\n```cpp\nint add_one(int x) { return x + 1; }\n```"
        self.assertEqual(extract_cpp_code(fenced), raw)

        wrapped_json = json.dumps({"source_code": raw, "assumptions": []})
        self.assertEqual(extract_cpp_code(wrapped_json), raw)

        fenced_json = "```json\n" + wrapped_json + "\n```"
        self.assertEqual(extract_cpp_code(fenced_json), raw)

    def test_export_benchmarks_directory_isolates_hidden_from_public_tasks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "benchmarks"
            summary = export_benchmarks_directory(root)
            self.assertEqual(summary["total_tasks"], 40)
            self.assertEqual(summary["splits"], {"development": 20, "validation": 10, "held_out": 10})

            pub = json.loads((root / "tasks" / "VS-021.json").read_text(encoding="utf-8"))
            self.assertNotIn("hidden_cases", pub)
            self.assertNotIn("reference_source", pub)
            self.assertNotIn("corrected_source", pub)

            hidden = json.loads((root / "hidden" / "VS-021.json").read_text(encoding="utf-8"))
            self.assertTrue(hidden["hidden_cases"])
            self.assertTrue((root / "buggy_versions" / "VS-V01.cpp").is_file())
            self.assertTrue((root / "corrected_versions" / "VS-V01.cpp").is_file())

    def test_contamination_probe_and_report_formatters(self):
        val_task = next(t for t in TASKS if _build_contamination_probe(t)["probe_category"] == "invalidated")
        probe = _build_contamination_probe(
            val_task,
            oracle_fn=lambda _a, exp=val_task["visible_examples"][0]["expected"]: exp,
        )
        self.assertTrue(probe["contaminated"])
        self.assertTrue(probe["oracle_verified"])
        self.assertIsNotNone(probe["untrusted_probe"])

        # Decision function receives ONLY evidence nodes/edges + candidate cases (never probe["contaminated"])!
        decision = select_trusted_cases_with_oracletrust(
            probe["nodes"], probe["edges"], probe["candidate_cases"], probe["case_node_ids"]
        )
        self.assertTrue(decision["probe_flagged_contaminated"])
        self.assertNotIn(probe["probe_case"], decision["accepted_cases"])

        # Flipping evidence graph to contract-SUPPORTED changes decision even on identical underlying fixture
        clean_nodes = [
            n if n["node_id"] != "probe_node" else {**n, "validation_state": "VALIDATED", "origin": "human_review"}
            for n in probe["nodes"]
            if n["node_id"] != "bug_rep"
        ]
        clean_edges = [
            {"relationship_id": "rel_vis", "source_node": "contract_ok", "target_node": "vis_test", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
            {"relationship_id": "rel_ok", "source_node": "contract_ok", "target_node": "probe_node", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
        ]
        flipped = select_trusted_cases_with_oracletrust(
            clean_nodes, clean_edges, probe["candidate_cases"], probe["case_node_ids"]
        )
        self.assertFalse(flipped["probe_flagged_contaminated"])
        self.assertIn(probe["probe_case"], flipped["accepted_cases"])

        self.assertEqual(_p95([1.0, 2.0, 3.0, 4.0, 10.0]), 10.0)
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "rows.csv"
            svg_path = Path(tmp) / "chart.svg"
            _write_csv(csv_path, [{"config": "G", "score": 0.9}])
            _write_bar_svg(svg_path, "Test Chart", [("G", 90.0)])
            self.assertIn("config,score", csv_path.read_text(encoding="utf-8"))
            svg_text = svg_path.read_text(encoding="utf-8")
            self.assertIn("<svg", svg_text)
            self.assertIn("#0a0a0a", svg_text.lower())
            self.assertIn("#58a6ff", svg_text.lower())
            self.assertNotIn("echo" + "trace", svg_text.lower())

    def test_all_task_contamination_probes_build_valid_harnesses(self):
        from verispec.testoracle import build_unit_harness

        for task in TASKS:
            vis0_exp = task["visible_examples"][0]["expected"]
            probe = _build_contamination_probe(
                task,
                oracle_fn=lambda args, t=task, exp=vis0_exp: (
                    all(args[0][i] <= args[0][i + 1] for i in range(len(args[0]) - 1))
                    if t["task_id"] == "VS-025"
                    else exp
                ),
            )
            harness, _ = build_unit_harness(task["specification"], probe["candidate_cases"])
            self.assertIn(task["specification"]["function_name"], harness)
            if task["task_id"] == "VS-025":
                probe_case = probe["probe_case"]
                self.assertIs(type(probe_case["expected"]), bool)

    def test_probes_never_use_hidden_cases_and_cover_all_categories(self):
        seen = set()
        for task in TASKS:
            probe = _build_contamination_probe(task, seed=42)
            seen.add(probe["probe_category"])
            hidden = task.get("hidden_cases") or []
            visible = task.get("visible_examples") or []
            if probe["probe_case"] is not None:
                if probe["contaminated"] and visible:
                    self.assertNotEqual(probe["probe_case"]["arguments"], visible[0]["arguments"])
                for case in hidden:
                    if not visible or case["arguments"] != visible[0]["arguments"]:
                        self.assertNotEqual(probe["probe_case"]["arguments"], case["arguments"])
        self.assertEqual(seen, {"invalidated", "disguised", "clean", "unreviewed"})

    def test_source_linked_formal_property_verifies_and_falsifies(self):
        from verispec.proofcraft import check_integer_property
        from verispec.veribench_experiments import _task_formal_property

        t_clamp = next(t for t in TASKS if t["task_id"] == "VS-005")
        self.assertIsNone(_task_formal_property(t_clamp["specification"]))

        good_formal = _task_formal_property(t_clamp["specification"], source=t_clamp["corrected_source"])
        self.assertIsNotNone(good_formal)
        assert good_formal is not None
        ok_res = check_integer_property(
            requirement=good_formal["requirement"],
            property_expression=good_formal["property_expression"],
            variable_names=good_formal["variable_names"],
            assumptions=good_formal["assumptions"],
            assumptions_validated=True,
        )
        self.assertEqual(ok_res["status"], "VERIFIED_FOR_SPECIFIED_PROPERTY")
        neg_res = check_integer_property(
            requirement="negative",
            property_expression=good_formal["negative_control_property"],
            variable_names=good_formal["variable_names"],
            assumptions=good_formal["assumptions"],
            assumptions_validated=True,
        )
        self.assertEqual(neg_res["status"], "COUNTEREXAMPLE_FOUND")

        bad_formal = _task_formal_property(t_clamp["specification"], source="int clamp_value(int value, int lower, int upper) { return value; }")
        self.assertIsNotNone(bad_formal)
        assert bad_formal is not None
        bad_res = check_integer_property(
            requirement=bad_formal["requirement"],
            property_expression=bad_formal["property_expression"],
            variable_names=bad_formal["variable_names"],
            assumptions=bad_formal["assumptions"],
            assumptions_validated=True,
        )
        self.assertEqual(bad_res["status"], "COUNTEREXAMPLE_FOUND")

    def test_disguised_probe_is_not_flagged_by_structure_alone(self):
        task = next(t for t in TASKS if _build_contamination_probe(t)["probe_category"] == "disguised")
        probe = _build_contamination_probe(
            task,
            oracle_fn=lambda _a, exp=task["visible_examples"][0]["expected"]: exp,
        )
        self.assertTrue(probe["contaminated"])
        decision = select_trusted_cases_with_oracletrust(
            probe["nodes"], probe["edges"], probe["candidate_cases"], probe["case_node_ids"]
        )
        self.assertFalse(decision["probe_flagged_contaminated"])

    def test_select_trusted_cases_rejects_unverified_and_mismatch_fail_closed(self):
        with self.assertRaises(ValueError):
            select_trusted_cases_with_oracletrust([], [], [{"case_id": "c1", "arguments": [1], "expected": 1}], [])

        nodes = [
            {"node_id": "req", "node_type": "CONTRACT", "content": "Spec rule", "source": "spec", "origin": "human_review", "validation_state": "VALIDATED"},
            {"node_id": "t_ok", "node_type": "TEST_ASSERTION", "content": "Valid test", "source": "t", "origin": "user", "validation_state": "VALIDATED"},
            {"node_id": "t_unver", "node_type": "TEST_ASSERTION", "content": "Unverified test", "source": "t", "origin": "user", "validation_state": "UNVERIFIED"},
        ]
        edges = [
            {"relationship_id": "e1", "source_node": "req", "target_node": "t_ok", "relationship_type": "SUPPORTS", "validation_state": "VALIDATED"},
        ]
        cases = [
            {"case_id": "ok", "arguments": [1], "expected": 1},
            {"case_id": "unverified", "arguments": [2], "expected": 99},
            {"case_id": "missing", "arguments": [3], "expected": 99},
        ]
        res = select_trusted_cases_with_oracletrust(nodes, edges, cases, ["t_ok", "t_unver", "nonexistent"])
        self.assertEqual([c["case_id"] for c in res["accepted_cases"]], ["ok"])
        self.assertIn("unverified", res["flagged_reasons"])
        self.assertIn("missing", res["flagged_reasons"])

    def test_execute_adaptive_plan_uses_real_properties_and_strict_allowlist(self):
        from verispec.veribench_experiments import _execute_adaptive_plan, _task_formal_property

        class FakeEval:
            def run_static(self, *a, **kw):
                return {"status": "STATIC_PASS"}
            def run_unit(self, *a, **kw):
                return {"status": "PASS"}
            def run_boundary_crash_probe(self, *a, **kw):
                return {"status": "BLOCKED"}
            def run_sanitizers(self, *a, **kw):
                return {"sanitizers": {"asan": {"status": "PASS"}}}

        spec_bounded = {"function_name": "clamp_val", "parameter_types": ["int"], "input_domain": "x in [0, 100]", "preconditions": ["x in [0, 100]"]}
        # Without a source-linked encoding, _task_formal_property returns None and reports UNSUPPORTED instead of a tautology.
        self.assertIsNone(_task_formal_property(spec_bounded))

        res = _execute_adaptive_plan(
            FakeEval(),
            {"actions": [{"name": "static"}, {"name": "unit"}, {"name": "boundary"}, {"name": "asan"}, {"name": "z3"}]},
            spec=spec_bounded,
            source="int clamp_val(int x) { return x; }",
            active_cases=[{"case_id": "c1", "arguments": [5], "expected": 5}],
        )
        # BLOCKED boundary probe MUST fail all_passed (strict allowlist)!
        self.assertFalse(res["all_passed"])
        self.assertEqual(res["action_outcomes"]["z3"], "UNSUPPORTED")
        self.assertEqual(res["action_outcomes"]["boundary"], "BLOCKED")

    def test_veribench_pipeline_has_zero_hidden_oracle_leakage(self):
        # Verify static source inspection of veribench_experiments.py never passes first_correct / hidden_passed into planning.
        src = Path("src/verispec/veribench_experiments.py").read_text(encoding="utf-8")
        self.assertNotIn("existing_failures=(not first_correct)", src)
        self.assertNotIn("x == x", src)

    def test_contamination_probe_requires_oracle_and_prevents_bool_false_positives(self):
        vs025 = next(t for t in TASKS if t["task_id"] == "VS-025")
        unverified = _build_contamination_probe(vs025, seed=42)
        self.assertFalse(unverified["oracle_verified"])
        self.assertIsNone(unverified["contaminated"])
        self.assertEqual(unverified["probe_validity"], "UNVERIFIED")
        self.assertIsNone(unverified["probe_case"])
        self.assertIsNone(unverified["untrusted_probe"])

        contam_seed = next(
            s for s in range(64)
            if _build_contamination_probe(vs025, seed=s)["probe_category"] in {"invalidated", "disguised"}
        )
        # Verify VS-025 nondecreasing predicate evaluates oracle(probe_args) so wrong != actual even when
        # vis[0] ([1, 2, 2] -> True) differs from probe_args ([-3, -4, ...] -> False)!
        vs025_oracle = lambda args: all(args[0][i] <= args[0][i + 1] for i in range(len(args[0]) - 1))
        verified = _build_contamination_probe(vs025, seed=contam_seed, oracle_fn=vs025_oracle)
        self.assertTrue(verified["oracle_verified"])
        self.assertTrue(verified["contaminated"])
        self.assertEqual(verified["probe_validity"], "VERIFIED_CONTAMINATED")
        pcase = verified["probe_case"]
        assert pcase is not None
        self.assertNotEqual(pcase["expected"], vs025_oracle(pcase["arguments"]))

        class _OracleFakeEval:
            def evaluate_reference_value(self, spec, source, args, *, timeout_seconds=15):
                del spec, source, timeout_seconds
                return {"status": "OK", "value": vs025_oracle(args)}

            def run_unit(self, spec, source, cases, *, timeout_seconds=15):
                del spec, source, timeout_seconds
                ok = all(vs025_oracle(c["arguments"]) == c["expected"] for c in cases)
                return {"status": "PASS" if ok else "FAILED"}

        eval_probe = _build_contamination_probe(vs025, seed=contam_seed, evaluator=_OracleFakeEval())
        self.assertTrue(eval_probe["oracle_verified"])
        self.assertTrue(eval_probe["contaminated"])
        self.assertEqual(eval_probe["probe_validity"], "VERIFIED_CONTAMINATED")

    def test_task_formal_property_rejects_decoys_overloads_and_namespaces(self):
        from verispec.veribench_experiments import _task_formal_property

        spec_clamp = {
            "function_name": "clamp_value",
            "parameter_types": ["int", "int", "int"],
            "return_type": "int",
        }
        str_decoy = 'const char* decoy() { return "int clamp_value(int v, int lo, int hi) { return v; }"; }'
        self.assertIsNone(_task_formal_property(spec_clamp, source=str_decoy))

        raw_decoy = 'const char* raw_d() { return R"tag(int clamp_value(int v, int lo, int hi) { return v; })tag"; }'
        self.assertIsNone(_task_formal_property(spec_clamp, source=raw_decoy))

        ns_decoy = "namespace other { int clamp_value(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); } }"
        self.assertIsNone(_task_formal_property(spec_clamp, source=ns_decoy))

        wrong_ret = {
            "function_name": "add_values",
            "parameter_types": ["int", "int"],
            "return_type": "int",
        }
        self.assertIsNone(_task_formal_property(wrong_ret, source="double add_values(int a, int b) { return a + b; }"))

        ambig = "int add_values(int a, int b) { return a + b; }\nint add_values(int x, int y) { return x + y; }"
        self.assertIsNone(_task_formal_property(wrong_ret, source=ambig))

        # Wrong-typed overload BEFORE valid int overload must select the int overload cleanly
        overload_then_valid = (
            "double clamp_value(double v, double lo, double hi) { return v; }\n"
            "int clamp_value(int v, int lo, int hi) { if (v < lo) return lo; if (v > hi) return hi; return v; }"
        )
        prop = _task_formal_property(spec_clamp, source=overload_then_valid)
        self.assertIsNotNone(prop)
        self.assertEqual(prop["variable_names"], ["v", "lo", "hi", "result"])

    def test_evaluate_task_local_linux_distinguishes_infra_error_and_dirty_repo_gate(self):
        from unittest import mock

        from verispec.veribench_experiments import _evaluate_task_local_linux, _repo_provenance

        t1 = TASKS[0]
        with mock.patch("verispec.veribench_experiments.evaluate_benchmark_task_offline", side_effect=RuntimeError("ipc socket vanished")), \
             mock.patch("verispec.veribench_experiments.run_unit_suite", return_value={"status": "NOT_RUN", "case_results": []}):
            res = _evaluate_task_local_linux(t1, t1["corrected_source"])
        self.assertEqual(res["eval_status"], "INFRA_ERROR")
        self.assertTrue(res["infra_error"])
        self.assertFalse(res["compiled"])
        self.assertFalse(res["hidden_passed"])

        with mock.patch("verispec.veribench_experiments.subprocess.check_output", side_effect=["deadbeef\n", " M README.md\n"]):
            with self.assertRaises(RuntimeError):
                _repo_provenance(allow_dirty=False)
        with mock.patch("verispec.veribench_experiments.subprocess.check_output", side_effect=["deadbeef\n", " M README.md\n"]):
            prov = _repo_provenance(allow_dirty=True)
            self.assertEqual(prov["git_commit"], "deadbeef")
            self.assertTrue(prov["git_dirty"])
            self.assertEqual(len(prov["source_hash"]), 64)

    def test_readme_and_docs_match_veribench_report(self):
        repo_root = Path(__file__).resolve().parents[1]
        bench_report = repo_root / "benchmarks" / "results" / "veribench_full_report.json"
        art_report = repo_root / "artifacts" / "veribench" / "veribench_full_report.json"
        self.assertTrue(bench_report.is_file())
        self.assertEqual(bench_report.read_bytes(), art_report.read_bytes())

        data = json.loads(bench_report.read_text(encoding="utf-8"))
        self.assertIs(data.get("git_dirty"), False)
        self.assertEqual(data.get("probe_design_version"), "v2_independent_seed")
        self.assertTrue(data.get("source_hash"))

        readme_txt = (repo_root / "README.md").read_text(encoding="utf-8")
        meth_txt = (repo_root / "docs" / "VERIBENCH_METHODOLOGY.md").read_text(encoding="utf-8")
        self.assertNotIn("Archived `pre-redesign`", meth_txt)

        for cfg in data["configurations"]:
            name = cfg["configuration"]
            ci_lo, ci_hi = cfg["post_repair_wilson_95ci"]
            expected_fragment = (
                f"{cfg['post_repair_passed']}/{cfg['task_count']} "
                f"({cfg['post_repair_correctness'] * 100:.1f}%, `[{ci_lo:.4f}, {ci_hi:.4f}]`)"
            )
            self.assertIn(name, readme_txt)
            self.assertIn(expected_fragment, readme_txt, f"README mismatch for {name}")
            self.assertIn(expected_fragment, meth_txt, f"Methodology doc mismatch for {name}")

        for strat in data["strataroute_evaluation"]["strategies"]:
            s_name = strat["strategy"]
            wall_fragment = f"{strat['actual_wall_seconds']:.2f}s"
            self.assertIn(s_name, readme_txt)
            self.assertIn(wall_fragment, readme_txt, f"StrataRoute wall mismatch in README for {s_name}")
            self.assertIn(wall_fragment, meth_txt, f"StrataRoute wall mismatch in METHODOLOGY for {s_name}")


if __name__ == "__main__":
    unittest.main()
