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
        val_task = next(t for t in TASKS if t["task_id"] == "VS-V01")
        probe = _build_contamination_probe(val_task)
        self.assertTrue(probe["contaminated"])
        self.assertIsNotNone(probe["untrusted_probe"])

        self.assertEqual(_p95([1.0, 2.0, 3.0, 4.0, 10.0]), 10.0)
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "rows.csv"
            svg_path = Path(tmp) / "chart.svg"
            _write_csv(csv_path, [{"config": "G", "score": 0.9}])
            _write_bar_svg(svg_path, "Test Chart", [("G", 90.0)])
            self.assertIn("config,score", csv_path.read_text(encoding="utf-8"))
            self.assertIn("<svg", svg_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
