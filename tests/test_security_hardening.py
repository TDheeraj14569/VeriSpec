"""Security hardening tests covering TrustedHost, foreign Origin CSRF protection, and CLI remote bind checks."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("VERISPEC_TESTING", "1")

from fastapi.testclient import TestClient

from verispec.api import create_app
from verispec.cli import main as cli_main


class HostAndOriginHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.client = TestClient(create_app(Path(self.tmp.name) / "db.sqlite3"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_unknown_host_header_is_rejected(self):
        response = self.client.get("/api/v1/health", headers={"Host": "evil.example.com"})
        self.assertEqual(response.status_code, 400)

    def test_loopback_host_is_accepted(self):
        response = self.client.get("/api/v1/health", headers={"Host": "127.0.0.1:8000"})
        self.assertEqual(response.status_code, 200)

    def test_cross_origin_write_is_rejected(self):
        response = self.client.post(
            "/api/v1/specifications", json={}, headers={"Origin": "http://evil.example.com"}
        )
        self.assertEqual(response.status_code, 403)

    def test_dev_server_origin_is_not_blocked_by_origin_check(self):
        response = self.client.post(
            "/api/v1/specifications", json={}, headers={"Origin": "http://127.0.0.1:5173"}
        )
        self.assertNotEqual(response.status_code, 403)

    def test_production_mode_rejects_testserver_host_when_testing_env_unset(self):
        with mock.patch.dict(os.environ, {"VERISPEC_TESTING": "0"}):
            prod_client = TestClient(create_app(Path(self.tmp.name) / "prod.sqlite3"))
            response = prod_client.get("/api/v1/health")
        self.assertEqual(response.status_code, 400)


    def test_ipv6_loopback_origin_is_accepted_and_foreign_rejected(self):
        good = self.client.post(
            "/api/v1/specifications", json={}, headers={"Origin": "http://[::1]:5173"}
        )
        self.assertEqual(good.status_code, 422)
        bad = self.client.post(
            "/api/v1/specifications", json={}, headers={"Origin": "http://[::2]:5173"}
        )
        self.assertEqual(bad.status_code, 403)

    def test_operator_token_protects_execution_routes_and_fault_experiment_binds_spec(self):
        with TestClient(create_app(Path(self.tmp.name) / "op_db.sqlite3")) as client:
            created = client.post("/api/v1/specifications", json={
                "title": "clamp_nonneg", "description": "Clamp nonneg", "function_name": "clamp_nonneg",
                "parameter_types": ["int"], "return_type": "int", "output_contract": "x < 0 ? 0 : x",
            }).json()["specification"]
            other = client.post("/api/v1/specifications", json={
                "title": "other_fn", "description": "Other fn", "function_name": "other_fn",
                "parameter_types": ["int"], "return_type": "int", "output_contract": "x",
            }).json()["specification"]
            client.post(f"/api/v1/specifications/{created['specification_id']}/validate", json={
                "reviewer": "LeadQA", "review_note": "Approved clamp_nonneg for fault scope check",
            })
            foreign_contract = client.post("/api/v1/oracletrust/evidence", json={
                "node_type": "CONTRACT",
                "content": "other_fn(-5) returns -5",
                "source": "review",
                "origin": "human_review",
                "metadata": {"specification_id": other["specification_id"], "function_name": "other_fn"},
            }).json()
            client.post(f"/api/v1/oracletrust/evidence/{foreign_contract['node_id']}/validate", json={
                "reviewer": "LeadQA", "review_note": "Approved for other_fn only",
            })

            with mock.patch.dict(os.environ, {"VERISPEC_OPERATOR_TOKEN": "top-secret-op"}, clear=False):
                denied_job = client.post("/api/v1/jobs", json={"request": "implement clamp"})
                self.assertEqual(denied_job.status_code, 403)
                denied_cpp = client.post("/api/v1/verification/cpp", json={"source": "int main(){return 0;}"})
                self.assertEqual(denied_cpp.status_code, 403)
                exp = client.post(
                    "/api/v1/oracletrust/fault-experiment",
                    headers={"X-VeriSpec-Operator-Token": "top-secret-op"},
                    json={
                        "specification_id": created["specification_id"],
                        "buggy_source": "int clamp_nonneg(int x) { return x; }",
                        "corrected_source": "int clamp_nonneg(int x) { return x < 0 ? 0 : x; }",
                        "cases": [{"case_id": "c1", "arguments": [-5], "expected": -5}],
                        "independent_contract_node_id": foreign_contract["node_id"],
                    },
                )
                self.assertEqual(exp.status_code, 201, exp.text)
                body = exp.json()
                self.assertFalse(body.get("contract_scope_matched"))
                self.assertIsNone(body.get("contract_evidence_id"))


class CliBindTests(unittest.TestCase):
    def test_serve_refuses_non_loopback_without_flag(self):
        with mock.patch("verispec.cli.uvicorn.run") as run:
            code = cli_main(["serve", "--host", "0.0.0.0"])
        self.assertEqual(code, 2)
        run.assert_not_called()

    def test_serve_refuses_allow_remote_without_operator_token(self):
        with mock.patch.dict(os.environ, {"VERISPEC_OPERATOR_TOKEN": ""}, clear=False), \
             mock.patch("verispec.cli.uvicorn.run") as run:
            code = cli_main(["serve", "--host", "0.0.0.0", "--allow-remote"])
        self.assertEqual(code, 2)
        run.assert_not_called()

    def test_serve_allows_non_loopback_with_explicit_flag_and_token(self):
        with mock.patch.dict(os.environ, {"VERISPEC_OPERATOR_TOKEN": "remote-secret-token"}, clear=False), \
             mock.patch("verispec.cli.uvicorn.run") as run:
            code = cli_main(["serve", "--host", "0.0.0.0", "--allow-remote"])
        self.assertEqual(code, 0)
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
