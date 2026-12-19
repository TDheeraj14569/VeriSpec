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


class CliBindTests(unittest.TestCase):
    def test_serve_refuses_non_loopback_without_flag(self):
        with mock.patch("verispec.cli.uvicorn.run") as run:
            code = cli_main(["serve", "--host", "0.0.0.0"])
        self.assertEqual(code, 2)
        run.assert_not_called()

    def test_serve_allows_non_loopback_with_explicit_flag(self):
        with mock.patch("verispec.cli.uvicorn.run") as run:
            code = cli_main(["serve", "--host", "0.0.0.0", "--allow-remote"])
        self.assertEqual(code, 0)
        run.assert_called_once()


if __name__ == "__main__":
    unittest.main()
