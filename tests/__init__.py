"""VeriSpec test package initialization."""

import os

# Enable test host and in-memory TestClient allowances for unittest/pytest runs
# without relaxing production TrustedHost defaults when served normally.
os.environ.setdefault("VERISPEC_TESTING", "1")
