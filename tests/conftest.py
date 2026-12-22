"""Pytest configuration for VeriSpec."""

import os

os.environ.setdefault("VERISPEC_TESTING", "1")
# Avoid spurious 503/BLOCKED rejections on tests mocking compilation/pipeline when host RAM is busy.
os.environ.setdefault("VERISPEC_MIN_AVAILABLE_MEMORY_BYTES", "67108864")
