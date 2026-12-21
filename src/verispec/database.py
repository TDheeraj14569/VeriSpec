from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 6


SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_meta(version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS specifications(
  id TEXT PRIMARY KEY, title TEXT NOT NULL, content_json TEXT NOT NULL,
  content_hash TEXT NOT NULL, origin TEXT NOT NULL, version INTEGER NOT NULL,
  created_at TEXT NOT NULL, validation_state TEXT NOT NULL DEFAULT 'REQUIRES_REVIEW',
  reviewer TEXT, review_note TEXT, reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_specifications_created ON specifications(created_at);
CREATE TABLE IF NOT EXISTS evidence_nodes(
  id TEXT PRIMARY KEY, node_type TEXT NOT NULL, content TEXT NOT NULL, source TEXT NOT NULL,
  source_path TEXT, line_reference TEXT, content_hash TEXT NOT NULL, version TEXT,
  created_at TEXT NOT NULL, origin TEXT NOT NULL, validation_state TEXT NOT NULL,
  metadata_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_type ON evidence_nodes(node_type);
CREATE INDEX IF NOT EXISTS idx_evidence_hash ON evidence_nodes(content_hash);
CREATE INDEX IF NOT EXISTS idx_evidence_created ON evidence_nodes(created_at);
CREATE TABLE IF NOT EXISTS evidence_relationships(
  id TEXT PRIMARY KEY, source_node TEXT NOT NULL REFERENCES evidence_nodes(id) ON DELETE CASCADE,
  target_node TEXT NOT NULL REFERENCES evidence_nodes(id) ON DELETE CASCADE,
  relationship_type TEXT NOT NULL, justification TEXT NOT NULL, evidence_reference TEXT,
  validation_state TEXT NOT NULL, created_at TEXT NOT NULL,
  reviewer TEXT, review_note TEXT, reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_relationship_source ON evidence_relationships(source_node);
CREATE INDEX IF NOT EXISTS idx_relationship_target ON evidence_relationships(target_node);
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY, state TEXT NOT NULL, request_json TEXT NOT NULL,
  result_json TEXT, error TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  progress_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_state_created ON jobs(state, created_at);
CREATE TABLE IF NOT EXISTS receipts(
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES jobs(id), status TEXT NOT NULL,
  receipt_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receipts_task_created ON receipts(task_id, created_at);
CREATE TABLE IF NOT EXISTS artifact_replays(
  id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id),
  receipt_id TEXT NOT NULL REFERENCES receipts(id), artifact_sha256 TEXT NOT NULL,
  result_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifact_replays_job ON artifact_replays(job_id, created_at);
CREATE TABLE IF NOT EXISTS benchmark_runs(
  id TEXT PRIMARY KEY, results_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS repositories(
  id TEXT PRIMARY KEY, path TEXT NOT NULL, mode TEXT NOT NULL,
  file_count INTEGER NOT NULL, index_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oracle_analyses(
  id TEXT PRIMARY KEY, analysis_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS test_runs(
  id TEXT PRIMARY KEY, specification_id TEXT REFERENCES specifications(id), mode TEXT NOT NULL,
  status TEXT NOT NULL, result_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_test_runs_spec ON test_runs(specification_id, created_at);
CREATE TABLE IF NOT EXISTS proof_checks(
  id TEXT PRIMARY KEY, specification_id TEXT REFERENCES specifications(id), status TEXT NOT NULL,
  result_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS counterexamples(
  id TEXT PRIMARY KEY, specification_id TEXT REFERENCES specifications(id),
  test_run_id TEXT REFERENCES test_runs(id), implementation_hash TEXT NOT NULL,
  original_json TEXT NOT NULL, reduced_json TEXT NOT NULL, result_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS repair_runs(
  id TEXT PRIMARY KEY, specification_id TEXT REFERENCES specifications(id), status TEXT NOT NULL,
  history_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_run_metrics(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tool TEXT NOT NULL, duration_seconds REAL NOT NULL,
  memory_peak_bytes INTEGER, status TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_metrics ON tool_run_metrics(tool, created_at);
CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, fields_json TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at);
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10, isolation_level="IMMEDIATE")
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(SCHEMA)
            row = connection.execute("SELECT version FROM schema_meta LIMIT 1").fetchone()
            if row is None:
                connection.execute("INSERT INTO schema_meta(version) VALUES (?)", (SCHEMA_VERSION,))
            elif row["version"] > SCHEMA_VERSION:
                raise RuntimeError("Database schema is newer than this VeriSpec build.")
            elif row["version"] < SCHEMA_VERSION:
                columns = {column["name"] for column in connection.execute("PRAGMA table_info(evidence_relationships)")}
                for name in ("reviewer", "review_note", "reviewed_at"):
                    if name not in columns:
                        connection.execute(f"ALTER TABLE evidence_relationships ADD COLUMN {name} TEXT")
                job_columns = {column["name"] for column in connection.execute("PRAGMA table_info(jobs)")}
                if "progress_json" not in job_columns:
                    connection.execute("ALTER TABLE jobs ADD COLUMN progress_json TEXT")
                spec_columns = {column["name"] for column in connection.execute("PRAGMA table_info(specifications)")}
                if "validation_state" not in spec_columns:
                    connection.execute("ALTER TABLE specifications ADD COLUMN validation_state TEXT NOT NULL DEFAULT 'REQUIRES_REVIEW'")
                for name in ("reviewer", "review_note", "reviewed_at"):
                    if name not in spec_columns:
                        connection.execute(f"ALTER TABLE specifications ADD COLUMN {name} TEXT")
                connection.execute("UPDATE schema_meta SET version = ?", (SCHEMA_VERSION,))

    def audit(self, event: str, fields: dict[str, Any]) -> None:
        from datetime import datetime
        with self.connect() as connection:
            connection.execute(
                "INSERT INTO audit_logs(event, fields_json, created_at) VALUES (?, ?, ?)",
                (event, json.dumps(fields, sort_keys=True), datetime.now(UTC).isoformat()),
            )
