# Development guide

Python sources are under `src/verispec`; request and response schemas are in `schemas.py`. Keep inference on loopback, preserve provenance fields, use explicit states, and fail closed when a security boundary is missing. Add regression cases under `tests` for each fixed defect. Native analysis lives under `native/ast_lock`; the frontend is Vite/React/TypeScript under `frontend`.

Changes to verification claims must update the code, receipt schema, docs, and tests together. Never call an inferred claim validated without an explicit review action. Do not report compile success as behavior correctness. For dependency updates, record resolved versions and license/provenance information; model files stay outside the repository.
