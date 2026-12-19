# Third-Party Notices

VeriSpec itself is MIT-licensed (see `LICENSE`). It uses, bundles, or downloads the components below.
Each component keeps its own license; verify the exact version you install before redistributing.

| Component | How VeriSpec uses it | License |
| :--- | :--- | :--- |
| Qwen2.5-Coder-7B-Instruct (GGUF) | Local model weights, downloaded by the user (not bundled) | Apache-2.0 (`licenses/Qwen-Apache-2.0.txt`) |
| RapidCheck | Property-testing headers and prebuilt library under `third_party/rapidcheck/` | BSD-2-Clause (`licenses/rapidcheck-copyright.txt`) |
| llama.cpp | Local inference server, installed by the user (not bundled) | MIT |
| LLVM / Clang (LibTooling) | Native AST-Lock extractor links against the system install | Apache-2.0 with LLVM Exceptions |
| Z3 (`z3-solver`) | ProofCraft restricted integer/array-bound checks | MIT |
| FastAPI, Starlette, Uvicorn, Pydantic | API server and validation | MIT / BSD-3-Clause |
| Hypothesis | Generated property test inputs | MPL-2.0 |
| React, React DOM | Frontend studio | MIT |
| Cytoscape.js | Evidence graph visualization | MIT |
| Lucide | Frontend icons | ISC |
| Bubblewrap | Sandbox isolation, invoked from the system install | LGPL-2.0-or-later |

The authoritative license text for Python and npm dependencies is the one shipped in each installed package.
Regenerate this table whenever dependencies change (`pip-licenses`, `npx license-checker`).
