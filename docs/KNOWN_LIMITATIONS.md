# Documented Scope & Known Limitations

VeriSpec intentionally prioritizes empirical honesty over marketing overclaims:

1. **Windows Host vs Linux Sandbox**:
   - Windows hosts can run API orchestration, frontend UI, hardware detection, `llama.cpp` Vulkan GPU inference, trusted local RepoGraph indexing, Z3 ProofCraft, and native index checks.
   - Untrusted C++17 compilation, ASan/UBSan/TSan, RapidCheck, libFuzzer, Mutation testing, untrusted AST-Lock validation (`validate_generated_against_index`), and artifact replay are **fail-closed** (`BLOCKED` / `AST_UNAVAILABLE`) on Windows unless dispatched into WSL2 Ubuntu with verified `bubblewrap` and `systemd-run` user-scope support.
2. **OracleTrust Natural-Language Paraphrase Boundaries**:
   - Rule-based structural extraction in `oracletrust_engine.py` catches formal polarity contradictions, disjoint domain intervals, and conflicting `fn(args) == expected` assertions cleanly (verified across `oracletrust_eval.py`).
   - Indirect natural-language paraphrases (`OT-HARD-01..OT-HARD-05`) are documented non-lexical limits unless connected by explicit `CONTRADICTS` / `INVALIDATES` edges.
3. **AST-Lock & RepoGraph**:
   - Without `compile_commands.json` or full external project headers, Clang parses with conservative `-std=c++17` defaults.
   - RepoGraph's native/regex fallback (`verispec-indexer`) is explicitly labeled `reduced_lexical` / `reduced_lexical_native` and never claims full C++ overload resolution.
   - Full dynamic token-level semantic logit masking during decoding is out of scope.
4. **Mutation Testing (LLVM 21 Compatibility)**:
   - Upstream Mull does not support Clang/LLVM 21 on Ubuntu 26.04; VeriSpec provides an explicit 6-operator fallback mutator (`testoracle.py`) and notes that surviving mutants do not rule out equivalent mutants or missing oracle assertions.
5. **ProofCraft (Z3)**:
   - Formal checks prove ONLY specified mathematical integer and bounded array-index constraints (`0 <= idx < len`) under explicit assumptions; passing a Z3 check never implies arbitrary C++ memory safety or functional correctness.
6. **Speculative Decoding**:
   - Empirically measured at `1.0475x` (`12.50 vs 11.94 tok/s`) on Ryzen 7 8840HS / Radeon 780M Vulkan (`Qwen2.5-Coder-7B` + `0.5B` draft); disabled by default (`config/model.yaml`).
7. **Sandbox & Harness Threat Model Boundaries**:
   - User-namespace sandboxing (`bwrap --unshare-all` + `prlimit` + `systemd-run --user` scopes) strongly mitigates accidental & common hostile C++ abuses (network calls, fork bombs, output bombs, RAM exhaustion, parent FS writes), while `/usr`, `/bin`, `/lib` remain read-only shared mounts inside the namespace and a static `seccomp` BPF profile is deferred for compiler/ASan compatibility.
   - Isolated TestOracle workers keep expected values, property expressions, `RC_ASSERT` harnesses, and pass verdicts completely outside the candidate binary (`VERISPEC_RESULT_FD` / Dual-Bubblewrap) and invoke each candidate evaluation inside a two-binary design: a trusted C++ `supervisor` owns `VERISPEC_RESULT_FD` (`FD_CLOEXEC`, never linked with `candidate.o`) and `execve()`s an unprivileged `candidate_runner` child per call with `empty_env`, `VERISPEC_RESULT_FD` closed, extra FDs `>= 5` closed, and `stdin` redirected to `/dev/null` before candidate static constructors or target functions execute; within that single-call `candidate_runner` process, hostile C++ code still shares its child address space and single-response IPC pipe rather than running inside a dedicated hardware hypervisor VM per call.
8. **VeriBench Sample Size & Probe Provenance Boundaries**:
   - Saved `artifacts/veribench/` and `benchmarks/results/` reports (`2026-12-25`, clean commit `79db9ad`) cover `20` validation + held-out tasks (`seed=42`, `v2_independent_seed` oracle-verified synthetic probes via WSL2 `bubblewrap`) under `Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf`. Because sample size is `N=20`, adjacent Wilson 95% confidence intervals overlap (`~[0.48, 0.85]` to `[0.76, 0.99]`) and held-out specs live publicly in `benchmarks/hidden/` for reproducibility; disguised synthetic probes where provenance graphs intentionally omit invalidating edges remain undetectable by graph provenance alone (`FN = 5`).
