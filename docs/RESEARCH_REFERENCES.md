# Research References & Prior Work Comparison

VeriSpec (`OracleTrust`, `AST-Lock`, `RepoGraph`, `TestOracle`, `StrataRoute`) builds cleanly on peer-reviewed verification, property-testing, fault-localization, and sandbox isolation literature without overclaiming prior work:

1. **Test-Oracle Problem & Fault Contamination**
   - Barr et al., *"The Oracle Problem in Software Testing: A Survey"* (IEEE TSE, 2015) — motivates treating existing tests and runtime traces strictly as evidence rather than infallible ground truth.
   - VeriSpec (`OracleTrust`) extends standard regression/differential testing by combining contextual authority hierarchies (`CONTRACT` > `REQUIREMENT` > `DOCUMENTATION` > `TEST_ASSERTION`), cycle-safe transitive `INVALIDATES`/`STALE` propagation over provenance graphs, deterministic polarity/interval/assertion conflict extraction, and controlled buggy-vs-fixed fault-contamination experiments.

2. **Property-Based Testing, Shrinking & Delta Debugging**
   - Claessen & Hughes, *"QuickCheck: A Lightweight Tool for Random Testing of Haskell Programs"* (ICFP, 2000) and RapidCheck (C++ port) + MacIver et al., *Hypothesis* (JOSS, 2019).
   - Zeller & Hildebrandt, *"Simplifying and Isolating Failure-Inducing Input"* (IEEE TSE, 2002) — `minimizer.py` `ddmin` algorithm with strict sandboxed failure-preservation verification.

3. **Bounded Formal Verification & Sanitizers**
   - De Moura & Bjørner, *"Z3: An Efficient SMT Solver"* (TACAS, 2008).
   - Serebryany et al., *"AddressSanitizer: A Fast Address Sanity Checker"* (USENIX ATC, 2012) and LLVM Sanitizers (`UBSan`, `TSan`, `libFuzzer`).

4. **LLM Code Generation & Iterative Repair**
   - Chen et al., *"Evaluating Large Language Models Trained on Code"* (2021) — held-out split separation against benchmark leakage (`VS-021..VS-030` invisible to prompts and public API routes).
   - Speculative Decoding: Leviathan et al., *"Fast Inference from Transformers via Speculative Decoding"* (ICML, 2023) — empirically measured on Ryzen 7 8840HS Vulkan (`1.0475x`, disabled by default).
