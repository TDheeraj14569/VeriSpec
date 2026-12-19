# VeriSpec Developer Studio & Palette Reference

## Theme & Color Palette

The offline workbench (`frontend/src/`) uses custom CSS variables supporting both **Obsidian Dark** and **Ice Light** modes, with state persisted fault-tolerantly when `localStorage` is available:

- **Obsidian Dark (`[data-theme='dark']`)**:
  - Background / Panels: `#0a0a0a` / `#111318`
  - Sky-Blue Primary Accent: `#58a6ff`
  - Violet Secondary Accent: `#8b5cf6`
  - Verified / Pass Highlight: `#3fb950`
- **Ice Light (`[data-theme='light']`)**:
  - Background / Panels: `#f8fafc` / `#ffffff`
  - Blue Accent: `#2563eb`
  - Violet Accent: `#7c3aed`

## Key Frontend Components

- **`Header.tsx` & `useVeriSpecWorkflow.ts`**: Displays local model/sandbox health pills, operator session token popover (`X-VeriSpec-Operator-Token` stored exclusively in runtime `sessionStorage`), and dark/light theme switcher (resilient against `SecurityError` storage restrictions).
- **`TaskSpecPanel.tsx`**: Enforces client-side review validation (`reviewerName >= 2` chars, `reviewNote >= 8` chars) synchronized with backend Pydantic constraints (`src/verispec/schemas.py`).
- **`CppCodeEditor.tsx`**: Zero-CDN stateful C++17 syntax highlighter supporting multi-line `/* ... */` comments, raw `R"delim(...)delim"` string literals, numeric suffixes/exponents, and preprocessor continuations.
- **`EvidenceGraph.tsx`**: Lazy-loaded offline Cytoscape provenance visualization rendering both explicit human edges and inferred contradiction edges cleanly on distinct curves.
- **`HardwareModal.tsx`**: Accessible modal (`role="dialog"`, `aria-modal`, `aria-labelledby`, `Escape`-to-close, and trigger focus restoration) showing local CPU/RAM, GGUF metadata, and sandbox capabilities.
- **`ProofReceiptPanel.tsx`**: Renders revision-bound SHA-256 verification receipts, mutation adequacy metadata (`COMPLETED` vs `INSUFFICIENT_NO_VALID_MUTANTS`), and AST-Lock semantic tiering (`VERIFIED_WITHIN_DECLARED_SCOPE` vs `PARTIALLY_VERIFIED`).
