# QUIPU Technical Specification (`docs/spec.md`)

**Format Versions:** `QUIPU/2.0` (default) and `QUIPU/1.0` (`.quipu`)  
**Package Version:** `2.0.2`

## 1. Overview & Guarantees

`quipu` provides a deterministic, zero-dependency, JSON-isomorphic text data format with typed columnar tables, inline arithmetic assertions, provenance/taint metadata, and SHA-256 tamper seals.

- **Lossless JSON Bijection:** `loads()` / `dumps()` and `load()` / `dump()` round-trip Python/JSON values without YAML-style implicit coercion (`yes`/`no` -> `bool`).
- **Bounds (`ast_nodes.py`):** `MAX_QUIPU_BYTES = 10 MiB`, `MAX_QUIPU_DEPTH`, `MAX_ALIAS_EXPANSIONS`, `MAX_COMPOUND_SUM_DEPTH`, `MAX_WORKING_ROWS = 1000`, `MAX_ASCII_CHARS = 8000`.

## 2. Syntax & Core Primitives

- **Modes:** `mode=lax` (headerless config with `#` comments, bare keys, trailing commas) and sealed packet mode (`QUIPU/2.0` or `QUIPU/1.0` header + `=~ knot="quipu-<hex>"` seal).
- **Typed Columnar Tables (`@table(...)`):** Eliminates repeated keys across uniform rows; supports `---` band spacers and Top-Cord checks (`^count`, `^sum`, slice `^sum`, `^tol`, `^net`, `^equal_sum`, `^band`, `^quota`, `^layout`).
- **Provenance & Taint Decorators:**
  - Spin: `~Z` (immutable) / `~S` (mutable)
  - Attachment face: `~R` (recto) / `~V` (verso)
  - Taint tiers: `@T0`..`@T3`
  - Double-entry polarity: `@W` / `@D`
  - Anchors/Aliases: `&anchor` / `*alias`
  - Knot encoding: `encode_7bit`, `encode_14bit`, `encode_knots`, `decode_knots`

## 3. Static Verification Laws (`verifier.py`)

`verify_quipu()` enforces 7 laws for `QUIPU/1.0` and 10 laws for `QUIPU/2.0` (`QLAW_01`..`QLAW_10`), including:
- Canonical SHA-256 knot seal verification (`compute_quipu_seal`)
- Columnar type and Top-Cord arithmetic invariants (`^count`, `^sum`, `^tol`, `^net`, `^quota`)
- Mutability (`~Z` vs `~S`) and taint non-escalation (`@T0..@T3`)
- Acyclic `&anchor`/`*alias` resolution and safety bounds (`QLAW_07_SAFETY_BOUNDS`)

## 4. Compatibility, Distillation & Rendering

- **Compat (`compat.py`):** `detect_quipu_version`, `upgrade_quipu_to_v2`, `downgrade_quipu_to_v1`, `distill_working_to_summary`, `link_quipus`.
- **Renderers (`codec.py`):** `render_quipu_ascii` / `draw_quipu` (`<= 8000` chars) and `render_quipu_micro` (compact 7-bit/14-bit summary).

## 5. Architecture & Tooling

- **Python Core:** `src/quipu/` (`ast_nodes.py`, `codec.py`, `verifier.py`, `compat.py`, `cli.py`, `mcp_server.py`).
- **Pure Safe Rust Core (`rust/`):** `#![forbid(unsafe_code)]` accelerator (`quipu-rs --worker`) via `src/quipu/rust_core/worker.py`, with automatic pure-Python fallback.
- **CLI & MCP:** `quipu` CLI (`quipu.cli:main`) and Stdio JSON-RPC 2.0 MCP server (`quipu mcp`, `QuipuMCPServer`, `serve_mcp_stdio`).
