# Architecture: quipu (`QUIPU/2.0` & `QUIPU/1.0`)

This document specifies the internal architecture, AST model, static verification laws (`QLAW_01`–`QLAW_10`), dual-plane Python/Rust execution model, and AIAG-VDA Failure Mode and Effects Analysis (FMEA) for `quipu` (`v2.1.3`).

---

## 1. Architectural Overview

`quipu` is designed as a **zero-runtime-dependency, JSON-isomorphic structured data codec and static verifier** (`dependencies = []` in `pyproject.toml`, Python `>=3.10`). Every `.quipu` document parses into a single unified `QuipuDocument` AST supporting both `QUIPU/1.0` (7 laws) and `QUIPU/2.0` (10 laws) while stripping metadata decorators cleanly during `loads()`/`load()` so downstream JSON consumers receive plain Python dicts, lists, and scalars.

---

## 2. End-to-End Codec & Verification Pipeline

```text
  Raw UTF-8 .quipu Wire (QUIPU/1.0 or QUIPU/2.0)
                 |
                 v
  [Stage 1] codec.py — Lexer & Bounded Parser
                 |     - Header governance (~=, mode, tier, tag, parent, hub)
                 |     - Comments (#), bare keys, trailing commas (mode=lax)
                 |     - Typed @table(...) grids & row spacers (---)
                 |     - Bounded &anchor / *alias expansion (<=1024, depth <=10)
                 v
  [Stage 2] ast_nodes.py — Unified QuipuDocument AST
                 |     - CordMeta (spin ~Z/~S, attachment ~R/~V, tier @T0..@T3)
                 |     - Accounting polarity (@W/@D), ^unit, ^wrap, ^nether
                 |     - Base-10 positional knots (^knots="0M-0C-4D-1E")
                 v
  [Stage 3] verifier.py — Static 10-Law Verifier (QLAW_01..QLAW_10)
                 |     - QLAW_01: SHA-256 knot seal (=~ knot="quipu-<12hex>")
                 |     - QLAW_02: Base-10 knot parity & 1E sentinel
                 |     - QLAW_03: @table column types & ^count/^sum/^net/^tol
                 |     - QLAW_04/09: Bounded DAG alias depth & expansion cap
                 |     - QLAW_05/06: Mutability lock (~Z) & taint (@T0..@T3)
                 |     - QLAW_07/08/10: Schema, spacers, MAX_WORKING_ROWS=1000
                 v
  [Stage 4] rust_core/ — Optional Pure Safe Rust Worker (#![forbid(unsafe_code)])
                 |     - Exact 1:1 pure-Python fallback parity
                 v
  [Stage 5] Surfaces: Python API | cli.py | mcp_server.py | compat.py | schema_2_1.py
```

---

## 3. Core Module Responsibilities (`src/quipu/`)

| Module | Key Symbols / Responsibility |
| :--- | :--- |
| `src/quipu/codec.py` | Lexer, parser, serializer (`parse()`, `loads()`, `load()`, `dumps()`, `dump()`), header parsing, bounded alias expansion, and lossless JSON bijection. |
| `src/quipu/ast_nodes.py` | Typed AST dataclasses (`QuipuDocument`, `CordMeta`, `CordAlias`) encoding spin (`~Z`/`~S`), attachment (`~R`/`~V`), trust tier (`@T0`–`@T3`), polarity (`@W`/`@D`), units, and knots. |
| `src/quipu/verifier.py` | Static verification engine implementing `QLAW_01`–`QLAW_10`, SHA-256 knot seal checking, base-10 knot parity, double-entry conservation (`^net`, `^equal_sum`), and taint non-escalation. |
| `src/quipu/compat.py` | Cross-version and tier shims: `upgrade_quipu_to_v2()`, `downgrade_quipu_to_v1()`, `distill_working_to_summary()`, and `link_quipus()` hub federation. |
| `src/quipu/schema_2_1.py` | Extended `2.1` schema validation helpers, columnar constraint definitions, and structured diagnostics. |
| `src/quipu/cli.py` | `quipu` CLI entrypoint (`pyproject.toml` script) supporting verification, conversion, distillation, and JSON output modes. |
| `src/quipu/mcp_server.py` | Zero-dependency Stdio JSON-RPC 2.0 MCP server exposing parsing, verification, compaction, and seal-checking tools. |
| `src/quipu/rust_core/` | Optional Pure Safe Rust (`#![forbid(unsafe_code)]`) worker bridge with bit-for-bit pure-Python fallback parity. |

---

## 4. Invariants & Security Boundaries

1. **Lossless JSON bijection:** `loads(dumps(x)) == x` for all valid JSON data types, with strict `bool != int` enforcement in `@table(...)` columns so `True` never masquerades as `1`.
2. **Billion-laughs immunity (`CWE-776`):** Anchor/alias reuse (`&anchor`/`*alias`) is strictly acyclic, capped at `<= 1024` expansions and `<= 10` chain depth (`QLAW_04`, `QLAW_09`).
3. **Taint non-escalation (`QLAW_06`):** Higher-trust cords (`@T0`, `@T1`) are statically prohibited from aliasing or referencing lower-trust tainted anchors (`@T2`, `@T3`).
4. **Immutability locks (`QLAW_05`):** Containers marked `~Z` reject mutable `~S` overrides during verification.
5. **Context-window bounding (`QLAW_10`):** Working tables enforce `MAX_WORKING_ROWS = 1000`, and CLI ASCII cord diagrams cap at `MAX_ASCII_CHARS = 8_000`.
6. **Tamper evidence (`QLAW_01`):** Every sealed packet verifies its deterministic SHA-256 knot (`=~ knot="quipu-<12hex>"`) over canonicalized content before downstream consumption.

---

## 5. Dual-Plane Execution & Distillation

- **Progressive distillation:** `distill_working_to_summary()` collapses `working` `@table` grids into compact `summary` receipts while preserving `parent=` cryptographic lineage.
- **Hub federation:** `link_quipus()` merges mixed `QUIPU/1.0` and `QUIPU/2.0` worker packets into a single `hub` manifest without unpacking raw rows into a coordinator's context window.
- **Quantization & micro fingerprints:** `encode_7bit`, `encode_14bit`, `SCALE_BUCKETS`, `quantize_bucket`, and `render_quipu_micro()` enable $O(1)$ routing and capacity checks without full AST parsing.

---

## 6. AIAG-VDA Failure Mode & Effects Analysis (FMEA)

| Failure Mode | Potential Effect | Root Cause | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Exponential alias expansion | Memory/CPU DoS (`CWE-776`) | Cyclic or deeply nested `*alias` | Critical | Hard cap `<=1024` expansions, depth `<=10` (`QLAW_04`/`09`) | Fuzz + unit tests |
| Implicit `bool`/`int` coercion | Silent schema corruption | Loose Python `isinstance(True, int)` | High | Explicit `bool != int` check in `verifier.py` | Property tests |
| Unbalanced double-entry ledger | Corrupted FinOps/token totals | LLM arithmetic hallucination | High | Inline `^net`, `^equal_sum`, `^sum`, `^tol` (`QLAW_03`) | Unit + integration |
| Taint escalation into SSOT | Prompt injection propagation | `@T0` cord references `@T3` anchor | Critical | Static taint lattice check (`QLAW_06`) | Security test suite |
| Silent post-seal tampering | Forged receipt accepted | Modified row or header field | Critical | SHA-256 knot verification (`QLAW_01`) | Tamper tests |
| Oversized CLI hook output | Silent harness truncation | Unbounded `working` table rows | Medium | `MAX_WORKING_ROWS=1000` + `MAX_ASCII_CHARS=8_000` | Distillation tests |
| Rust/Python parity drift | Divergent parse/verify result | Logic updated in one plane only | High | Shared golden fixtures across `rust_core/` | CI parity gate |
| Version mismatch (`1.0` vs `2.0`) | Rejected federation packet | Mixed protocol headers | Medium | `upgrade_quipu_to_v2()` / `downgrade_quipu_to_v1()` | Compat tests |

---

## 7. Related Documentation

- [README](../README.md) — overview, format comparison, primitives, and installation
- [Formal Specification](SPECIFICATION.md) — full grammar, law definitions, and wire format
- [Concise Spec](spec.md) — compact reference contract
- [Examples](EXAMPLES.md) — runnable `.quipu` ledgers, receipts, and hub manifests
- [Competitive Research](COMPETITIVE_RESEARCH.md) — comparison against CUE, Dhall, Pkl, Jsonnet, KDL, and RFC 6962 logs

---

## 8. Canonical ASCII Wire Flow

```text
  +--------------------+     +--------------------+     +--------------------+
  |  .quipu Input      | --> |  codec.py Parser   | --> |  verifier.py       |
  |  (QUIPU/1.0 | 2.0) |     |  (mode=lax/strict) |     |  (QLAW_01..10)     |
  +--------------------+     +--------------------+     +--------------------+
                                                                  |
                                                                  v
                                                        +--------------------+
                                                        |  Sealed Receipt    |
                                                        |  =~ quipu-<12hex>  |
                                                        +--------------------+
```

## 9. Wire Exit Codes & Integration Surfaces

| Exit Code | Meaning | Downstream Action |
| :--- | :--- | :--- |
| `0` | All applicable laws (`QLAW_01`–`QLAW_10`) passed and `=~` seal verified | Accept payload or merge into `hub` |
| `1` | Static law violation (taint, math, type, alias cap, or tampered seal) | Reject fail-closed; inspect JSON error list |
| `2` | Syntax error or invalid CLI invocation | Fix `.quipu` formatting before retrying |

- **Python API:** `loads`, `dumps`, `parse`, `verify`, `upgrade_quipu_to_v2`, `distill_working_to_summary`, `link_quipus`.
- **CLI & MCP:** `quipu` command-line entrypoint and Stdio JSON-RPC 2.0 MCP server.
