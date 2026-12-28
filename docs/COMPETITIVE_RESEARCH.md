# Competitive Research: quipu (`QUIPU/2.0` & `QUIPU/1.0`)

**Document Type:** Ecosystem, Standards, and Literature Analysis  
**Target System:** `quipu` — zero-dependency Python (`>=3.10`) + optional `#![forbid(unsafe_code)]` Rust structured data codec, typed `@table` ledger, 10-law static verifier, and SHA-256 knot-sealed format (`QUIPU/2.0`, `.quipu`).

---

## 1. Executive Summary

Software and AI-agent pipelines routinely combine four incompatible formats—JSON for API payloads, YAML for configuration, CSV for tabular metrics, and external hashing scripts for auditability. Each format solves one narrow slice while leaving recurring failure modes exposed: YAML implicit type coercion and `CWE-776` alias bombs, JSON key-repetition token bloat under ~8KB CLI hook limits, untyped flat CSV tables with no inline math checks, and zero built-in tamper evidence or taint tracking.

Across configuration-as-code, document serialization, and verifiable ledger ecosystems, five mature alternatives dominate adjacent niches: **CUE**, **Dhall**, **Pkl**, **Jsonnet**, and **KDL** (plus **RFC 6962** transparency logs and **rustledger** for cryptographic and double-entry auditing). `quipu` occupies a distinct wedge: a **zero-runtime-dependency, JSON-isomorphic wire format** that pairs human-readable comments and typed columnar `@table` grids with inline double-entry assertions (`^sum`, `^net`, `^tol`), trust-tier taint quarantine (`@T0`–`@T3`), and deterministic SHA-256 knot seals (`=~`) in one self-contained Python stdlib package.

---

## 2. Key Research Findings

1. **JSON key repetition creates severe token bloat while YAML indentation drift causes parsing fragility in LLM loops.** Empirical 2024–2026 evaluations of structured data formats for LLM agents find that JSON's repeated object keys inflate prompt volume linearly with row count, YAML saves ~25–30% tokens at the cost of indentation-drift parse failures, and flat CSV loses hierarchical structure and semantic clarity on mixed data.
   - Sources: https://arxiv.org/abs/2501.10868 , https://github.com/toon-format/toon
2. **Columnar and token-oriented notations cut tabular token usage by 40–55% without discarding schema structure.** Formats such as TOON (Token-Oriented Object Notation) and ONTO (Columnar Notation) demonstrate that hoisting column headers out of repeated objects dramatically lowers context pressure—the exact property `quipu` encodes with `@table(...)` grids plus `bool != int` column typing.
   - Sources: https://github.com/toon-format/toon , https://arxiv.org/abs/2411.15100
3. **Configuration languages diverge sharply between constraint unification, total typing, and OOP codegen.** CUE (~6.3k GitHub stars) unifies types and values in a commutative Go-like lattice; Dhall (~4.5k stars) enforces guaranteed termination via a non-Turing-complete functional language; Apple's Pkl (~11.6k stars) emphasizes OOP validation and multi-language code generation; Google's Jsonnet (~7.6k stars) adds functional templating without static schema types; KDL (~1.6k stars) optimizes human-readable node documents. None of them combine JSON bijection with built-in double-entry ledger invariants or taint tiers.
   - Sources: https://github.com/cuelang/cue , https://github.com/dhall-lang/dhall-lang , https://github.com/apple/pkl , https://github.com/google/jsonnet , https://github.com/kdl-org/kdl
4. **Tamper-evident audit logs require canonical serialization and cryptographic chaining (RFC 6962 / JCS).** Financial and security receipts rely on deterministic canonicalization and SHA-256 hash links or Merkle roots (RFC 6962) to detect single-byte post-hoc modification offline. `quipu` bakes this directly into its wire footer (`=~ knot="quipu-<12hex>"`, `QLAW_01`).
   - Sources: https://datatracker.ietf.org/doc/html/rfc6962 , https://datatracker.ietf.org/doc/html/rfc8785
5. **Double-entry accounting engines prove value conservation via integer/exact arithmetic and zero-sum invariants.** Production engines such as `rustledger` (Beancount-compatible Rust engine) enforce $\sum \text{Debits} = \sum \text{Credits}$ at parse/check time rather than trusting downstream consumers. `quipu` brings the same `^net`, `^equal_sum`, and `^tol` conservation checks into general FinOps, token-budget, and scorecard tables.
   - Sources: https://github.com/rustledger/rustledger
6. **Alias-expansion DoS (`CWE-776`) remains a recurring hazard in general YAML/XML parsers.** Unbounded recursive anchors allow tiny payloads to exhaust host memory ("billion laughs"). Enforcing hard acyclic expansion caps (`<= 1024` expansions, depth `<= 10` in `QLAW_04`/`QLAW_09`) eliminates this class statically at parse time.
   - Sources: https://cwe.mitre.org/data/definitions/776.html

---

## 3. Competitor Profiles

### 3.1 CUE (`cuelang/cue`)

- **Architecture:** Go-based constraint satisfaction language where schemas and values share one commutative, associative, idempotent lattice. Imports OpenAPI, Protobuf, and JSON Schema natively.
- **Strengths:** Best-in-class configuration merging and structural validation across Kubernetes and cloud-native pipelines.
- **Gaps vs `quipu`:** Requires Go runtime/binary, lacks typed columnar `@table` compression, no built-in double-entry polarity (`@W`/`@D`), no SHA-256 payload seal footer, and no `@T0`–`@T3` taint lattice.
- **Source:** https://github.com/cuelang/cue

### 3.2 Dhall (`dhall-lang/dhall-lang`)

- **Architecture:** Strongly typed, total (non-Turing-complete) functional configuration language guaranteeing termination and side-effect freedom. Supports cryptographic SHA-256 hashes on remote URL imports.
- **Strengths:** Mathematical termination guarantee and secure remote package imports.
- **Gaps vs `quipu`:** Steep functional-syntax learning curve for non-FP teams and LLMs; no columnar `@table` grid, no inline double-entry ledger math, and no mutable/taint decorators.
- **Source:** https://github.com/dhall-lang/dhall-lang

### 3.3 Pkl (`apple/pkl`)

- **Architecture:** Apple's OOP configuration-as-code language with static types, property constraints, IDE support, and code generation for Java, Kotlin, Swift, and Go.
- **Strengths:** Strong developer ergonomics and multi-language typed binding generation.
- **Gaps vs `quipu`:** Heavy native/JVM evaluation toolchain; designed for app configuration rather than sub-8KB agent envelopes, double-entry arithmetic proofs, or taint-quarantined handoffs.
- **Source:** https://github.com/apple/pkl

### 3.4 Jsonnet (`google/jsonnet`)

- **Architecture:** Functional JSON superset with variables, comprehensions, functions, and object inheritance (`+:`).
- **Strengths:** Mature cloud-native ecosystem (Grafana dashboards, `kubecfg`, Kapitan).
- **Gaps vs `quipu`:** No static type system or built-in schema validation; inheritance order can obscure final values; no cryptographic seals or tabular compression.
- **Source:** https://github.com/google/jsonnet

### 3.5 KDL (`kdl-org/kdl`)

- **Architecture:** Human-friendly, node-oriented document language inspired by XML/SDLang with explicit node properties and children.
- **Strengths:** Clean readable syntax for structured configuration files without YAML's indentation traps.
- **Gaps vs `quipu`:** Not losslessly JSON-bijective (node tree vs JSON objects), no built-in math invariants, no cryptographic seals, and no taint/mutability metadata.
- **Source:** https://github.com/kdl-org/kdl

---

## 4. Multi-Dimensional Comparison Matrix

| Dimension | `quipu` (`QUIPU/2.0`) | `CUE` | `Dhall` | `Pkl` | `Jsonnet` | `KDL` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Lossless JSON bijection** | Yes | Subset | Compiles to JSON | Compiles to JSON | Compiles to JSON | No |
| **Typed columnar `@table` grid** | Yes (`bool != int`) | No | No | No | No | No |
| **Inline double-entry (`^net`, `^sum`)** | Yes (`QLAW_03`) | Manual | No | No | No | No |
| **Tolerance / overrun guard (`^tol`)** | Yes (`QLAW_03`) | Manual | No | Manual | No | No |
| **Built-in SHA-256 knot seal (`=~`)** | Yes (`QLAW_01`) | No | Import only | No | No | No |
| **Taint tiers (`@T0..@T3`, `QLAW_06`)** | Yes | No | No | No | No | No |
| **Mutability locks (`~Z`/`~S`, `QLAW_05`)** | Yes | Lattice only | Immutable | Read-only | Immutable | No |
| **Alias DoS cap (`CWE-776`)** | `<=1024`, depth `<=10` | N/A | Total | Bounded | Lazy | No aliases |
| **Runtime dependency footprint** | `0` (Python stdlib) | Go binary | Haskell/Rust | Native/JVM | C++/Go | Multi-lang |
| **Hub federation (`link_quipus`)** | Built-in | Manual | URL imports | Modules | Imports | No |

---

## 5. When Competitors Are Strictly Superior

- Choose **CUE** when unifying complex Kubernetes/OpenAPI/Protobuf schemas across Go services where bidirectional lattice merging is the primary workflow.
- Choose **Dhall** when you need a total functional language with strongly typed remote URL imports and guaranteed termination.
- Choose **Pkl** when generating strongly typed configuration classes for Java, Kotlin, Swift, or Go applications.
- Choose **Jsonnet** when authoring Grafana dashboards or extending existing `kubecfg`/Kapitan templates.
- Choose **KDL** when writing human-authored node-based desktop or CLI configuration files where strict JSON bijection is unnecessary.
- Choose **RFC 6962 Merkle transparency logs** or **`rustledger`** when running multi-year append-only external transparency logs or full Beancount financial accounting suites.

---

## 6. Verified Primary Sources

- https://github.com/cuelang/cue
- https://github.com/dhall-lang/dhall-lang
- https://github.com/apple/pkl
- https://github.com/google/jsonnet
- https://github.com/kdl-org/kdl
- https://github.com/rustledger/rustledger
- https://github.com/toon-format/toon
- https://datatracker.ietf.org/doc/html/rfc6962
- https://datatracker.ietf.org/doc/html/rfc8785
- https://cwe.mitre.org/data/definitions/776.html
- https://arxiv.org/abs/2501.10868
- https://arxiv.org/abs/2411.15100

---

## 7. Adoption Guidance & Interoperability

`quipu` is designed to sit cleanly at agent, CLI hook, and FinOps ledger boundaries while remaining **100% interoperable with JSON**:

1. **Drop-in config replacement:** Replace YAML configs prone to `yes`/`no` boolean coercion with headerless `.quipu` (`mode=lax`) and decode directly to standard Python dicts via `quipu.loads()`.
2. **Compact tool envelopes:** Convert uniform JSON arrays of objects into typed `@table(...)` grids to stay under ~8,000-character CLI hook truncation limits without losing column types.
3. **In-band integrity receipts:** Stamp security scan, TDD, and budget receipts with `=~ knot="quipu-<12hex>"` (`QLAW_01`) and inline `^count`/`^sum`/`^net`/`^tol` checks (`QLAW_03`).
4. **Progressive federation:** Distill large `working` tables into `summary` receipts via `distill_working_to_summary()` and merge worker packets via `link_quipus()`.

---

## 8. Verification & Security Posture

`quipu` avoids fabricated cross-language microbenchmarks and instead verifies:

- **Lossless JSON bijection:** `loads(dumps(x)) == x` across valid JSON trees, with strict `bool != int` column validation in `@table(...)`.
- **Static DoS resistance:** Acyclic `&anchor`/`*alias` expansion bounded to `<= 1024` expansions and `<= 10` chain depth (`CWE-776` defense).
- **Tamper detection:** Single-byte mutations to sealed bodies reliably invalidate `=~` SHA-256 knots under `QLAW_01`.

---

## 9. Maintenance & Re-Evaluation Triggers

- Re-evaluate this comparison when **CUE**, **Dhall**, **Pkl**, **Jsonnet**, or **KDL** add native typed columnar tables, double-entry polarity/math invariants, or built-in payload taint tiers.
