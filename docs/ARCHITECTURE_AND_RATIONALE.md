# Architecture and Design Rationale

## Overview

`quipu` separates wire parsing/verification from deterministic cryptographic sealing:

1. **Pure-Stdlib Python AST, Codec & 10-Law Verifier (`src/quipu/`)**:
   - Zero third-party runtime dependencies (`sys.stdlib_module_names` + `quipu` only).
   - Lossless bijection between Python/JSON objects and `.quipu` (`loads`/`dumps`, `load`/`dump`).
   - 7-law (`QUIPU/1.0`) and 10-law (`QUIPU/2.0`) static verification (`QLAW_01`..`QLAW_10`).
2. **Pure Safe Rust Core (`rust/`, `#![forbid(unsafe_code)]`)**:
   - Zero-dependency FIPS 180-4 SHA-256 knot sealer and structural scanner (`quipu-rs`).
   - Communicates with Python via a persistent length-prefixed UTF-8 stdio `--worker` pipe (`src/quipu/rust_core/worker.py`) guarded by `threading.Lock` and `atexit` cleanup.
   - No `unsafe`, no `cdylib`, no `ctypes`, and no `pyo3` FFI boundary.
3. **1:1 Python Fallback (`src/quipu/rust_core/fallback.py`)**:
   - Automatically activates if `quipu-rs` is not compiled or `QUIPU_DISABLE_RUST=1` is set, guaranteeing identical SHA-256 seals and structural metrics.
