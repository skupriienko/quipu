"""Pure Safe Rust worker bridge and 1:1 Python fallback for quipu."""

from __future__ import annotations

from .fallback import scan_and_seal_py, sha256_hex_py
from .worker import active_backend, compute_seal_fast, scan_and_seal, shutdown_worker

__all__ = [
    "active_backend",
    "compute_seal_fast",
    "scan_and_seal",
    "scan_and_seal_py",
    "sha256_hex_py",
    "shutdown_worker",
]
