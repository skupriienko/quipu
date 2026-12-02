"""Unit tests for quipu.rust_core and core compatibility/sealing primitives."""

from __future__ import annotations

import pytest

import quipu
from quipu.rust_core import (
    active_backend,
    compute_seal_fast,
    scan_and_seal,
    scan_and_seal_py,
    sha256_hex_py,
    shutdown_worker,
)


def test_rust_and_python_backends_produce_identical_seals() -> None:
    sample = (
        "~= QUIPU/2.0 doc=unit.test mode=sealed\n\n"
        "items: @table(a:int, b:bool) [\n  1, true\n]\n"
    )
    rust_res = scan_and_seal(sample)
    py_res = scan_and_seal_py(sample)

    assert rust_res["sha256"] == py_res["sha256"]
    assert rust_res["knot"] == py_res["knot"]
    assert rust_res["bytes"] == py_res["bytes"]
    assert rust_res["lines"] == py_res["lines"]
    assert rust_res["has_table"] is True
    assert rust_res["has_nul"] is False
    assert rust_res["balanced"] is True
    assert rust_res["max_depth"] == py_res["max_depth"] == 1
    assert sha256_hex_py("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_disable_rust_env_forces_python_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    shutdown_worker()
    monkeypatch.setenv("QUIPU_DISABLE_RUST", "1")
    assert active_backend() == "python"
    res = scan_and_seal("{a: 1}")
    assert res["backend"] == "python"
    knot, digest = compute_seal_fast("hello")
    assert knot == f"quipu-{digest[:12]}"


def test_compute_quipu_seal_matches_scan_and_seal() -> None:
    body = quipu.serialize_quipu_body(quipu.parse_quipu(quipu.sample_quipu()), include_header=True)
    seal = quipu.compute_quipu_seal(body)
    scanned = scan_and_seal(body)
    assert seal.knot == scanned["knot"]
    assert seal.sha256 == scanned["sha256"]
    assert seal.reconciled is True
