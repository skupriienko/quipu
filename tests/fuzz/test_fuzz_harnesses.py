"""Fuzz harnesses using atheris.FuzzedDataProvider for parser and scanner robustness."""

from __future__ import annotations

import pytest

import quipu
from quipu.rust_core import scan_and_seal_py


atheris = pytest.importorskip("atheris")


def _fuzz_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(256)
    scan_res = scan_and_seal_py(text)
    assert len(str(scan_res["sha256"])) == 64

    try:
        doc = quipu.parse_quipu(text)
        _ = quipu.verify(doc, require_seal=False)
    except (quipu.QuipuError, ValueError):
        pass


def test_deterministic_atheris_corpus_sweep() -> None:
    seeds = [
        b"",
        b"{a: 1, b: [true, null]}",
        b"~= QUIPU/2.0 doc=fuzz mode=sealed\n\nx: 1\n",
        b"~= QUIPU/1.0 doc=fuzz\n\nrows: @table(k:str, v:int) [\n  \"a\", 1\n]\n",
        b"\x00\xff\xfe{broken",
        b'{"escaped": "\\"}\\"',
    ]
    for idx in range(60):
        seed = seeds[idx % len(seeds)] + bytes([idx, (idx * 37) % 251])
        _fuzz_one_input(seed)


@pytest.mark.fuzz_long
def test_atheris_long_fuzz_target() -> None:
    for idx in range(2000):
        _fuzz_one_input(f"seed-{idx}-{{a: {idx}}}".encode())
