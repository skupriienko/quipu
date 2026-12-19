"""Edge cases and benchmark: Rust vs Python scanner parity and JSON byte savings."""

from __future__ import annotations

import time
from pathlib import Path

import quipu
from quipu.rust_core import scan_and_seal, scan_and_seal_py

_REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    fixture = (_REPO_ROOT / "examples" / "ledger_sealed.quipu").read_text(encoding="utf-8")

    t0 = time.perf_counter()
    rust_scan = scan_and_seal(fixture)
    t1 = time.perf_counter()
    py_scan = scan_and_seal_py(fixture)
    t2 = time.perf_counter()

    assert rust_scan["sha256"] == py_scan["sha256"]  # noqa: S101
    assert rust_scan["knot"] == py_scan["knot"]  # noqa: S101
    assert rust_scan["balanced"] is True  # noqa: S101

    data = quipu.loads(fixture)
    bench = quipu.benchmark_quipu_vs_json(data)
    print(
        f"backend={rust_scan['backend']} scan_ms={(t1 - t0) * 1000:.3f} "
        f"py_ms={(t2 - t1) * 1000:.3f} quipu_sealed_chars={bench['quipu_sealed_chars']} "
        f"json_compact_chars={bench['json_compact_chars']}"
    )


if __name__ == "__main__":
    main()
