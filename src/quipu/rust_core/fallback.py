"""Pure-Python 1:1 fallback for the Safe Rust structural scanner and SHA-256 sealer."""

from __future__ import annotations

import hashlib
from typing import Any


def sha256_hex_py(text: str) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def scan_and_seal_py(text: str) -> dict[str, Any]:
    """Scan a QUIPU document body and compute its deterministic SHA-256 knot seal."""
    raw = text.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    knot = f"quipu-{digest[:12]}"
    has_nul = b"\x00" in raw
    has_table = "@table(" in text
    has_seal = ("\n=~" in text) or text.startswith("=~")
    if not text:
        lines = 0
    else:
        trimmed = text[:-2] if text.endswith("\r\n") else text[:-1] if text.endswith("\n") else text
        lines = trimmed.count("\n") + 1

    brace_depth = 0
    max_depth = 0
    in_str = False
    escaped = False
    for byte in raw:
        if in_str:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # '\\'
                escaped = True
            elif byte == 0x22:  # '"'
                in_str = False
            continue
        if byte == 0x22:
            in_str = True
            continue
        if byte in (0x7B, 0x5B):  # '{' or '['
            brace_depth += 1
            if brace_depth > max_depth:
                max_depth = brace_depth
        elif byte in (0x7D, 0x5D):  # '}' or ']'
            brace_depth -= 1

    return {
        "backend": "python",
        "bytes": len(raw),
        "lines": lines,
        "sha256": digest,
        "knot": knot,
        "has_nul": has_nul,
        "has_table": has_table,
        "has_seal": has_seal,
        "balanced": brace_depth == 0 and not in_str,
        "max_depth": max_depth,
    }
