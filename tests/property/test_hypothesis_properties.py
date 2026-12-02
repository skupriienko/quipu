"""Property-based tests using Hypothesis for lossless JSON bijection and sealing."""

from __future__ import annotations

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

import quipu
from quipu.rust_core import scan_and_seal, scan_and_seal_py

_JSON_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1_000_000, max_value=1_000_000),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(
        alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"),
        max_size=24,
    ),
)

_JSON_VALUES: st.SearchStrategy[Any] = st.recursive(
    _JSON_SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(
            st.text(
                alphabet=st.characters(
                    min_codepoint=97,
                    max_codepoint=122,
                ),
                min_size=1,
                max_size=12,
            ),
            children,
            max_size=5,
        ),
    ),
    max_leaves=12,
)


@given(
    payload=st.dictionaries(
        st.from_regex(r"[a-z][a-z0-9_]{0,8}", fullmatch=True),
        _JSON_VALUES,
        max_size=5,
    )
)
@settings(max_examples=25, deadline=None)
def test_lossless_json_roundtrip_property(payload: dict[str, Any]) -> None:
    wire = quipu.dumps(payload, doc_id="prop.test", mode="sealed")
    assert quipu.loads(wire) == payload
    report = quipu.verify(wire)
    assert report["valid"] is True


@given(
    text=st.text(
        alphabet=st.characters(blacklist_categories=("Cs",), blacklist_characters="\x00"),
        max_size=120,
    )
)
@settings(max_examples=25, deadline=None)
def test_rust_and_python_scanner_equivalence_property(text: str) -> None:
    rust_out = scan_and_seal(text)
    py_out = scan_and_seal_py(text)
    keys = (
        "bytes",
        "lines",
        "sha256",
        "knot",
        "has_nul",
        "has_table",
        "has_seal",
        "balanced",
        "max_depth",
    )
    for key in keys:
        assert rust_out[key] == py_out[key]
