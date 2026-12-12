"""Unit tests for QUIPU/2.1 Schema-First Standard (OpenAPI 3.1.0 & JSON Schema 2020-12)."""

from __future__ import annotations

import json
from pathlib import Path

from quipu import (
    QUIPU_V2_1,
    __version__,
    data_to_quipu,
    json_schema_2020_12_to_quipu,
    load_quipu_2_1_meta_schema,
    openapi_3_1_to_quipu,
    parse_quipu,
    quipu_to_json_schema_2020_12,
    quipu_to_openapi_3_1,
    sample_quipu,
    validate_quipu_2_1,
    verify_quipu,
)
from quipu import (
    main as quipu_cli_main,
)


def test_quipu_2_1_version_and_sample() -> None:
    assert __version__ == "2.1.1"
    wire = sample_quipu("2.1")
    assert wire.startswith("~= QUIPU/2.1 ")
    doc = parse_quipu(wire)
    assert doc.version == QUIPU_V2_1
    assert doc.schema_uri == "https://quipu-format.org/schemas/quipu/2.1"
    assert doc.dialect == "json-schema-2020-12"

    rep = verify_quipu(wire)
    assert rep["valid"] is True
    assert rep["verdict"] == "VERIFIED"
    assert "QLAW_11_SCHEMA_CONFORMANCE" in rep["laws_checked"]
    assert "QLAW_12_REF_INTEGRITY" in rep["laws_checked"]

    s_rep = validate_quipu_2_1(wire)
    assert s_rep["valid"] is True


def test_quipu_2_1_draft_2020_12_constraints_and_bool_int_separation() -> None:
    payload = {
        "@info": {"title": "Payment API", "version": "1.0.0"},
        "@components": {
            "schemas": {
                "Card": {
                    "type": "object",
                    "required": ["kind", "last4"],
                    "properties": {
                        "kind": {"const": "card"},
                        "last4": {"type": "string", "pattern": "^[0-9]{4}$"},
                    },
                },
                "Bank": {
                    "type": "object",
                    "required": ["kind", "iban"],
                    "properties": {
                        "kind": {"const": "bank"},
                        "iban": {"type": "string", "minLength": 10},
                    },
                },
            }
        },
        "@schema": {
            "type": "object",
            "required": ["amount", "email", "note", "tags", "method"],
            "properties": {
                "amount": {"type": "integer", "minimum": 1, "maximum": 10000},
                "email": {"type": "string", "format": "email"},
                "note": {"type": ["string", "null"]},
                "tags": {
                    "type": "array",
                    "minItems": 1,
                    "uniqueItems": True,
                    "items": {"type": "string"},
                },
                "method": {
                    "oneOf": [
                        {"$ref": "#/@components/schemas/Card"},
                        {"$ref": "#/@components/schemas/Bank"},
                    ],
                    "discriminator": {
                        "propertyName": "kind",
                        "mapping": {
                            "card": "#/@components/schemas/Card",
                            "bank": "#/@components/schemas/Bank",
                        },
                    },
                },
            },
        },
        "amount": 250,
        "email": "billing@example.org",
        "note": None,
        "tags": ["invoice", "settled"],
        "method": {"kind": "card", "last4": "4242"},
    }
    doc = data_to_quipu(payload, doc_id="pay.v2_1", version=QUIPU_V2_1)
    assert verify_quipu(doc)["valid"] is True

    # bool must NOT satisfy integer
    bad_bool = dict(payload, amount=True)
    rep_bool = validate_quipu_2_1(data_to_quipu(bad_bool, doc_id="pay.bad", version=QUIPU_V2_1))
    assert rep_bool["valid"] is False
    assert any(f["law"] == "QLAW_11_SCHEMA_CONFORMANCE" for f in rep_bool["findings"])

    # duplicate items must fail uniqueItems
    bad_tags = dict(payload, tags=["dup", "dup"])
    rep_tags = validate_quipu_2_1(data_to_quipu(bad_tags, doc_id="pay.dup", version=QUIPU_V2_1))
    assert rep_tags["valid"] is False


def test_qlaw_12_ref_integrity_cyclic_and_cross_knot() -> None:
    cyclic_doc = data_to_quipu(
        {
            "@components": {
                "schemas": {
                    "A": {"$ref": "#/@components/schemas/B"},
                    "B": {"$ref": "#/@components/schemas/A"},
                }
            }
        },
        doc_id="cyclic",
        version=QUIPU_V2_1,
    )
    rep = validate_quipu_2_1(cyclic_doc)
    assert rep["valid"] is False
    assert any(
        f["law"] == "QLAW_12_REF_INTEGRITY" and "Cyclic" in f["message"]
        for f in rep["findings"]
    )

    cross_doc = data_to_quipu(
        {
            "@schema": {
                "type": "object",
                "properties": {
                    "user": {"$ref": "quipu://users-knot-01#/components/schemas/User"}
                },
            },
            "user": {"id": "u-1"},
        },
        doc_id="cross",
        version=QUIPU_V2_1,
    )
    # Offline without resolver: syntactically valid cross-knot ref passes
    assert validate_quipu_2_1(cross_doc)["valid"] is True

    # With resolver returning target schema: validates against resolved schema
    def _resolver(knot: str, ptr: str) -> dict[str, object] | None:
        if knot == "users-knot-01" and ptr == "#/components/schemas/User":
            return {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}
        return None

    assert validate_quipu_2_1(cross_doc, resolver=_resolver)["valid"] is True
    assert validate_quipu_2_1(cross_doc, resolver=lambda _k, _p: None)["valid"] is False


def test_openapi_3_1_and_json_schema_bidirectional_projection() -> None:
    wire = sample_quipu("2.1")
    oa = quipu_to_openapi_3_1(wire)
    assert oa["openapi"] == "3.1.0"
    assert oa["jsonSchemaDialect"] == "https://json-schema.org/draft/2020-12/schema"
    assert "StageMetric" in oa["components"]["schemas"]
    assert "recordMetric" in oa["x-quipu-operations"]

    roundtrip_doc = openapi_3_1_to_quipu(oa, doc_id="roundtrip.oa")
    assert roundtrip_doc.version == QUIPU_V2_1
    assert verify_quipu(roundtrip_doc)["valid"] is True

    js = quipu_to_json_schema_2020_12(wire)
    assert js["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert "StageMetric" in js["$defs"]

    js_doc = json_schema_2020_12_to_quipu(js, doc_id="roundtrip.js")
    assert js_doc.version == QUIPU_V2_1
    assert verify_quipu(js_doc)["valid"] is True


def test_meta_schema_and_cli_schema_subcommands(tmp_path: Path, capsys: object) -> None:
    meta = load_quipu_2_1_meta_schema()
    assert meta["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert "@components" in meta["properties"]

    qfile = tmp_path / "sample.quipu"
    qfile.write_text(sample_quipu("2.1"), encoding="utf-8")

    val_args = ["schema", "--schema-action", "validate", "--file", str(qfile), "--json"]
    assert quipu_cli_main(val_args) == 0
    assert quipu_cli_main(["schema", "--schema-action", "to-openapi", "--file", str(qfile)]) == 0
    js_args = ["schema", "--schema-action", "to-json-schema", "--file", str(qfile)]
    assert quipu_cli_main(js_args) == 0
    assert quipu_cli_main(["schema", "--schema-action", "meta-schema"]) == 0

    oa_file = tmp_path / "openapi.json"
    oa_json = json.dumps(quipu_to_openapi_3_1(qfile.read_text(encoding="utf-8")))
    oa_file.write_text(oa_json, encoding="utf-8")
    from_oa = ["schema", "--schema-action", "from-openapi", "--file", str(oa_file), "--json"]
    assert quipu_cli_main(from_oa) == 0
