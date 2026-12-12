"""quipu.schema_2_1 — QUIPU/2.1 Schema-First Engine (OpenAPI 3.1.0 & JSON Schema 2020-12).

Pure-stdlib implementation providing:
- QLAW_11_SCHEMA_CONFORMANCE: Draft 2020-12 structural & payload validation
- QLAW_12_REF_INTEGRITY: Internal (#/...) & cross-knot (quipu://<knot>#/...) $ref checks
- Lossless bidirectional projection: QUIPU/2.1 <-> OpenAPI 3.1.0 & JSON Schema 2020-12
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import uuid
from collections.abc import Callable
from datetime import date, datetime, time
from pathlib import Path
from typing import Any

from .ast_nodes import (
    DEFAULT_SCHEMA_DIALECT,
    DEFAULT_SCHEMA_URI,
    QUIPU_V2_1,
    QuipuDocument,
    QuipuSyntaxError,
)
from .codec import data_to_quipu, parse_quipu, quipu_to_data

MAX_REF_DEPTH = 32
MAX_REF_EXPANSIONS = 1_024
MAX_PATTERN_LEN = 512

_CROSS_KNOT_REF_RE = re.compile(r"^quipu://([A-Za-z0-9_.\-:]+)(#/[^\s]*)$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_URI_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+$")

_PRIMITIVE_TYPES = frozenset(
    {"null", "boolean", "object", "array", "number", "integer", "string"}
)

RefResolver = Callable[[str, str], Any]


def _add_finding(
    findings: list[dict[str, str]],
    law: str,
    path: str,
    message: str,
    severity: str = "error",
) -> None:
    findings.append({"law": law, "path": path, "severity": severity, "message": message})


def _unescape_pointer_segment(seg: str) -> str:
    return seg.replace("~1", "/").replace("~0", "~")


def resolve_json_pointer(root: Any, pointer: str) -> tuple[bool, Any]:
    """Resolves an RFC 6901 JSON Pointer (#/a/b) against a Python data tree."""
    if pointer in ("#", "#/"):
        return True, root
    if not pointer.startswith("#/"):
        return False, None
    cur = root
    for raw_seg in pointer[2:].split("/"):
        seg = _unescape_pointer_segment(raw_seg)
        if isinstance(cur, dict):
            if seg not in cur:
                return False, None
            cur = cur[seg]
        elif isinstance(cur, list):
            if not seg.isdigit():
                return False, None
            idx = int(seg)
            if idx < 0 or idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


def _resolve_ref_target(
    ref: str,
    root: Any,
    resolver: RefResolver | None = None,
) -> tuple[bool, Any, str | None]:
    """Resolves internal (#/...) or cross-knot (quipu://<knot>#/...) $ref."""
    if ref.startswith("#/"):
        found, target = resolve_json_pointer(root, ref)
        return found, target, None if found else f"Unresolved internal $ref {ref!r}"
    match = _CROSS_KNOT_REF_RE.match(ref)
    if match:
        knot_id, pointer = match.group(1), match.group(2)
        if resolver is None:
            return True, None, None  # Syntactically valid cross-knot ref in offline mode
        target = resolver(knot_id, pointer)
        if target is None:
            return False, None, f"Unresolved cross-knot $ref {ref!r}"
        return True, target, None
    return False, None, f"Invalid $ref syntax {ref!r}"


def _matches_json_type(val: Any, type_name: str) -> bool:
    if type_name == "null":
        return val is None
    if type_name == "boolean":
        return isinstance(val, bool)
    if type_name == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if type_name == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)
    if type_name == "string":
        return isinstance(val, str)
    if type_name == "array":
        return isinstance(val, list)
    if type_name == "object":
        return isinstance(val, dict)
    return False


def _json_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return bool(a == b)


def _check_format(val: str, fmt: str) -> bool:
    if fmt == "email":
        return bool(_EMAIL_RE.match(val))
    if fmt == "uri":
        return bool(_URI_RE.match(val))
    if fmt == "sha256":
        return bool(_SHA256_RE.match(val))
    if fmt == "uuid":
        try:
            uuid.UUID(val)
            return True
        except ValueError:
            return False
    if fmt == "ipv4":
        try:
            ipaddress.IPv4Address(val)
            return True
        except ValueError:
            return False
    if fmt == "ipv6":
        try:
            ipaddress.IPv6Address(val)
            return True
        except ValueError:
            return False
    if fmt == "date":
        try:
            date.fromisoformat(val)
            return True
        except ValueError:
            return False
    if fmt == "time":
        try:
            time.fromisoformat(val.replace("Z", "+00:00"))
            return True
        except ValueError:
            return False
    if fmt == "date-time":
        try:
            datetime.fromisoformat(val.replace("Z", "+00:00"))
            return True
        except ValueError:
            return False
    return True


def _validate_value_against_schema(
    val: Any,
    schema: Any,
    root: Any,
    path: str,
    *,
    resolver: RefResolver | None = None,
    active_refs: frozenset[str] = frozenset(),
    depth: int = 0,
) -> list[str]:
    """Validates a Python value against a JSON Schema Draft 2020-12 schema object."""
    if depth > MAX_REF_DEPTH:
        return [f"{path}: exceeded MAX_REF_DEPTH ({MAX_REF_DEPTH})"]
    if isinstance(schema, bool):
        return [] if schema else [f"{path}: rejected by false schema"]
    if not isinstance(schema, dict):
        return [f"{path}: schema must be object or boolean"]

    errors: list[str] = []

    if "$ref" in schema:
        ref = schema["$ref"]
        if not isinstance(ref, str):
            return [f"{path}: $ref must be a string"]
        if ref in active_refs:
            return [f"{path}: cyclic $ref {ref!r} detected"]
        found, target, err = _resolve_ref_target(ref, root, resolver)
        if not found:
            return [f"{path}: {err}"]
        if target is not None:
            errors.extend(
                _validate_value_against_schema(
                    val,
                    target,
                    root,
                    path,
                    resolver=resolver,
                    active_refs=active_refs | {ref},
                    depth=depth + 1,
                )
            )

    if "type" in schema:
        t_spec = schema["type"]
        allowed = [t_spec] if isinstance(t_spec, str) else list(t_spec)
        if not any(_matches_json_type(val, t) for t in allowed):
            errors.append(f"{path}: expected type {t_spec!r}, got {type(val).__name__}")

    if "const" in schema and not _json_equal(val, schema["const"]):
        errors.append(f"{path}: value {val!r} != const {schema['const']!r}")

    if "enum" in schema:
        enum_vals = schema["enum"]
        if not isinstance(enum_vals, list) or not any(_json_equal(val, e) for e in enum_vals):
            errors.append(f"{path}: value {val!r} not in enum {enum_vals!r}")

    if isinstance(val, str):
        if "minLength" in schema and len(val) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(val)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(val) > int(schema["maxLength"]):
            errors.append(f"{path}: string length {len(val)} > maxLength {schema['maxLength']}")
        if "pattern" in schema:
            pat = schema["pattern"]
            if not isinstance(pat, str) or len(pat) > MAX_PATTERN_LEN:
                errors.append(f"{path}: invalid or oversized pattern")
            else:
                try:
                    if not re.search(pat, val):
                        errors.append(f"{path}: string {val!r} does not match pattern {pat!r}")
                except re.error as exc:
                    errors.append(f"{path}: invalid regex pattern {pat!r}: {exc}")
        if "format" in schema and isinstance(schema["format"], str) and not _check_format(
            val, schema["format"]
        ):
            errors.append(f"{path}: string {val!r} failed format {schema['format']!r}")

    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if "minimum" in schema and val < schema["minimum"]:
            errors.append(f"{path}: {val} < minimum {schema['minimum']}")
        if "maximum" in schema and val > schema["maximum"]:
            errors.append(f"{path}: {val} > maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and val <= schema["exclusiveMinimum"]:
            errors.append(f"{path}: {val} <= exclusiveMinimum {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and val >= schema["exclusiveMaximum"]:
            errors.append(f"{path}: {val} >= exclusiveMaximum {schema['exclusiveMaximum']}")
        if "multipleOf" in schema and schema["multipleOf"] > 0:
            rem = val % schema["multipleOf"]
            if not math.isclose(rem, 0.0, abs_tol=1e-9) and not math.isclose(
                rem, schema["multipleOf"], abs_tol=1e-9
            ):
                errors.append(f"{path}: {val} is not a multipleOf {schema['multipleOf']}")

    if isinstance(val, list):
        if "minItems" in schema and len(val) < int(schema["minItems"]):
            errors.append(f"{path}: array length {len(val)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(val) > int(schema["maxItems"]):
            errors.append(f"{path}: array length {len(val)} > maxItems {schema['maxItems']}")
        if schema.get("uniqueItems"):
            for i in range(len(val)):
                for j in range(i + 1, len(val)):
                    if _json_equal(val[i], val[j]):
                        errors.append(f"{path}: array violates uniqueItems at indices {i}, {j}")
                        break
        prefix_items = schema.get("prefixItems")
        start_idx = 0
        if isinstance(prefix_items, list):
            for idx, p_schema in enumerate(prefix_items):
                if idx < len(val):
                    errors.extend(
                        _validate_value_against_schema(
                            val[idx],
                            p_schema,
                            root,
                            f"{path}[{idx}]",
                            resolver=resolver,
                            active_refs=active_refs,
                            depth=depth + 1,
                        )
                    )
            start_idx = len(prefix_items)
        if "items" in schema:
            item_schema = schema["items"]
            for idx in range(start_idx, len(val)):
                errors.extend(
                    _validate_value_against_schema(
                        val[idx],
                        item_schema,
                        root,
                        f"{path}[{idx}]",
                        resolver=resolver,
                        active_refs=active_refs,
                        depth=depth + 1,
                    )
                )

    if isinstance(val, dict):
        if "minProperties" in schema and len(val) < int(schema["minProperties"]):
            errors.append(
                f"{path}: property count {len(val)} < minProperties {schema['minProperties']}"
            )
        if "maxProperties" in schema and len(val) > int(schema["maxProperties"]):
            errors.append(
                f"{path}: property count {len(val)} > maxProperties {schema['maxProperties']}"
            )
        req = schema.get("required")
        if isinstance(req, list):
            for key in req:
                if key not in val:
                    errors.append(f"{path}: missing required property {key!r}")
        props = schema.get("properties")
        props_dict = props if isinstance(props, dict) else {}
        add_props = schema.get("additionalProperties", True)
        for k, v in val.items():
            if k in props_dict:
                errors.extend(
                    _validate_value_against_schema(
                        v,
                        props_dict[k],
                        root,
                        f"{path}.{k}",
                        resolver=resolver,
                        active_refs=active_refs,
                        depth=depth + 1,
                    )
                )
            elif add_props is False:
                errors.append(f"{path}: additional property {k!r} is forbidden")
            elif isinstance(add_props, dict):
                errors.extend(
                    _validate_value_against_schema(
                        v,
                        add_props,
                        root,
                        f"{path}.{k}",
                        resolver=resolver,
                        active_refs=active_refs,
                        depth=depth + 1,
                    )
                )

    if "allOf" in schema and isinstance(schema["allOf"], list):
        for idx, sub in enumerate(schema["allOf"]):
            errors.extend(
                _validate_value_against_schema(
                    val,
                    sub,
                    root,
                    f"{path}<allOf[{idx}]>",
                    resolver=resolver,
                    active_refs=active_refs,
                    depth=depth + 1,
                )
            )

    if "anyOf" in schema and isinstance(schema["anyOf"], list):
        matched_any = any(
            not _validate_value_against_schema(
                val,
                sub,
                root,
                path,
                resolver=resolver,
                active_refs=active_refs,
                depth=depth + 1,
            )
            for sub in schema["anyOf"]
        )
        if not matched_any:
            errors.append(f"{path}: value did not match any schema in anyOf")

    if "oneOf" in schema and isinstance(schema["oneOf"], list):
        matches = sum(
            1
            for sub in schema["oneOf"]
            if not _validate_value_against_schema(
                val,
                sub,
                root,
                path,
                resolver=resolver,
                active_refs=active_refs,
                depth=depth + 1,
            )
        )
        if matches != 1:
            errors.append(f"{path}: expected exactly 1 oneOf match, got {matches}")

    if "not" in schema:
        sub_errs = _validate_value_against_schema(
            val,
            schema["not"],
            root,
            path,
            resolver=resolver,
            active_refs=active_refs,
            depth=depth + 1,
        )
        if not sub_errs:
            errors.append(f"{path}: value matched forbidden 'not' schema")

    if "discriminator" in schema and isinstance(val, dict):
        disc = schema["discriminator"]
        if isinstance(disc, dict) and isinstance(disc.get("propertyName"), str):
            pname = disc["propertyName"]
            if pname not in val or not isinstance(val[pname], str):
                errors.append(f"{path}: missing string discriminator property {pname!r}")
            elif isinstance(disc.get("mapping"), dict) and val[pname] in disc["mapping"]:
                mapped_ref = disc["mapping"][val[pname]]
                errors.extend(
                    _validate_value_against_schema(
                        val,
                        {"$ref": mapped_ref},
                        root,
                        path,
                        resolver=resolver,
                        active_refs=active_refs,
                        depth=depth + 1,
                    )
                )

    return errors


def _walk_refs(
    node: Any,
    root: Any,
    path: str,
    findings: list[dict[str, str]],
    *,
    resolver: RefResolver | None = None,
    expansions: list[int] | None = None,
) -> None:
    if expansions is None:
        expansions = [0]
    if isinstance(node, dict):
        if "$ref" in node:
            ref = node["$ref"]
            expansions[0] += 1
            if expansions[0] > MAX_REF_EXPANSIONS:
                _add_finding(
                    findings,
                    "QLAW_12_REF_INTEGRITY",
                    path,
                    f"Exceeded MAX_REF_EXPANSIONS ({MAX_REF_EXPANSIONS})",
                )
                return
            if not isinstance(ref, str):
                _add_finding(findings, "QLAW_12_REF_INTEGRITY", path, "$ref must be a string")
            else:
                ok, target, err = _resolve_ref_target(ref, root, resolver)
                if not ok:
                    _add_finding(
                        findings,
                        "QLAW_12_REF_INTEGRITY",
                        f"{path}.$ref",
                        err or f"Unresolved $ref {ref!r}",
                    )
                elif target is not None:
                    # Check for cycles along the $ref chain
                    seen = {ref}
                    cur = target
                    depth = 0
                    while isinstance(cur, dict) and isinstance(cur.get("$ref"), str):
                        nxt = cur["$ref"]
                        depth += 1
                        if depth > MAX_REF_DEPTH:
                            _add_finding(
                                findings,
                                "QLAW_12_REF_INTEGRITY",
                                f"{path}.$ref",
                                f"$ref chain exceeded MAX_REF_DEPTH ({MAX_REF_DEPTH})",
                            )
                            break
                        if nxt in seen:
                            _add_finding(
                                findings,
                                "QLAW_12_REF_INTEGRITY",
                                f"{path}.$ref",
                                f"Cyclic $ref chain detected via {nxt!r}",
                            )
                            break
                        seen.add(nxt)
                        ok2, cur, err2 = _resolve_ref_target(nxt, root, resolver)
                        if not ok2:
                            _add_finding(
                                findings,
                                "QLAW_12_REF_INTEGRITY",
                                f"{path}.$ref",
                                err2 or f"Unresolved chained $ref {nxt!r}",
                            )
                            break
        disc = node.get("discriminator")
        if isinstance(disc, dict) and isinstance(disc.get("mapping"), dict):
            for key, mapped_ref in disc["mapping"].items():
                if not isinstance(mapped_ref, str):
                    _add_finding(
                        findings,
                        "QLAW_12_REF_INTEGRITY",
                        f"{path}.discriminator.mapping.{key}",
                        "Discriminator mapping target must be a string $ref",
                    )
                else:
                    ok, _t, err = _resolve_ref_target(mapped_ref, root, resolver)
                    if not ok:
                        _add_finding(
                            findings,
                            "QLAW_12_REF_INTEGRITY",
                            f"{path}.discriminator.mapping.{key}",
                            err or f"Unresolved discriminator target {mapped_ref!r}",
                        )
        for k, v in node.items():
            _walk_refs(v, root, f"{path}.{k}", findings, resolver=resolver, expansions=expansions)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _walk_refs(
                item, root, f"{path}[{idx}]", findings, resolver=resolver, expansions=expansions
            )


def check_qlaw_12_ref_integrity(
    data: Any,
    findings: list[dict[str, str]],
    *,
    resolver: RefResolver | None = None,
) -> None:
    """QLAW_12_REF_INTEGRITY: Verifies all $ref and discriminator targets acyclically."""
    _walk_refs(data, data, "$", findings, resolver=resolver)


def _check_schema_definition(schema: Any, path: str, findings: list[dict[str, str]]) -> None:
    if isinstance(schema, bool):
        return
    if not isinstance(schema, dict):
        _add_finding(
            findings,
            "QLAW_11_SCHEMA_CONFORMANCE",
            path,
            f"Schema must be object or boolean, got {type(schema).__name__}",
        )
        return
    if "type" in schema:
        t_val = schema["type"]
        if isinstance(t_val, str):
            if t_val not in _PRIMITIVE_TYPES:
                _add_finding(
                    findings,
                    "QLAW_11_SCHEMA_CONFORMANCE",
                    f"{path}.type",
                    f"Unknown JSON Schema type {t_val!r}",
                )
        elif isinstance(t_val, list):
            if not t_val or not all(isinstance(x, str) and x in _PRIMITIVE_TYPES for x in t_val):
                _add_finding(
                    findings,
                    "QLAW_11_SCHEMA_CONFORMANCE",
                    f"{path}.type",
                    f"Invalid type array {t_val!r}",
                )
        else:
            _add_finding(
                findings,
                "QLAW_11_SCHEMA_CONFORMANCE",
                f"{path}.type",
                f"Schema type must be string or list, got {type(t_val).__name__}",
            )
    if "pattern" in schema:
        pat = schema["pattern"]
        if not isinstance(pat, str) or len(pat) > MAX_PATTERN_LEN:
            _add_finding(
                findings,
                "QLAW_11_SCHEMA_CONFORMANCE",
                f"{path}.pattern",
                f"Pattern must be a string <= {MAX_PATTERN_LEN} chars",
            )
        else:
            try:
                re.compile(pat)
            except re.error as exc:
                _add_finding(
                    findings,
                    "QLAW_11_SCHEMA_CONFORMANCE",
                    f"{path}.pattern",
                    f"Invalid regex pattern {pat!r}: {exc}",
                )
    props = schema.get("properties")
    if isinstance(props, dict):
        for k, sub in props.items():
            _check_schema_definition(sub, f"{path}.properties.{k}", findings)
    for kw in ("oneOf", "anyOf", "allOf", "prefixItems"):
        if kw in schema and isinstance(schema[kw], list):
            for idx, sub in enumerate(schema[kw]):
                _check_schema_definition(sub, f"{path}.{kw}[{idx}]", findings)
    for kw in ("items", "not"):
        if kw in schema:
            _check_schema_definition(schema[kw], f"{path}.{kw}", findings)


def check_qlaw_11_schema_conformance(
    data: Any,
    findings: list[dict[str, str]],
    *,
    resolver: RefResolver | None = None,
) -> None:
    """QLAW_11_SCHEMA_CONFORMANCE: Validates @info, @components, @operations, and @schema."""
    if not isinstance(data, dict):
        return

    if "@info" in data:
        info = data["@info"]
        if not isinstance(info, dict):
            _add_finding(findings, "QLAW_11_SCHEMA_CONFORMANCE", "$.@info", "@info must be a map")
        else:
            for req in ("title", "version"):
                if not isinstance(info.get(req), str) or not info[req].strip():
                    _add_finding(
                        findings,
                        "QLAW_11_SCHEMA_CONFORMANCE",
                        f"$.@info.{req}",
                        f"@info.{req} must be a non-empty string",
                    )

    components = data.get("@components")
    if isinstance(components, dict) and isinstance(components.get("schemas"), dict):
        for s_name, s_def in components["schemas"].items():
            _check_schema_definition(s_def, f"$.@components.schemas.{s_name}", findings)

    operations = data.get("@operations")
    if isinstance(operations, dict):
        for op_name, op_def in operations.items():
            if not isinstance(op_def, dict):
                _add_finding(
                    findings,
                    "QLAW_11_SCHEMA_CONFORMANCE",
                    f"$.@operations.{op_name}",
                    "Operation descriptor must be a map",
                )
                continue
            for io_key in ("input", "output"):
                if io_key in op_def:
                    _check_schema_definition(
                        op_def[io_key], f"$.@operations.{op_name}.{io_key}", findings
                    )

    if "@schema" in data:
        root_schema = data["@schema"]
        _check_schema_definition(root_schema, "$.@schema", findings)
        # Validate payload keys (excluding @-prefixed and $-prefixed schema metadata blocks)
        payload = {
            k: v
            for k, v in data.items()
            if not k.startswith("@") and not k.startswith("$")
        }
        if payload:
            for err in _validate_value_against_schema(
                payload, root_schema, data, "$", resolver=resolver
            ):
                _add_finding(findings, "QLAW_11_SCHEMA_CONFORMANCE", "$.@schema", err)


def validate_quipu_2_1(
    doc_or_text: QuipuDocument | str,
    *,
    resolver: RefResolver | None = None,
) -> dict[str, Any]:
    """Runs QLAW_11_SCHEMA_CONFORMANCE and QLAW_12_REF_INTEGRITY on a QUIPU/2.1 document."""
    try:
        doc = parse_quipu(doc_or_text) if isinstance(doc_or_text, str) else doc_or_text
    except QuipuSyntaxError as exc:
        return {
            "valid": False,
            "verdict": "SYNTAX_ERROR",
            "version": QUIPU_V2_1,
            "findings_count": 1,
            "findings": [
                {
                    "law": "QLAW_11_SCHEMA_CONFORMANCE",
                    "path": "$",
                    "severity": "error",
                    "message": str(exc),
                }
            ],
        }
    data = quipu_to_data(doc)
    findings: list[dict[str, str]] = []
    check_qlaw_12_ref_integrity(data, findings, resolver=resolver)
    check_qlaw_11_schema_conformance(data, findings, resolver=resolver)
    valid = len(findings) == 0
    return {
        "valid": valid,
        "verdict": "VERIFIED" if valid else "VIOLATION",
        "version": doc.version,
        "doc_id": doc.doc_id,
        "findings_count": len(findings),
        "findings": findings,
    }


def _rewrite_refs_for_export(obj: Any, *, from_prefix: str, to_prefix: str) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k == "$ref" and isinstance(v, str) and v.startswith(from_prefix):
                out[k] = to_prefix + v[len(from_prefix) :]
            else:
                out[k] = _rewrite_refs_for_export(v, from_prefix=from_prefix, to_prefix=to_prefix)
        return out
    if isinstance(obj, list):
        return [
            _rewrite_refs_for_export(i, from_prefix=from_prefix, to_prefix=to_prefix)
            for i in obj
        ]
    return obj


def quipu_to_openapi_3_1(doc_or_text: QuipuDocument | str) -> dict[str, Any]:
    """Projects a QUIPU/2.1 document losslessly into an OpenAPI 3.1.0 specification dict."""
    doc = parse_quipu(doc_or_text) if isinstance(doc_or_text, str) else doc_or_text
    data = quipu_to_data(doc)
    if not isinstance(data, dict):
        data = {}
    info = data.get("@info") or {"title": doc.doc_id, "version": "1.0.0"}
    raw_components = data.get("@components") or {}
    components = _rewrite_refs_for_export(
        raw_components, from_prefix="#/@components/", to_prefix="#/components/"
    )
    paths = _rewrite_refs_for_export(
        data.get("@paths") or {}, from_prefix="#/@components/", to_prefix="#/components/"
    )
    spec: dict[str, Any] = {
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": info,
        "paths": paths,
    }
    if components:
        spec["components"] = components
    if "@operations" in data:
        spec["x-quipu-operations"] = _rewrite_refs_for_export(
            data["@operations"], from_prefix="#/@components/", to_prefix="#/components/"
        )
    if "@contracts" in data:
        spec["x-quipu-contracts"] = data["@contracts"]
    if "@schema" in data:
        spec["x-quipu-schema"] = _rewrite_refs_for_export(
            data["@schema"], from_prefix="#/@components/", to_prefix="#/components/"
        )
    return spec


def openapi_3_1_to_quipu(
    spec: dict[str, Any],
    *,
    doc_id: str = "openapi-spec",
    mode: str = "sealed",
) -> QuipuDocument:
    """Converts an OpenAPI 3.1.0 specification dict into a canonical QUIPU/2.1 QuipuDocument."""
    body: dict[str, Any] = {}
    if "info" in spec:
        body["@info"] = spec["info"]
    if "components" in spec:
        body["@components"] = _rewrite_refs_for_export(
            spec["components"], from_prefix="#/components/", to_prefix="#/@components/"
        )
    if "paths" in spec:
        body["@paths"] = _rewrite_refs_for_export(
            spec["paths"], from_prefix="#/components/", to_prefix="#/@components/"
        )
    if "x-quipu-operations" in spec:
        body["@operations"] = _rewrite_refs_for_export(
            spec["x-quipu-operations"], from_prefix="#/components/", to_prefix="#/@components/"
        )
    if "x-quipu-contracts" in spec:
        body["@contracts"] = spec["x-quipu-contracts"]
    if "x-quipu-schema" in spec:
        body["@schema"] = _rewrite_refs_for_export(
            spec["x-quipu-schema"], from_prefix="#/components/", to_prefix="#/@components/"
        )
    return data_to_quipu(
        body,
        doc_id=doc_id,
        mode=mode,
        version=QUIPU_V2_1,
        schema_uri=DEFAULT_SCHEMA_URI,
        dialect=DEFAULT_SCHEMA_DIALECT,
    )


def quipu_to_json_schema_2020_12(doc_or_text: QuipuDocument | str) -> dict[str, Any]:
    """Projects a QUIPU/2.1 document into a standalone JSON Schema Draft 2020-12 dict."""
    doc = parse_quipu(doc_or_text) if isinstance(doc_or_text, str) else doc_or_text
    data = quipu_to_data(doc)
    if not isinstance(data, dict):
        data = {}
    root_schema = _rewrite_refs_for_export(
        data.get("@schema") or {"type": "object"},
        from_prefix="#/@components/schemas/",
        to_prefix="#/$defs/",
    )
    out: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": doc.schema_uri or f"quipu://{doc.doc_id}",
    }
    if isinstance(root_schema, dict):
        out.update(root_schema)
    components = data.get("@components")
    if isinstance(components, dict) and isinstance(components.get("schemas"), dict):
        out["$defs"] = _rewrite_refs_for_export(
            components["schemas"],
            from_prefix="#/@components/schemas/",
            to_prefix="#/$defs/",
        )
    elif "$defs" in data and isinstance(data["$defs"], dict):
        out["$defs"] = data["$defs"]
    return out


def json_schema_2020_12_to_quipu(
    schema: dict[str, Any],
    *,
    doc_id: str = "json-schema",
    mode: str = "sealed",
) -> QuipuDocument:
    """Converts a JSON Schema Draft 2020-12 dict into a canonical QUIPU/2.1 QuipuDocument."""
    schema_copy = dict(schema)
    defs = schema_copy.pop("$defs", None)
    schema_copy.pop("$schema", None)
    schema_uri = schema_copy.pop("$id", DEFAULT_SCHEMA_URI)
    body: dict[str, Any] = {
        "@info": {
            "title": str(schema_copy.get("title") or doc_id),
            "version": "1.0.0",
        },
        "@schema": _rewrite_refs_for_export(
            schema_copy, from_prefix="#/$defs/", to_prefix="#/@components/schemas/"
        ),
    }
    if isinstance(defs, dict):
        body["@components"] = {
            "schemas": _rewrite_refs_for_export(
                defs, from_prefix="#/$defs/", to_prefix="#/@components/schemas/"
            )
        }
    return data_to_quipu(
        body,
        doc_id=doc_id,
        mode=mode,
        version=QUIPU_V2_1,
        schema_uri=str(schema_uri),
        dialect=DEFAULT_SCHEMA_DIALECT,
    )


def load_quipu_2_1_meta_schema() -> dict[str, Any]:
    """Loads the bundled QUIPU/2.1 JSON Schema Draft 2020-12 meta-schema."""
    schema_path = Path(__file__).resolve().parents[2] / "schemas" / "quipu-2.1.schema.json"
    data: dict[str, Any] = json.loads(schema_path.read_text(encoding="utf-8"))
    return data
