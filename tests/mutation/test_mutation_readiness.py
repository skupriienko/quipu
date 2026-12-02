"""Mutation-readiness tests targeting quipu.compat edge cases and invariants."""

from __future__ import annotations

import pytest

import quipu


def test_version_detection_and_upgrade_downgrade_contracts() -> None:
    v1_wire = quipu.sample_quipu_v1()
    assert quipu.detect_quipu_version(v1_wire) == quipu.QUIPU_V1
    assert quipu.is_quipu_v1(v1_wire) is True
    assert quipu.is_quipu_v2(v1_wire) is False

    v2_doc = quipu.upgrade_quipu_to_v2(v1_wire, admin_tier="working", tag="rel", hub="HubZ")
    assert quipu.is_quipu_v2(v2_doc) is True
    assert quipu.is_quipu_v1(v2_doc) is False
    assert v2_doc.admin_tier == quipu.AdminTier.WORKING
    assert v2_doc.tag == "rel"
    assert v2_doc.hub == "HubZ"
    assert v2_doc.parent is not None and v2_doc.parent.startswith("quipu-")
    assert v2_doc.seal is not None
    assert quipu.verify(v2_doc)["valid"] is True

    back_v1 = quipu.downgrade_quipu_to_v1(v2_doc)
    assert back_v1.version == quipu.QUIPU_V1
    assert back_v1.admin_tier is None
    assert back_v1.tag is None
    assert back_v1.hub is None
    assert back_v1.seal is not None
    assert quipu.verify(back_v1)["valid"] is True


def test_distill_and_link_quipus_contracts() -> None:
    base_wire = quipu.dumps(
        {
            "rows": [
                {"name": "alpha", "tokens": 10, "ok": True},
                {"name": "beta", "tokens": 25, "ok": False},
            ]
        },
        doc_id="work.batch",
        mode="sealed",
    )
    v2_doc = quipu.upgrade_quipu_to_v2(base_wire, admin_tier="working", tag="metrics")
    summary = quipu.distill_working_to_summary(v2_doc)
    assert summary.doc_id == "work.batch.summary"
    assert summary.admin_tier == quipu.AdminTier.SUMMARY
    assert summary.tag == "metrics"
    assert summary.parent is not None and summary.parent.startswith("quipu-")
    summary_data = quipu.loads(quipu.dump_quipu(summary))
    assert summary_data["rows"]["row_count"] == 2
    assert summary_data["rows"]["column_count"] == 3
    assert summary_data["rows"]["numeric_sums"]["tokens"] == 35

    with pytest.raises(ValueError, match="at least one"):
        quipu.link_quipus({})

    hub = quipu.link_quipus({"b": summary, "a": quipu.sample_quipu_v1()}, hub_id="HubM")
    assert hub.hub == "HubM"
    assert hub.admin_tier == quipu.AdminTier.SUMMARY
    assert quipu.verify(hub)["valid"] is True
    hub_data = quipu.loads(quipu.dump_quipu(hub))
    assert [r["slot"] for r in hub_data["members"]] == ["a", "b"]
