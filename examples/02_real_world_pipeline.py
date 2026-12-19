"""Real-world pipeline: v1 -> v2 upgrade, working -> summary distillation, and hub linking."""

from __future__ import annotations

import quipu


def main() -> None:
    v1_wire = quipu.sample_quipu_v1()
    v2_doc = quipu.upgrade_quipu_to_v2(v1_wire, admin_tier="working", tag="pipeline")
    summary_doc = quipu.distill_working_to_summary(v2_doc, doc_id="pipeline.summary")

    hub_doc = quipu.link_quipus(
        {"legacy": v1_wire, "rollup": summary_doc},
        hub_id="HubMain",
        doc_id="pipeline.hub",
    )
    report = quipu.verify(hub_doc)
    assert report["valid"] is True  # noqa: S101

    hub_data = quipu.loads(quipu.dump_quipu(hub_doc))
    print(f"Hub '{hub_data['hub_id']}' linked {len(hub_data['members'])} packets")
    print(quipu.render_quipu_micro(hub_doc))


if __name__ == "__main__":
    main()
