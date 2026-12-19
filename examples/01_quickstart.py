"""Quickstart example: lossless JSON roundtrip, sealing, verification, and ASCII cord view."""

from __future__ import annotations

import quipu


def main() -> None:
    payload = {
        "service": "edge-gateway",
        "metrics": [
            {"stage": "lint", "tokens": 42, "ok": True},
            {"stage": "test", "tokens": 118, "ok": True},
        ],
    }

    wire = quipu.dumps(payload, doc_id="ci.quickstart", mode="sealed")
    assert quipu.loads(wire) == payload  # noqa: S101

    report = quipu.verify(wire)
    assert report["valid"] is True  # noqa: S101

    print(f"Backend: {quipu.active_backend()} | Knot: {report['knot']}")
    print(quipu.draw(wire, max_rows=5))


if __name__ == "__main__":
    main()
