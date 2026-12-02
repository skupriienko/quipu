"""Integration tests for CLI workflows, MCP JSON-RPC, and quipu-rs binary."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

import quipu
from quipu.cli import main as cli_main
from quipu.mcp_server import QuipuMCPServer

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_cli_verify_and_roundtrip_integration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    json_path = tmp_path / "payload.json"
    quipu_path = tmp_path / "payload.quipu"
    payload = {"service": "edge", "rows": [{"id": 1, "ok": True}, {"id": 2, "ok": False}]}
    json_path.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main(["from-json", "--file", str(json_path), "--mode", "sealed"])
    assert rc == 0
    wire = capsys.readouterr().out
    quipu_path.write_text(wire, encoding="utf-8")

    rc_verify = cli_main(["verify", "--file", str(quipu_path), "--json"])
    assert rc_verify == 0
    report = json.loads(capsys.readouterr().out)
    assert report["valid"] is True

    rc_to_json = cli_main(["to-json", "--file", str(quipu_path)])
    assert rc_to_json == 0
    assert json.loads(capsys.readouterr().out) == payload


def test_mcp_server_end_to_end_initialize_and_verify() -> None:
    server = QuipuMCPServer()
    init_resp = server.handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    )
    assert init_resp is not None
    assert "result" in init_resp

    sample = quipu.sample_quipu()
    call_resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "quipu_codec",
                "arguments": {"action": "verify", "quipu_text": sample},
            },
        }
    )
    assert call_resp is not None
    content_text = call_resp["result"]["content"][0]["text"]
    assert json.loads(content_text)["valid"] is True


def test_rust_binary_version_and_pipe_if_present() -> None:
    release_bin = _REPO_ROOT / "rust" / "target" / "release" / "quipu-rs"
    if not release_bin.is_file():
        pytest.skip("Release quipu-rs binary not built in this environment")
    ver = subprocess.run(
        [str(release_bin), "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert ver.stdout.strip().startswith("quipu-rs ")
    payload = b"{a: 1}"
    framed = f"{len(payload)}\n".encode("ascii") + payload
    pipe = subprocess.run(
        [str(release_bin), "--worker"],
        input=framed,
        capture_output=True,
        check=True,
    )
    _, _, body = pipe.stdout.partition(b"\n")
    parsed = json.loads(body.decode("utf-8"))
    assert parsed["backend"] == "rust"
    assert parsed["balanced"] is True
