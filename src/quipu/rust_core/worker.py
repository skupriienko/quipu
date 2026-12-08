"""Persistent Safe Rust (--worker) subprocess bridge with automatic Python fallback."""

from __future__ import annotations

import atexit
import contextlib
import json
import os
import shutil
import subprocess  # nosec B404
import sys
import threading
from pathlib import Path
from typing import Any

from .fallback import scan_and_seal_py

_LOCK = threading.Lock()
_PROC: subprocess.Popen[bytes] | None = None
_REPO_ROOT = Path(__file__).resolve().parents[3]


def _find_rust_binary() -> Path | None:
    """Locate the compiled quipu-rs binary in release, debug, or PATH."""
    if os.environ.get("QUIPU_DISABLE_RUST") == "1":
        return None
    exe_name = "quipu-rs.exe" if sys.platform == "win32" else "quipu-rs"
    candidates = [
        _REPO_ROOT / "rust" / "target" / "release" / exe_name,
        _REPO_ROOT / "rust" / "target" / "debug" / exe_name,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    which_hit = shutil.which(exe_name)
    return Path(which_hit) if which_hit else None


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdin, proc.stdout):
        if stream is not None:
            with contextlib.suppress(BrokenPipeError, OSError):
                stream.close()


def _terminate_proc_safely(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    _close_pipes(proc)
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                proc.kill()
                proc.wait(timeout=1.0)
        except (OSError, subprocess.SubprocessError):
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                proc.kill()
                proc.wait(timeout=1.0)
    else:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            proc.wait(timeout=2.0)


def shutdown_worker() -> None:
    """Terminate the persistent Rust worker process if it is running."""
    global _PROC
    with _LOCK:
        proc = _PROC
        _PROC = None
        _terminate_proc_safely(proc)


atexit.register(shutdown_worker)


def _ensure_worker() -> subprocess.Popen[bytes] | None:
    global _PROC
    if _PROC is not None:
        if _PROC.poll() is None:
            return _PROC
        _terminate_proc_safely(_PROC)
        _PROC = None
    binary = _find_rust_binary()
    if binary is None:
        return None
    try:
        _PROC = subprocess.Popen(  # nosec B603
            [str(binary), "--worker"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        _PROC = None
    return _PROC


def _call_worker(text: str) -> dict[str, Any] | None:
    payload = text.encode("utf-8")
    header = f"{len(payload)}\n".encode("ascii")
    with _LOCK:
        proc = _ensure_worker()
        if proc is None or proc.stdin is None or proc.stdout is None:
            return None
        try:
            proc.stdin.write(header)
            proc.stdin.write(payload)
            proc.stdin.flush()
            resp_len_line = proc.stdout.readline()
            if not resp_len_line:
                raise OSError("EOF from rust worker")
            resp_len = int(resp_len_line.decode("ascii").strip())
            raw_resp = proc.stdout.read(resp_len)
            if len(raw_resp) != resp_len:
                raise OSError("Short read from rust worker")
            parsed = json.loads(raw_resp.decode("utf-8"))
            if isinstance(parsed, dict) and "error" not in parsed:
                return parsed
            return None
        except (OSError, ValueError, json.JSONDecodeError):
            _terminate_proc_safely(proc)
            global _PROC
            _PROC = None
            return None


def active_backend() -> str:
    """Return 'rust' if the Safe Rust binary is available, else 'python'."""
    return "rust" if _find_rust_binary() is not None else "python"


def scan_and_seal(text: str) -> dict[str, Any]:
    """Scan a QUIPU body and compute its SHA-256 knot seal via Rust or Python fallback."""
    rust_result = _call_worker(text)
    if rust_result is not None:
        return rust_result
    return scan_and_seal_py(text)


def compute_seal_fast(text: str) -> tuple[str, str]:
    """Return (knot, sha256) using the Safe Rust worker with Python fallback."""
    result = scan_and_seal(text)
    return str(result["knot"]), str(result["sha256"])
