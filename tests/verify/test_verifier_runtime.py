"""Runs tests/verify/verifier_runtime.lua under `resty` against the scripted verifier."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, REPO, Sidecar, sidecar_available

RESTY = str(Path(OPENRESTY_BIN).parent / "resty") if OPENRESTY_BIN else None
READY = bool(RESTY) and Path(RESTY).exists() and Path(NATIVE_LIB).exists() and sidecar_available()
if os.environ.get("CI") and not READY:
    raise RuntimeError("resty, native/libe2ee.so and SIDECAR_PYTHON with chutes-attest are needed")
pytestmark = pytest.mark.skipif(not READY, reason="resty, libe2ee or chutes-attest missing")


def test_verifier_runtime_checks(tmp_path):
    sidecar = Sidecar(tmp_path / "sidecar", "--refusal-seconds", "1")
    try:
        result = subprocess.run(
            [RESTY, "-I", str(REPO / "lua"), "-I", str(REPO / "third_party" / "lua-resty-http" / "lib"),
             str(REPO / "tests" / "verify" / "verifier_runtime.lua"), str(tmp_path),
             str(sidecar.socket), str(sidecar.script_path)],
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "E2EE_NATIVE_LIB": NATIVE_LIB})
    finally:
        sidecar.stop()
    summary = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    assert result.returncode == 0 and summary.endswith(" 0 failed"), result.stdout + result.stderr
