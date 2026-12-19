"""Runs tests/stream/stream_unit.lua under `resty`."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, REPO

RESTY = str(Path(OPENRESTY_BIN).parent / "resty") if OPENRESTY_BIN else None
READY = bool(RESTY) and Path(RESTY).exists() and Path(NATIVE_LIB).exists()
if os.environ.get("CI") and not READY:
    raise RuntimeError("resty and native/libe2ee.so are needed")
pytestmark = pytest.mark.skipif(not READY, reason="resty or libe2ee missing")


def test_stream_unit_checks():
    result = subprocess.run([RESTY, "-I", str(REPO / "lua"), str(REPO / "tests" / "stream" / "stream_unit.lua")],
                            capture_output=True, text=True, timeout=60,
                            env={**os.environ, "E2EE_NATIVE_LIB": NATIVE_LIB})
    assert result.returncode == 0 and result.stdout.strip().endswith(" 0 failed"), \
        result.stdout + result.stderr
