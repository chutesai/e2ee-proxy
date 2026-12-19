"""Test harness: run entrypoint.sh with a local OpenResty in a scratch prefix that mirrors
the image layout, and a local stand-in for the Chutes API (tests/stub/stub_chutes.py).

Environment:
    OPENRESTY_BIN       OpenResty binary (default: `openresty` on PATH)
    E2EE_NATIVE_LIB     libe2ee.so (default: native/libe2ee.so; make -C native)
    SIDECAR_PYTHON      a Python with chutes-attest installed, for the scripted verifier
                        (tests/sidecar/scripted_sidecar.py; default: this interpreter)
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OPENRESTY_BIN = os.environ.get("OPENRESTY_BIN") or shutil.which("openresty")
NATIVE_LIB = os.environ.get("E2EE_NATIVE_LIB") or str(REPO / "native" / "libe2ee.so")
SIDECAR_PYTHON = os.environ.get("SIDECAR_PYTHON") or sys.executable


def sidecar_available() -> bool:
    return subprocess.run([SIDECAR_PYTHON, "-c", "import chutes_attest.e2e_verifier"],
                          capture_output=True).returncode == 0


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, process: subprocess.Popen, what: str, output) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"{what} exited early:\n{output()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise AssertionError(f"{what} did not listen:\n{output()}")


class Stub:
    """tests/stub/stub_chutes.py on a free loopback port."""

    def __init__(self, root: Path, instances: int = 1, seed: int = 1):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.port = free_port()
        self.log_path = root / "stub-calls.jsonl"
        self.behaviour_path = root / "stub-behaviour.json"
        self.out = open(root / "stub.out", "ab")
        self.process = subprocess.Popen(
            [sys.executable, "-I", str(REPO / "tests" / "stub" / "stub_chutes.py"),
             "--port", str(self.port), "--log", str(self.log_path),
             "--behaviour", str(self.behaviour_path), "--instances", str(instances),
             "--seed", str(seed)],
            stdout=self.out, stderr=subprocess.STDOUT)
        wait_for_port(self.port, self.process, "stub", lambda: (root / "stub.out").read_text())

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def behave(self, **behaviour) -> None:
        self.behaviour_path.write_text(json.dumps(behaviour))

    def calls(self, path_prefix: str = "") -> list[dict]:
        if not self.log_path.exists():
            return []
        entries = [json.loads(line) for line in self.log_path.read_text().splitlines()]
        return [e for e in entries if e["path"].startswith(path_prefix)]

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=10)
        self.out.close()


class Sidecar:
    """The chutes-attest e2e-verifier server with scripted verdicts (tests/sidecar)."""

    def __init__(self, root: Path, *args: str):
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.socket = root / "verifier.sock"
        self.script_path = root / "verdicts.json"
        self.log_path = root / "verifier-calls.jsonl"
        self.out = open(root / "sidecar.out", "ab")
        self.process = subprocess.Popen(
            [SIDECAR_PYTHON, str(REPO / "tests" / "sidecar" / "scripted_sidecar.py"),
             "--socket", str(self.socket), "--script", str(self.script_path),
             "--log", str(self.log_path), *args],
            stdout=self.out, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20
        while not self.socket.exists():
            if self.process.poll() is not None or time.monotonic() > deadline:
                raise AssertionError((root / "sidecar.out").read_text())
            time.sleep(0.05)

    def script(self, **script) -> None:
        self.script_path.write_text(json.dumps(script))

    def calls(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text().splitlines()]

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=10)
        self.out.close()


class Proxy:
    """One entrypoint.sh run in a scratch prefix that mirrors the image layout."""

    def __init__(self, root: Path, env: dict[str, str]):
        self.root = root
        self.port = free_port()
        nginx = root / "openresty" / "nginx"
        (nginx / "conf").mkdir(parents=True, exist_ok=True)
        (nginx / "logs").mkdir(exist_ok=True)
        shutil.copy(REPO / "conf" / "nginx.conf", nginx / "conf" / "nginx.conf")
        lua = root / "openresty" / "lua"
        site = root / "openresty" / "site" / "lualib"
        native_lib = NATIVE_LIB
        if os.geteuid() == 0:
            # As root the workers run as nobody, as in the image: they get their own
            # readable copies (the checkout and pytest's directories may not be).
            if not lua.exists():
                shutil.copytree(REPO / "lua", lua)
                shutil.copytree(REPO / "third_party" / "lua-resty-http" / "lib" / "resty",
                                site / "resty")
            if Path(NATIVE_LIB).exists():
                native_lib = str(root / "openresty" / "lib" / "libe2ee.so")
                (root / "openresty" / "lib").mkdir(exist_ok=True)
                shutil.copy(NATIVE_LIB, native_lib)
            path = root
            while path != path.parent:
                path.chmod(path.stat().st_mode | 0o055)
                if path == Path("/tmp") or path.parent == Path("/tmp"):
                    break
                path = path.parent
        else:
            if not lua.exists():
                lua.symlink_to(REPO / "lua")
            if not site.exists():
                site.mkdir(parents=True)
                (site / "resty").symlink_to(REPO / "third_party" / "lua-resty-http" / "lib" / "resty")
        self.data = root / "data"
        self.log_path = root / "proxy.log"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "OPENRESTY_BIN": OPENRESTY_BIN or "openresty",
            "NGINX_PREFIX": str(nginx),
            "E2EE_DATA_DIR": str(self.data),
            "E2EE_RUN_DIR": str(root / "run-proxy"),
            "E2EE_NATIVE_LIB": native_lib,
            "PROXY_LISTEN_ADDRESS": "127.0.0.1",
            "PROXY_PORT": str(self.port),
            **env,
        }
        self.process: subprocess.Popen | None = None
        self.log = None

    def start(self, expect_failure: bool = False) -> "Proxy":
        self.log = open(self.log_path, "ab")
        self.process = subprocess.Popen(["bash", str(REPO / "entrypoint.sh")], env=self.env,
                                        stdout=self.log, stderr=subprocess.STDOUT)
        if expect_failure:
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                raise AssertionError("proxy started although it should have refused") from None
            return self
        wait_for_port(self.port, self.process, "proxy", self.output)
        if Path(self.env["E2EE_NATIVE_LIB"]).exists():
            # With the library present, a worker that failed to load the Lua modules or
            # the library is a broken setup, not a passing test.
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline and "e2ee proxy library initialized" not in self.output():
                for marker in ("init_worker_by_lua error", "e2ee_init failed"):
                    if marker in self.output():
                        raise AssertionError(f"worker start failed:\n{self.output()}")
                time.sleep(0.05)
        return self

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if self.log:
            self.log.close()
            self.log = None

    def output(self) -> str:
        return self.log_path.read_text(errors="replace") if self.log_path.exists() else ""

    def generated(self, name: str) -> str:
        return (self.root / "openresty" / "nginx" / "conf" / "generated" / name).read_text()

    def master_pid(self) -> int:
        return int((self.root / "run-proxy" / "nginx.pid").read_text().strip())
