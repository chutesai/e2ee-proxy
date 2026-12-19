"""Verify-before-encrypt: the proxy against the chutes-attest e2e-verifier socket server.

The verifier is the real chutes-attest server (its socket API v1, cache and limits) with
scripted verdicts (tests/sidecar/scripted_sidecar.py); the Chutes API and its instances are
tests/stub/stub_chutes.py.

    make -C native
    SIDECAR_PYTHON=/path/to/python-with-chutes-attest \\
    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/verify
"""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import stat
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, REPO, SIDECAR_PYTHON, Proxy, Sidecar, Stub, \
    sidecar_available

READY = bool(OPENRESTY_BIN) and Path(NATIVE_LIB).exists() and sidecar_available()
if os.environ.get("CI") and not READY:
    raise RuntimeError("OpenResty, native/libe2ee.so and SIDECAR_PYTHON with chutes-attest "
                       "are needed")
pytestmark = pytest.mark.skipif(not READY, reason="OpenResty, libe2ee or chutes-attest missing")

MODEL = "stub/model-TEE"
OTHER_MODEL = "stub/other-TEE"
PLAIN_MODEL = "stub/plain-model"
CHUTE = "6a4c2d8e-1b3f-4c5d-8e9f-0a1b2c3d4e5f"
OTHER_CHUTE = "7b5d3e9f-2c4a-4d6e-9fa0-1b2c3d4e5f60"
INSTANCES = [f"9f8e7d6c-5b4a-4321-8765-0fedcba9876{i}" for i in range(10)]
KEY = "cpk_test_key_0123456789"


@pytest.fixture
def stack(tmp_path):
    started = []

    def make(instances=1, script=None, env=None, sidecar=True, sidecar_args=(), **behaviour):
        stub = Stub(tmp_path / f"stub{len(started)}", instances)
        started.append(stub)
        if behaviour:
            stub.behave(**behaviour)
        side = None
        proxy_env = {"CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base}
        if sidecar:
            side = Sidecar(tmp_path / f"sidecar{len(started)}", *sidecar_args)
            started.append(side)
            side.script(**(script or {}))
            proxy_env["E2EE_VERIFIER_SOCKET"] = str(side.socket)
        proxy = Proxy(tmp_path / f"proxy{len(started)}", {**proxy_env, **(env or {})}).start()
        started.append(proxy)
        return stub, side, proxy

    yield make
    for item in reversed(started):
        item.stop()


def post(proxy, body, path="/v1/chat/completions"):
    request = urllib.request.Request(
        proxy.url + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"null")


def chat(text, model=MODEL, **extra):
    return {"model": model, "messages": [{"role": "user", "content": text}], **extra}


def ok_for(*instances, chute=CHUTE, **extra):
    return {"verdicts": {f"{chute}|{i}": "ok" for i in instances}, **extra}


def invoked(stub):
    return [c["instance"] for c in stub.calls("/e2e/invoke") if "instance" in c]


# --- postures -----------------------------------------------------------------------------


def test_without_a_verifier_every_request_is_refused_before_any_api_call(stack):
    stub, _, proxy = stack(sidecar=False)
    status, body = post(proxy, chat("x"))
    assert status == 503
    assert body["error"]["type"] == "model_attestation_unavailable"
    assert stub.calls() == []
    assert "every E2EE request will be refused" in proxy.output()


def test_the_escape_uses_unverified_keys_with_a_warning(stack):
    stub, _, proxy = stack(sidecar=False, env={"E2EE_ALLOW_UNVERIFIED_KEYS": "true"})
    assert post(proxy, chat("x"))[0] == 200
    assert post(proxy, chat("y"))[0] == 200
    log = proxy.output()
    assert "E2EE_ALLOW_UNVERIFIED_KEYS=true: E2E keys are used without attestation" in log
    assert log.count("encrypting to an unverified E2E key") == 2


def test_allow_non_confidential_is_folded_into_the_escape_for_plain_models_only(stack):
    stub, side, proxy = stack(script={"default": "not_listed"},
                              env={"ALLOW_NON_CONFIDENTIAL": "true"})
    assert "ALLOW_NON_CONFIDENTIAL is deprecated" in proxy.output()
    assert post(proxy, chat("plain", model=PLAIN_MODEL))[0] == 200
    assert side.calls() == []  # not asked: the escape applies to the plain model
    status, body = post(proxy, chat("tee"))
    assert status == 503 and body["error"]["type"] == "model_attestation_failed"
    assert [c["chute_id"] for c in side.calls()] == [CHUTE]


@pytest.mark.parametrize("switch", ["E2EE_ALLOW_UNVERIFIED_KEYS", "ALLOW_NON_CONFIDENTIAL",
                                    "E2EE_REQUIRE_WORKLOAD_BINDING"])
@pytest.mark.parametrize("value", ["yes", "1"])
def test_switches_take_only_true_or_false(tmp_path, switch, value):
    proxy = Proxy(tmp_path, {switch: value}).start(expect_failure=True)
    try:
        assert f"{switch} must be true or false" in proxy.output()
    finally:
        proxy.stop()


# --- verdicts -------------------------------------------------------------------------------


def test_a_verified_key_is_used(stack):
    stub, side, proxy = stack(script=ok_for(INSTANCES[0]))
    status, body = post(proxy, chat("hello"))
    assert status == 200 and body["choices"][0]["message"]["content"] == "echo: hello"
    listing = stub.calls("/e2e/instances/")
    assert len(listing) == 1
    call = side.calls()[0]
    assert call["chute_id"] == CHUTE and call["instance_id"] == INSTANCES[0]
    assert call["config_id"] == "c0nf1g00-0000-4000-8000-000000000001"
    assert call["version"] == "stub-1" and call["authorization"] is True
    assert len(call["e2e_pubkey"]) == 1580


@pytest.mark.parametrize("code", ["key_binding", "measurement", "quote_invalid", "gpu",
                                  "workload", "debug", "tcb", "a_code_from_a_later_version"])
def test_a_refused_key_is_never_used(stack, code):
    stub, side, proxy = stack(script={"default": code})
    status, body = post(proxy, chat("x"))
    assert status == 503 and body["error"]["type"] == "model_attestation_failed"
    assert "attested" in body["error"]["message"] and code not in json.dumps(body)
    assert stub.calls("/e2e/invoke") == []


@pytest.mark.parametrize("code", ["unavailable", "timeout"])
def test_no_decision_is_reported_as_unavailable(stack, code):
    stub, side, proxy = stack(script={"default": code})
    status, body = post(proxy, chat("x"))
    assert status == 503 and body["error"]["type"] == "model_attestation_unavailable"
    assert stub.calls("/e2e/invoke") == []


def test_messages_api_refusals_have_the_anthropic_shape(stack):
    stub, side, proxy = stack(script={"default": "key_binding"})
    status, body = post(proxy, {"model": MODEL, "max_tokens": 8,
                                "messages": [{"role": "user", "content": "x"}]}, "/v1/messages")
    assert status == 503
    assert body["type"] == "error" and body["error"]["type"] == "model_attestation_failed"


def test_an_unreachable_verifier_refuses(stack, tmp_path):
    stub, _, proxy = stack(sidecar=False,
                           env={"E2EE_VERIFIER_SOCKET": str(tmp_path / "missing.sock")})
    status, body = post(proxy, chat("x"))
    assert status == 503 and body["error"]["type"] == "model_attestation_unavailable"
    assert stub.calls("/e2e/invoke") == []


def test_only_verified_instances_are_used(stack):
    stub, side, proxy = stack(instances=3, script=ok_for(INSTANCES[2]))
    for i in range(6):
        assert post(proxy, chat(f"turn {i}"))[0] == 200
    assert set(invoked(stub)) == {INSTANCES[2]}


def test_a_pass_is_for_one_key_only(stack):
    stub, side, proxy = stack(script=ok_for(INSTANCES[0], keys={f"{CHUTE}|{INSTANCES[0]}": "A" * 1580}))
    status, body = post(proxy, chat("x"))
    assert status == 503 and body["error"]["type"] == "model_attestation_failed"
    assert stub.calls("/e2e/invoke") == []


def test_a_pass_is_for_one_chute_only(stack):
    # The verifier vouches for the instance as an instance of CHUTE; the same instance listed
    # for another chute is asked about with that chute and refused.
    stub, side, proxy = stack(script=ok_for(INSTANCES[0]))
    assert post(proxy, chat("x"))[0] == 200
    status, body = post(proxy, chat("y", model=OTHER_MODEL))
    assert status == 503 and body["error"]["type"] == "model_attestation_failed"
    assert [c["chute_id"] for c in side.calls()] == [CHUTE, OTHER_CHUTE]
    assert len(stub.calls("/e2e/invoke")) == 1


# --- caching and listing -----------------------------------------------------------------------


def test_a_pass_is_cached_until_valid_until(stack):
    stub, side, proxy = stack(script=ok_for(INSTANCES[0], valid_seconds=6))
    for i in range(2):
        assert post(proxy, chat(f"turn {i}"))[0] == 200
    assert len(side.calls()) == 1
    time.sleep(6.5)
    assert post(proxy, chat("after"))[0] == 200
    assert len(side.calls()) == 2


def test_a_short_unverified_listing_is_not_listed_again_before_it_expires(stack):
    stub, side, proxy = stack(instances=2, script={"default": "measurement"})
    for _ in range(4):
        assert post(proxy, chat("x"))[0] == 503
    assert len(stub.calls("/e2e/instances/")) == 1


def test_a_full_unverified_sample_is_listed_again_at_most_every_five_seconds(stack):
    stub, side, proxy = stack(instances=8, script={"default": "measurement"})
    for _ in range(3):
        assert post(proxy, chat("x"))[0] == 503
    assert len(stub.calls("/e2e/instances/")) == 1
    time.sleep(5.2)
    assert post(proxy, chat("x"))[0] == 503
    assert len(stub.calls("/e2e/instances/")) == 2


def test_a_verified_instance_outside_the_first_sample_is_found_by_listing_again(stack):
    target = INSTANCES[7]
    stub, side, proxy = stack(instances=8, script=ok_for(target))
    deadline = time.monotonic() + 60
    status = 503
    while status != 200 and time.monotonic() < deadline:
        status, _ = post(proxy, chat("x"))
        if status != 200:
            time.sleep(1)
    assert status == 200 and invoked(stub) == [target]


class CraftedVerifier:
    """A socket server that answers /v1/health with a 1 s timeout and /v1/verify with a
    fixed (status, body), or never (body None)."""

    def __init__(self, path: Path, status: int, body):
        self.path, self.status, self.body = path, status, body
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(16)
        self.held = []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                head += chunk
            if head.startswith(b"GET /v1/health"):
                self.reply(conn, 200, {"api": "chutes.e2e-verifier.v1", "status": "ok",
                                       "timeout_seconds": 1})
            elif self.body is None:
                self.held.append(conn)  # never answered
            else:
                self.reply(conn, self.status, self.body)

    @staticmethod
    def reply(conn, status, body):
        data = json.dumps(body).encode()
        conn.sendall(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data)
        conn.close()

    def stop(self):
        self.server.close()
        for conn in self.held:
            conn.close()


def test_the_wait_follows_the_verifiers_timeout(stack, tmp_path):
    crafted = CraftedVerifier(tmp_path / "silent.sock", 200, None)
    try:
        stub, _, proxy = stack(sidecar=False,
                               env={"E2EE_VERIFIER_SOCKET": str(tmp_path / "silent.sock")})
        started = time.monotonic()
        status, body = post(proxy, chat("x"))
        assert status == 503 and body["error"]["type"] == "model_attestation_unavailable"
        assert time.monotonic() - started < 5  # the health's 1 s + 2 s, not the default 32 s
    finally:
        crafted.stop()


def future(seconds=600):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + seconds))


@pytest.mark.parametrize("status,body", [
    (200, {"api": "chutes.e2e-verifier.v1", "verified": True, "code": "measurement",
           "valid_until": future()}),
    (200, {"api": "chutes.e2e-verifier.v2", "verified": True, "code": "ok",
           "valid_until": future()}),
    (400, {"api": "chutes.e2e-verifier.v1", "verified": True, "code": "ok",
           "valid_until": future()}),
    (200, {"api": "chutes.e2e-verifier.v1", "verified": "true", "code": "ok",
           "valid_until": future()}),
    (200, {"api": "chutes.e2e-verifier.v1", "verified": True, "code": "ok",
           "valid_until": future(-60)}),
    (200, {"api": "chutes.e2e-verifier.v1", "verified": True, "code": "ok",
           "valid_until": future().replace("Z", "+00:00")}),
    (200, {"api": "chutes.e2e-verifier.v1", "verified": True, "code": "ok", "valid_until": None}),
])
def test_only_a_well_formed_pass_is_a_pass(stack, tmp_path, status, body):
    crafted = CraftedVerifier(tmp_path / "crafted.sock", status, body)
    try:
        stub, _, proxy = stack(sidecar=False,
                               env={"E2EE_VERIFIER_SOCKET": str(tmp_path / "crafted.sock")})
        status, answer = post(proxy, chat("x"))
        assert status == 503, answer
        assert stub.calls("/e2e/invoke") == []
    finally:
        crafted.stop()


def test_a_well_formed_pass_is_a_pass(stack, tmp_path):
    crafted = CraftedVerifier(tmp_path / "crafted.sock", 200, {
        "api": "chutes.e2e-verifier.v1", "verified": True, "code": "ok",
        "valid_until": future()})
    try:
        stub, _, proxy = stack(sidecar=False,
                               env={"E2EE_VERIFIER_SOCKET": str(tmp_path / "crafted.sock")})
        assert post(proxy, chat("x"))[0] == 200
    finally:
        crafted.stop()


# --- the bundled verifier --------------------------------------------------------------------


def wrapper(tmp_path: Path) -> Path:
    """A stand-in for the bundled `chutes-attest` command: runs the scripted server on the
    socket the entrypoint passes, and records the arguments."""
    script = tmp_path / "chutes-attest"
    script.write_text(f"""#!/bin/bash
echo "$@" > {tmp_path}/verifier-args
socket=""
while [ $# -gt 0 ]; do [ "$1" = "--socket" ] && socket=$2; shift; done
exec {SIDECAR_PYTHON} {REPO}/tests/sidecar/scripted_sidecar.py --socket "$socket" \\
    --script {tmp_path}/verdicts.json --log {tmp_path}/calls.jsonl
""")
    script.chmod(0o755)
    (tmp_path / "verdicts.json").write_text(json.dumps(ok_for(INSTANCES[0])))
    return script


def test_the_entrypoint_runs_the_bundled_verifier_and_stops_with_it(tmp_path):
    stub = Stub(tmp_path / "stub")
    proxy = Proxy(tmp_path / "proxy", {
        "CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base,
        "CHUTES_EVIDENCE_BASE": "https://evidence.example", "E2EE_MEASUREMENTS": "live",
        "E2EE_REQUIRE_WORKLOAD_BINDING": "true",
        "E2EE_VERIFIER_BIN": str(wrapper(tmp_path)),
        "E2EE_VERIFIER_DIR": str(tmp_path / "run")})
    try:
        proxy.start()
        assert post(proxy, chat("x"))[0] == 200
        args = (tmp_path / "verifier-args").read_text().split()
        assert args[:3] == ["e2e-verifier", "--socket", str(tmp_path / "run" / "verifier.sock")]
        assert "--evidence-base" in args and "https://evidence.example" in args
        assert "--require-workload-binding" in args and "--gpu" in args
        assert stat.S_IMODE((tmp_path / "run").stat().st_mode) == 0o750
        # The verifier ends: the proxy ends too (no proxy left without its verifier).
        pid = int(re.search(r"attestation verifier started \(pid (\d+)\)", proxy.output()).group(1))
        os.kill(pid, signal.SIGKILL)
        proxy.process.wait(timeout=15)
        assert proxy.process.returncode != 0
    finally:
        proxy.stop()
        stub.stop()


def test_the_verifier_directory_must_hold_only_its_socket(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "something-else").write_text("x")
    proxy = Proxy(tmp_path / "proxy", {"E2EE_VERIFIER_BIN": str(wrapper(tmp_path)),
                                       "E2EE_VERIFIER_DIR": str(run)}).start(expect_failure=True)
    try:
        assert "must hold only the verifier's socket" in proxy.output()
    finally:
        proxy.stop()
