"""The posture a client can check (/health, X-E2EE-Key), the user's model pins (E2EE_PINS),
the verifier flags the entrypoint passes, and a start with a read-only installation.

    make -C native
    SIDECAR_PYTHON=/path/to/python-with-chutes-attest \\
    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/posture
"""

from __future__ import annotations

import hashlib
import json
import os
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
CHUTE = "6a4c2d8e-1b3f-4c5d-8e9f-0a1b2c3d4e5f"
OTHER_CHUTE = "7b5d3e9f-2c4a-4d6e-9fa0-1b2c3d4e5f60"
INSTANCE = "9f8e7d6c-5b4a-4321-8765-0fedcba98760"
KEY = "cpk_test_key_0123456789"
DIGEST = "sha256:" + "ab" * 32
OTHER_DIGEST = "sha256:" + "cd" * 32


@pytest.fixture
def stack(tmp_path):
    started = []

    def make(script=None, env=None, sidecar=True, **behaviour):
        stub = Stub(tmp_path / f"stub{len(started)}")
        started.append(stub)
        if behaviour:
            stub.behave(**behaviour)
        proxy_env = {"CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base}
        side = None
        if sidecar:
            side = Sidecar(tmp_path / f"sidecar{len(started)}")
            started.append(side)
            side.script(**(script or {"verdicts": {f"{CHUTE}|{INSTANCE}": "ok",
                                                   f"{OTHER_CHUTE}|{INSTANCE}": "ok"}}))
            proxy_env["E2EE_VERIFIER_SOCKET"] = str(side.socket)
        proxy = Proxy(tmp_path / f"proxy{len(started)}", {**proxy_env, **(env or {})}).start()
        started.append(proxy)
        return stub, side, proxy

    yield make
    for item in reversed(started):
        item.stop()


def request(proxy, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(proxy.url + path, data=data, method="POST" if data else "GET",
                                 headers={"Authorization": f"Bearer {KEY}",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return response.status, dict(response.headers), json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), json.loads(error.read() or b"null")


def chat(model=MODEL, **extra):
    return {"model": model, "messages": [{"role": "user", "content": "x"}], **extra}


def pin_file(tmp_path: Path, models: dict) -> Path:
    path = tmp_path / "pins.json"
    path.write_text(json.dumps({"models": models}))
    return path


# --- /health and X-E2EE-Key ---------------------------------------------------------------------


def test_health_reports_the_posture(stack):
    # Values for these in the environment are not taken: the entrypoint sets them.
    stub, side, proxy = stack(env={"E2EE_VERIFIER_KIND": "bundled",
                                   "E2EE_MEASUREMENTS_SHA256": "00" * 32})
    status, _, health = request(proxy, "/health")
    assert status == 200 and health["status"] == "ok"
    assert health["version"] is None  # set by the image only
    assert health["posture"] == "verify" and health["non_confidential_models"] == "refused"
    verifier = health["verifier"]
    assert verifier["kind"] == "configured" and verifier["reachable"] is True
    assert isinstance(verifier["chutes_attest"], str) and verifier["profile"] == "inference-v1"
    assert verifier["measurements"] == "live" and verifier["measurements_sha256"] is None
    assert verifier["require_workload_binding"] is False and verifier["pin_image_digests"] is False
    assert health["pins"] is None and health["stream_mode"] == "stream"


@pytest.mark.parametrize("env,posture,other", [
    ({"E2EE_ALLOW_UNVERIFIED_KEYS": "true"}, "unverified", "unverified"),
    ({"ALLOW_NON_CONFIDENTIAL": "true"}, "refuse", "unverified"),
    ({}, "refuse", "refused"),
])
def test_health_without_a_verifier(stack, env, posture, other):
    stub, _, proxy = stack(sidecar=False, env=env)
    health = request(proxy, "/health")[2]
    assert health["posture"] == posture and health["non_confidential_models"] == other
    assert health["verifier"] is None


def test_answers_say_whether_the_key_was_attested(stack):
    stub, side, proxy = stack()
    status, headers, _ = request(proxy, "/v1/chat/completions", chat())
    assert status == 200 and headers["X-E2EE-Key"] == "attested"
    status, headers, _ = request(proxy, "/v1/messages", {"model": MODEL, "max_tokens": 8,
                                                        "messages": [{"role": "user", "content": "x"}]})
    assert status == 200 and headers["X-E2EE-Key"] == "attested"
    side.script(default="measurement")
    status, headers, _ = request(proxy, "/v1/chat/completions", chat(model="stub/other-TEE"))
    assert status == 503 and "X-E2EE-Key" not in headers


def test_unverified_answers_say_so(stack):
    stub, _, proxy = stack(sidecar=False, env={"E2EE_ALLOW_UNVERIFIED_KEYS": "true"})
    status, headers, _ = request(proxy, "/v1/chat/completions", chat())
    assert status == 200 and headers["X-E2EE-Key"] == "unverified"


# --- E2EE_PINS ----------------------------------------------------------------------------------


def test_a_pinned_model_uses_the_pinned_chute_not_the_api_map(stack, tmp_path):
    # The API maps MODEL to CHUTE; the pin file says OTHER_CHUTE.
    pins = pin_file(tmp_path, {MODEL: {"chute_id": OTHER_CHUTE.upper()}})
    stub, side, proxy = stack(env={"E2EE_PINS": str(pins)})
    status, _, _ = request(proxy, "/v1/chat/completions", chat())
    assert status == 200
    assert not stub.calls("/v1/models")  # the API's model list is not asked
    assert stub.calls("/e2e/instances/")[0]["path"] == f"/e2e/instances/{OTHER_CHUTE}"
    assert [c["chute_id"] for c in side.calls()] == [OTHER_CHUTE]
    assert stub.calls("/e2e/invoke")[0]["headers"]["X-Chute-Id"] == OTHER_CHUTE
    health = request(proxy, "/health")[2]
    assert health["pins"] == {"file": "pins.json", "models": 1, "image_digests": False,
                              "sha256": hashlib.sha256(pins.read_bytes()).hexdigest()}


def test_only_pinned_models_are_served(stack, tmp_path):
    pins = pin_file(tmp_path, {MODEL: {"chute_id": CHUTE}})
    stub, side, proxy = stack(env={"E2EE_PINS": str(pins)})
    status, _, body = request(proxy, "/v1/chat/completions", chat(model="stub/other-TEE"))
    assert status == 404 and "not in the pin file" in body["error"]["message"]
    status, _, body = request(proxy, "/v1/chat/completions", chat(model=OTHER_CHUTE))
    assert status == 404
    assert request(proxy, "/v1/chat/completions", chat(model=CHUTE))[0] == 200
    assert not stub.calls("/v1/models")


WORKLOAD = {"chute_id": CHUTE, "config_id": "c0nf1g00-0000-4000-8000-000000000001",
            "image_digest": DIGEST}


@pytest.mark.parametrize("workload,layout,ok,code", [
    (WORKLOAD, None, True, None),
    ({**WORKLOAD, "image_digest": OTHER_DIGEST}, None, False, "image_not_pinned"),
    ({**WORKLOAD, "chute_id": OTHER_CHUTE}, None, False, "workload_chute"),
    (None, None, False, "image_unreported"),  # a quote that binds no workload
    # A verifier that reports a workload with an unbound layout.
    (WORKLOAD, "unbound", False, "image_unreported"),
])
def test_pinned_image_digests(stack, tmp_path, workload, layout, ok, code):
    # The verifier server answers with the attested workload as chutes-attest does.
    pins = pin_file(tmp_path, {MODEL: {"chute_id": CHUTE, "image_digests": [DIGEST]}})
    script = {"verdicts": {f"{CHUTE}|{INSTANCE}": "ok"}}
    if workload:
        script["workloads"] = {f"{CHUTE}|{INSTANCE}": workload}
    if layout:
        script["layouts"] = {f"{CHUTE}|{INSTANCE}": layout}
    stub, side, proxy = stack(script=script, env={"E2EE_PINS": str(pins)})
    status, _, body = request(proxy, "/v1/chat/completions", chat())
    if ok:
        assert status == 200 and len(stub.calls("/e2e/invoke")) == 1
    else:
        assert status == 503 and body["error"]["type"] == "model_attestation_failed"
        assert not stub.calls("/e2e/invoke")
        assert f"is not verified: {code}" in proxy.output()


def test_a_clock_behind_is_reported_as_such(stack):
    stub, side, proxy = stack(script={"default": "clock"})
    status, _, body = request(proxy, "/v1/chat/completions", chat())
    assert status == 503 and body["error"]["type"] == "model_attestation_unavailable"
    assert "clock is behind" in body["error"]["message"]
    assert "set the system clock" in proxy.output()
    assert not stub.calls("/e2e/invoke")


def test_a_pass_is_logged_with_its_gpu_count(stack):
    stub, side, proxy = stack(script={"verdicts": {f"{CHUTE}|{INSTANCE}": "ok"},
                                      "gpu": {"attested": 1, "of": 8, "mode": "nvle",
                                              "one_gpu": True}})
    assert request(proxy, "/v1/chat/completions", chat())[0] == 200
    assert f"instance {INSTANCE} of chute {CHUTE} is verified: GPUs attested 1 of 8" \
        in proxy.output()


def test_image_pins_cannot_be_combined_with_unverified_keys(tmp_path):
    pins = pin_file(tmp_path, {MODEL: {"chute_id": CHUTE, "image_digests": [DIGEST]}})
    proxy = Proxy(tmp_path / "proxy", {"E2EE_PINS": str(pins),
                                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true"}).start(expect_failure=True)
    try:
        assert "E2EE_ALLOW_UNVERIFIED_KEYS=true turns it off" in proxy.output()
    finally:
        proxy.stop()


@pytest.mark.parametrize("content,words", [
    ("not json", "must be a JSON object"),
    (json.dumps({"models": {MODEL: {}}}), "needs a chute_id"),
    (json.dumps({"models": {MODEL: {"chute_id": "x"}}}), "needs a chute_id"),
    (json.dumps({"models": {MODEL: {"chute_id": CHUTE, "image_digests": ["sha256:AB"]}}}),
     "sha256:<64 lowercase hex>"),
    (json.dumps({"models": {MODEL: {"chute_id": CHUTE, "image_digest": [DIGEST]}}}),
     "unknown field"),
    (json.dumps({"models": {MODEL: {"chute_id": CHUTE, "image_digests": [DIGEST]},
                            "b": {"chute_id": CHUTE}}}), "different image_digests"),
])
def test_a_bad_pin_file_stops_the_start(tmp_path, content, words):
    path = tmp_path / "pins.json"
    path.write_text(content)
    proxy = Proxy(tmp_path / "proxy", {"E2EE_PINS": str(path),
                                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true"}).start(expect_failure=True)
    try:
        assert words in proxy.output()
    finally:
        proxy.stop()


def test_a_missing_pin_file_stops_the_start(tmp_path):
    proxy = Proxy(tmp_path / "proxy", {"E2EE_PINS": str(tmp_path / "none.json")}).start(
        expect_failure=True)
    try:
        assert "E2EE_PINS" in proxy.output() and "not readable" in proxy.output()
    finally:
        proxy.stop()


# --- the bundled verifier's flags ------------------------------------------------------------------


def wrapper(tmp_path: Path) -> Path:
    script = tmp_path / "chutes-attest"
    script.write_text(f"""#!/bin/bash
echo "$@" > {tmp_path}/verifier-args
grep NoNewPrivs /proc/self/status > {tmp_path}/verifier-nnp
socket=""
while [ $# -gt 0 ]; do [ "$1" = "--socket" ] && socket=$2; shift; done
exec {SIDECAR_PYTHON} {REPO}/tests/sidecar/scripted_sidecar.py --socket "$socket" \\
    --script {tmp_path}/verdicts.json --log {tmp_path}/calls.jsonl
""")
    script.chmod(0o755)
    (tmp_path / "verdicts.json").write_text(json.dumps({"verdicts": {f"{CHUTE}|{INSTANCE}": "ok"}}))
    return script


def test_the_entrypoint_passes_the_verifier_settings(tmp_path):
    measurements = tmp_path / "measurements.json"
    measurements.write_text('{"measurements": []}')
    stub = Stub(tmp_path / "stub")
    proxy = Proxy(tmp_path / "proxy", {
        "CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base,
        "E2EE_MEASUREMENTS": str(measurements), "E2EE_PIN_IMAGE_DIGESTS": "true",
        "E2EE_VERIFIER_BIN": str(wrapper(tmp_path)), "E2EE_VERIFIER_DIR": str(tmp_path / "run")})
    try:
        proxy.start()
        args = (tmp_path / "verifier-args").read_text().split()
        assert "--pin-image-digests" in args
        assert args[args.index("--measurements") + 1] == str(measurements)
        assert (tmp_path / "verifier-nnp").read_text().split() == ["NoNewPrivs:", "1"]
        health = request(proxy, "/health")[2]
        assert health["verifier"]["kind"] == "bundled"
        assert health["verifier"]["measurements_sha256"] == hashlib.sha256(
            measurements.read_bytes()).hexdigest()
        assert request(proxy, "/v1/chat/completions", chat())[0] == 200
    finally:
        proxy.stop()
        stub.stop()


@pytest.mark.parametrize("value", ["yes", "1"])
def test_pin_image_digests_takes_only_true_or_false(tmp_path, value):
    proxy = Proxy(tmp_path, {"E2EE_PIN_IMAGE_DIGESTS": value}).start(expect_failure=True)
    try:
        assert "E2EE_PIN_IMAGE_DIGESTS must be true or false" in proxy.output()
    finally:
        proxy.stop()


def test_a_bad_run_directory_stops_the_start(tmp_path):
    proxy = Proxy(tmp_path / "proxy", {"E2EE_RUN_DIR": str(tmp_path / "a;b")}).start(
        expect_failure=True)
    try:
        assert "unsupported character in E2EE_RUN_DIR" in proxy.output()
        assert not (tmp_path / "a;b").exists()
    finally:
        proxy.stop()


# --- a read-only installation ---------------------------------------------------------------------


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes to read-only directories")
def test_the_proxy_writes_only_its_run_and_data_directories(tmp_path):
    """As in the image with a read-only root: conf/generated links into the run directory,
    and no directory of the installation is writable."""
    stub = Stub(tmp_path / "stub")
    proxy = Proxy(tmp_path / "proxy", {"CHUTES_API_BASE": stub.base,
                                       "CHUTES_MODELS_BASE": stub.base,
                                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true"})
    nginx = proxy.root / "openresty" / "nginx"
    (nginx / "conf" / "generated").symlink_to(proxy.root / "run-proxy" / "generated")
    (nginx / "logs" / "error.log").symlink_to("/dev/stderr")
    frozen = [nginx / "logs", nginx / "conf", nginx]
    before = sorted(str(p) for p in nginx.rglob("*"))
    for path in frozen:
        path.chmod(0o555)
    try:
        proxy.start()
        assert request(proxy, "/health")[0] == 200
        assert request(proxy, "/v1/chat/completions", chat())[0] == 200
        assert (proxy.root / "run-proxy" / "nginx.pid").exists()
        assert (proxy.root / "run-proxy" / "generated" / "listen.conf").exists()
    finally:
        proxy.stop()
        stub.stop()
        for path in frozen:
            path.chmod(0o755)
    assert sorted(str(p) for p in nginx.rglob("*")) == before
