"""End-to-end tests of the proxy against a local stand-in for the Chutes API.

Each test starts tests/stub/stub_chutes.py (the API and E2E v1 instances) and the proxy
(entrypoint.sh, local OpenResty, native/libe2ee.so) pointed at it with CHUTES_API_BASE and
CHUTES_MODELS_BASE.

    make -C native
    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/proxy
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, Proxy, Stub

if os.environ.get("CI") and (not OPENRESTY_BIN or not Path(NATIVE_LIB).exists()):
    raise RuntimeError("OpenResty and native/libe2ee.so are needed (OPENRESTY_BIN, make -C native)")
pytestmark = pytest.mark.skipif(not OPENRESTY_BIN or not Path(NATIVE_LIB).exists(),
                                reason="OpenResty or native/libe2ee.so is missing")

MODEL = "stub/model-TEE"
CHUTE = "6a4c2d8e-1b3f-4c5d-8e9f-0a1b2c3d4e5f"
PLAIN_CHUTE = "11111111-2222-3333-4444-555555555555"
KEY = "cpk_test_key_0123456789"


@pytest.fixture
def stack(tmp_path):
    started = []

    def make(instances: int = 1, env: dict[str, str] | None = None, **behaviour):
        stub = Stub(tmp_path / f"stub{len(started)}", instances)
        if behaviour:
            stub.behave(**behaviour)
        # These tests are about transport and routing; tests/verify covers attestation.
        proxy = Proxy(tmp_path / f"proxy{len(started)}",
                      {"CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base,
                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true", **(env or {})}).start()
        started.extend([proxy, stub])
        return stub, proxy

    yield make
    for item in started:
        item.stop()


def post(proxy: Proxy, body: dict, path: str = "/v1/chat/completions",
         headers: dict | None = None) -> tuple[int, bytes]:
    request = urllib.request.Request(
        proxy.url + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json",
                 **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def get(proxy: Proxy, path: str, headers: dict) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(proxy.url + path, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()


def chat(text: str, model: str = MODEL, **extra) -> dict:
    return {"model": model, "messages": [{"role": "user", "content": text}], **extra}


def streamed_text(body: bytes) -> str:
    text = []
    for line in body.decode().splitlines():
        if line.startswith("data: {"):
            for choice in json.loads(line[6:]).get("choices") or []:
                text.append((choice.get("delta") or {}).get("content") or "")
    return "".join(text)


def invoked_instances(stub: Stub) -> list[str]:
    return [c["instance"] for c in stub.calls("/e2e/invoke") if "instance" in c]


# --- configured upstreams --------------------------------------------------------


def test_chat_through_the_configured_upstream(stack):
    stub, proxy = stack()
    status, body = post(proxy, chat("hello"))
    assert status == 200, body
    assert json.loads(body)["choices"][0]["message"]["content"] == "echo: hello"
    status, body = post(proxy, chat("stream me", stream=True))
    assert status == 200 and streamed_text(body) == "echo: stream me"
    assert b"data: [DONE]" in body
    invoke = stub.calls("/e2e/invoke")[0]["headers"]
    assert invoke["X-Chute-Id"] == CHUTE and invoke["Authorization"] == "<set>"


def test_models_passthrough(stack):
    stub, proxy = stack()
    status, headers, body = get(proxy, "/v1/models?limit=5",
                                {"x-api-key": KEY, "Origin": "http://localhost:3000"})
    assert status == 200
    assert [m["id"] for m in json.loads(body)["data"]] == [MODEL, "stub/other-TEE",
                                                          "stub/plain-model"]
    # The query string is forwarded, x-api-key becomes Authorization, and the
    # upstream's CORS header is not passed on.
    call = stub.calls("/v1/models")[-1]
    assert call["path"] == "/v1/models?limit=5" and call["headers"]["Authorization"] == "<set>"
    assert not any(name.lower().startswith("access-control-") for name in headers)


def test_models_upstream_error_is_passed_on(stack):
    stub, proxy = stack(models_status=503)
    status, _, _ = get(proxy, "/v1/models", {"Authorization": f"Bearer {KEY}"})
    assert status == 503


@pytest.mark.parametrize("value,message", [
    ("http://api.example.com", "plain http:// is accepted only for"),
    ("http://localhost:1", "plain http:// is accepted only for"),
    ("https://api.example.com/v1", "with no path"),
    ("ftp://x", "must be http(s)://host[:port]"),
    ("https://user:secret@api.example.com", "must be http(s)://host[:port]"),
    ("HTTPS://api.example.com", "must be http(s)://host[:port]"),
    ("https://api.example.com:0", "invalid port"),
    ("https://api.example.com:70000", "invalid port"),
])
def test_bad_upstream_settings_stop_the_start(tmp_path, value, message):
    proxy = Proxy(tmp_path, {"CHUTES_API_BASE": value}).start(expect_failure=True)
    try:
        assert proxy.process.returncode != 0
        assert message in proxy.output()
        assert "secret" not in proxy.output()
    finally:
        proxy.stop()


def test_ipv6_loopback_upstream(tmp_path):
    stub = Stub(tmp_path / "stub")
    proxy = Proxy(tmp_path / "proxy", {"CHUTES_API_BASE": f"http://[::1]:{stub.port}",
                                       "CHUTES_MODELS_BASE": stub.base,
                                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true"})
    try:
        proxy.start(expect_failure=False)
    except AssertionError:
        stub.stop()
        raise
    try:
        status, body = post(proxy, chat("v6"))
        # The stub listens on 127.0.0.1 only: the call to [::1] is refused, which
        # proves the address was accepted and used.
        assert status == 503 and b"instance discovery failed" in body
    finally:
        proxy.stop()
        stub.stop()


# --- model resolution ---------------------------------------------------------------


def test_chute_uuid_goes_through_the_model_list(stack):
    stub, proxy = stack()
    status, body = post(proxy, chat("by uuid", model=CHUTE.upper()))
    assert status == 200, body
    status, body = post(proxy, chat("plain", model=PLAIN_CHUTE))
    assert status == 404 and b"not running in confidential compute" in body
    status, body = post(proxy, chat("unknown", model="99999999-2222-3333-4444-555555555555"))
    assert status == 404 and b"not a known confidential compute" in body


@pytest.mark.parametrize("model", [MODEL, CHUTE])
def test_a_failed_model_list_is_reported_as_such(stack, model):
    stub, proxy = stack(models_status=500)
    status, body = post(proxy, chat("x", model=model))
    assert status == 502
    assert b"failed to resolve model" in body and b"model list returned 500" in body
    assert not stub.calls("/e2e/")


def test_allow_non_confidential_lets_an_unknown_uuid_through(stack):
    stub, proxy = stack(env={"ALLOW_NON_CONFIDENTIAL": "true"})
    status, _ = post(proxy, chat("x", model="99999999-2222-3333-4444-555555555555"))
    # The stub does not know the chute: its listing answers 404, and the proxy 503.
    assert status == 503
    assert stub.calls("/e2e/instances/99999999-2222-3333-4444-555555555555")


# --- instance affinity -----------------------------------------------------------------


def test_requests_stay_on_one_instance_across_listings(stack):
    stub, proxy = stack(instances=5, nonce_expires_in=1)
    for i in range(6):
        assert post(proxy, chat(f"turn {i}"))[0] == 200
        if i % 2:
            time.sleep(1.2)  # the listing expires; the next one comes in another order
    used = invoked_instances(stub)
    assert len(used) == 6 and len(set(used)) == 1, used
    assert len(stub.calls("/e2e/instances/")) >= 3


def test_an_instance_that_used_up_its_nonces_is_listed_again_not_left(stack):
    stub, proxy = stack(instances=5)
    for i in range(12):  # ten nonces per instance per listing
        assert post(proxy, chat(f"turn {i}"))[0] == 200
    used = invoked_instances(stub)
    assert len(set(used)) == 1, used
    assert len(stub.calls("/e2e/instances/")) == 2


@pytest.mark.parametrize("status", [404, 410, 429, 500, 503])
def test_affinity_is_released_on_capacity_gone_and_failing(stack, status):
    stub, proxy = stack(instances=3)
    assert post(proxy, chat("first"))[0] == 200
    first = invoked_instances(stub)[0]
    stub.behave(instance_status={first: status})
    assert post(proxy, chat("busy"))[0] == status
    assert post(proxy, chat("moved"))[0] == 200
    used = invoked_instances(stub)
    assert used[1] == first and used[2] != first, used
    stub.behave()
    assert post(proxy, chat("stays"))[0] == 200
    assert invoked_instances(stub)[3] == used[2]


# --- logs ---------------------------------------------------------------------------------


def test_logs_carry_no_nonce_or_key(stack):
    stub, proxy = stack()
    post(proxy, chat("hello"))
    post(proxy, chat("stream", stream=True))
    log = proxy.output()
    assert KEY not in log and KEY[:8] not in log
    for call in stub.calls("/e2e/invoke"):
        nonce = call["headers"]["X-E2E-Nonce"]
        assert nonce not in log and nonce[:8] not in log


def test_an_account_limit_429_keeps_the_instance(stack):
    stub, proxy = stack(instances=3)
    assert post(proxy, chat("first"))[0] == 200
    first = invoked_instances(stub)[0]
    stub.behave(instance_status={first: 429}, status_detail="Free models limit reached")
    assert post(proxy, chat("limited"))[0] == 429
    stub.behave()
    assert post(proxy, chat("again"))[0] == 200
    assert invoked_instances(stub) == [first, first, first]


def test_an_instance_with_an_unusable_key_is_left(stack):
    stub, proxy = stack(instances=2, nonce_expires_in=1)
    assert post(proxy, chat("first"))[0] == 200
    first = invoked_instances(stub)[0]
    stub.behave(bad_key=first, nonce_expires_in=1)
    time.sleep(1.2)
    for i in range(4):
        status, body = post(proxy, chat(f"turn {i}"))
        assert status == 200, body
        time.sleep(0.6)
    used = invoked_instances(stub)
    assert len(used) == 5 and first not in used[1:], used


def test_more_than_five_instances_stay_on_recent_ones(stack):
    stub, proxy = stack(instances=10, nonce_expires_in=1)
    for i in range(10):
        assert post(proxy, chat(f"turn {i}"))[0] == 200
        time.sleep(1.1)  # every request sees a new random sample of five
    # Without memory a request would land on any of ten; with the last three
    # remembered, a sample of five almost always contains one of them.
    assert len(set(invoked_instances(stub))) <= 5, invoked_instances(stub)


def test_concurrent_requests_share_one_listing(stack):
    import concurrent.futures
    stub, proxy = stack(instances=5, listing_delay=1)
    assert post(proxy, chat("warm"))[0] == 200
    for i in range(9):
        assert post(proxy, chat(f"use {i}"))[0] == 200  # the preferred instance's ten nonces
    listings_before = len(stub.calls("/e2e/instances/"))
    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        statuses = list(pool.map(lambda i: post(proxy, chat(f"burst {i}"))[0], range(10)))
    assert statuses == [200] * 10
    assert len(stub.calls("/e2e/instances/")) - listings_before == 1
    assert len(set(invoked_instances(stub))) == 1


def test_listings_are_per_api_key(stack):
    stub, proxy = stack()
    for i in range(3):
        assert post(proxy, chat(f"a{i}"))[0] == 200
        assert post(proxy, chat(f"b{i}"), headers={"Authorization": "Bearer cpk_other"})[0] == 200
    # Each key gets its own nonces: no nonce is refused and retried.
    assert not [c for c in stub.calls("/e2e/invoke") if c.get("refused")]
    assert len(stub.calls("/e2e/instances/")) == 2
