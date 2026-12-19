"""Checks on what the client and the API send: the request path, the body's type, the
model list's chute ids, the listing's instance ids and nonces, and the size of every answer
read from the API.

    make -C native
    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/proxy
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, Proxy, Stub

if os.environ.get("CI") and (not OPENRESTY_BIN or not Path(NATIVE_LIB).exists()):
    raise RuntimeError("OpenResty and native/libe2ee.so are needed (OPENRESTY_BIN, make -C native)")
pytestmark = pytest.mark.skipif(not OPENRESTY_BIN or not Path(NATIVE_LIB).exists(),
                                reason="OpenResty or native/libe2ee.so is missing")

MODEL = "stub/model-TEE"
KEY = "cpk_test_key_0123456789"
ENDPOINTS = ["/v1/chat/completions", "/v1/messages", "/v1/responses"]


@pytest.fixture
def stack(tmp_path):
    started = []

    def make(**behaviour):
        stub = Stub(tmp_path / f"stub{len(started)}")
        if behaviour:
            stub.behave(**behaviour)
        proxy = Proxy(tmp_path / f"proxy{len(started)}",
                      {"CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base,
                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true"}).start()
        started.extend([proxy, stub])
        return stub, proxy

    yield make
    for item in started:
        item.stop()


def send(proxy: Proxy, path: str, body: bytes, method: str = "POST"):
    """A raw request (the path is sent exactly as given)."""
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=30)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", "localhost")
    conn.putheader("Authorization", f"Bearer {KEY}")
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body)
    response = conn.getresponse()
    result = response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    conn.close()
    return result


def chat(text: str = "hello", **extra) -> bytes:
    return json.dumps({"model": MODEL, "messages": [{"role": "user", "content": text}],
                       **extra}).encode()


# --- the request path ------------------------------------------------------------------------


@pytest.mark.parametrize("path", [
    "/v1/chat/completions%0d%0aX-Extra:%20from-the-path",
    "/v1/chat/completions%0aX-Extra:%20x",
    "/v1/chat%20completions",
    "/v1/chat/completions%7f",
    "/v1/chat/completions%c3%a9",
    "/v1/chat/completions;x",
    "/v1/" + "a" * 300,
])
def test_a_path_with_other_characters_is_refused(stack, path):
    stub, proxy = stack()
    status, headers, body = send(proxy, path, chat())
    assert status == 400 and headers["content-type"] == "application/json"
    assert json.loads(body)["error"]["message"] == "unsupported characters in the request path"
    assert not stub.calls("/e2e/")


def test_the_served_paths_pass(stack):
    stub, proxy = stack()
    for path in ["/v1/chat/completions", "/v1/completions", "/v1/some_path/v-1.2"]:
        status, _, _ = send(proxy, path, chat())
        assert status == 200, path
    assert [c["headers"]["X-E2E-Path"] for c in stub.calls("/e2e/invoke")] == [
        "/v1/chat/completions", "/v1/completions", "/v1/some_path/v-1.2"]


# --- the body's type ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ENDPOINTS)
@pytest.mark.parametrize("body,message", [
    (b"123", "the request body must be a JSON object"),
    (b"true", "the request body must be a JSON object"),
    (b'"text"', "the request body must be a JSON object"),
    (b"null", "the request body must be a JSON object"),
    (b"[]", "missing 'model' field"),
    (b"{}", "missing 'model' field"),
    (b'{"model": 123}', "'model' must be a non-empty string"),
    (b'{"model": true}', "'model' must be a non-empty string"),
    (b'{"model": {}}', "'model' must be a non-empty string"),
    (b'{"model": []}', "'model' must be a non-empty string"),
    (b'{"model": ""}', "'model' must be a non-empty string"),
])
def test_a_body_of_another_type_is_a_json_400(stack, path, body, message):
    stub, proxy = stack()
    status, headers, answer = send(proxy, path, body)
    assert status == 400 and headers["content-type"] == "application/json", answer
    document = json.loads(answer)
    assert document["error"]["message"] == message
    if path == "/v1/messages":
        assert document["type"] == "error"
    assert "lua" not in answer.decode().lower()


def test_a_body_over_the_limit_is_a_json_413(stack):
    stub, proxy = stack()
    status, headers, answer = send(proxy, "/v1/chat/completions", b" " * (11 * 1024 * 1024))
    assert status == 413 and headers["content-type"] == "application/json"
    assert json.loads(answer)["error"]["message"] == "the request body is too large"


def raw_exchange(proxy: Proxy, data: bytes) -> bytes:
    import socket
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as conn:
        conn.sendall(data)
        answer = b""
        while chunk := conn.recv(65536):
            answer += chunk
    return answer


@pytest.mark.parametrize("data,status", [
    (b"GARBAGE\r\n\r\n", 400),
    (b"GET /v1/" + b"a" * 9000 + b" HTTP/1.1\r\nHost: localhost\r\n\r\n", 414),
    (b"GET /health HTTP/1.1\r\nHost: localhost\r\nX-Big: " + b"a" * 9000
     + b"\r\nConnection: close\r\n\r\n", 400),
    (b"GET /e2ee-error HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", 404),
])
def test_nginx_errors_are_json(stack, data, status):
    stub, proxy = stack()
    answer = raw_exchange(proxy, data)
    head, _, body = answer.partition(b"\r\n\r\n")
    assert head.split(b" ", 2)[1] == str(status).encode(), head
    assert b"Content-Type: application/json" in head, head
    if b"Transfer-Encoding: chunked" in head:
        text, rest = b"", body
        while True:
            size, _, rest = rest.partition(b"\r\n")
            if int(size, 16) == 0:
                break
            text, rest = text + rest[:int(size, 16)], rest[int(size, 16) + 2:]
        body = text
    assert json.loads(body)["error"]["type"] == "proxy_error"


# --- what the API sends ------------------------------------------------------------------------


@pytest.mark.parametrize("chute_id", [
    "../../other/path?x=",
    "6a4c2d8e-1b3f-4c5d-8e9f-0a1b2c3d4e5f\r\nX-Extra: 1",
    123,
])
def test_a_model_whose_chute_id_is_not_a_uuid_is_not_used(stack, chute_id):
    stub, proxy = stack(models_extra=[{"id": "bad/model-TEE", "chute_id": chute_id,
                                       "confidential_compute": True}])
    status, _, body = send(proxy, "/v1/chat/completions",
                           json.dumps({"model": "bad/model-TEE", "messages": []}).encode())
    assert status == 404 and b"not found" in body
    assert not stub.calls("/e2e/")


def test_listing_entries_with_bad_ids_or_nonces_are_skipped(stack):
    stub, proxy = stack(bad_nonces=True, listing_extra=[
        {"instance_id": "../../x", "e2e_pubkey": "", "nonces": ["n"]},
        {"instance_id": "9f8e7d6c-5b4a-4321-8765-0fedcba98769\r\nX-Extra: 1",
         "e2e_pubkey": "", "nonces": ["n"]},
    ])
    status, _, body = send(proxy, "/v1/chat/completions", chat())
    assert status == 200, body
    invoke = stub.calls("/e2e/invoke")
    assert len(invoke) == 1 and not invoke[0].get("refused")
    assert not any(name.lower() == "x-extra" for name in invoke[0]["headers"])
    assert "skipped 2 malformed instance entries" in proxy.output()


def test_a_listing_larger_than_its_limit_is_refused(stack):
    stub, proxy = stack(listing_padding=1100 * 1024)
    status, _, body = send(proxy, "/v1/chat/completions", chat())
    assert status == 503 and b"larger than 1048576 bytes" in body
    assert not stub.calls("/e2e/invoke")


def test_a_model_list_larger_than_its_limit_is_refused(stack):
    stub, proxy = stack(models_extra=[{"id": "pad", "padding": "x" * (17 * 1024 * 1024)}])
    status, _, body = send(proxy, "/v1/chat/completions", chat())
    assert status == 502 and b"larger than 16777216 bytes" in body
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=30)
    conn.request("GET", "/v1/models", headers={"Host": "localhost", "Authorization": f"Bearer {KEY}"})
    response = conn.getresponse()
    assert response.status == 502 and b"larger than" in response.read()
    conn.close()


def test_a_model_list_error_is_the_proxys_json(stack):
    stub, proxy = stack(models_status=503)
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=30)
    conn.request("GET", "/v1/models", headers={"Host": "localhost", "Authorization": f"Bearer {KEY}"})
    response = conn.getresponse()
    error = json.loads(response.read())["error"]
    assert response.status == 503 and response.getheader("Content-Type") == "application/json"
    assert error["type"] == "upstream_error" and error["status"] == 503
    assert "stub models error" in error["message"]
    conn.close()
