"""E2E v1 streams through the proxy: integrity checks, relay text, usage rules, the buffered
mode and sealed error details, against tests/stub/stub_chutes.py.

    make -C native
    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/stream
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, Proxy, Stub

READY = bool(OPENRESTY_BIN) and Path(NATIVE_LIB).exists()
if os.environ.get("CI") and not READY:
    raise RuntimeError("OpenResty and native/libe2ee.so are needed")
pytestmark = pytest.mark.skipif(not READY, reason="OpenResty or native/libe2ee.so is missing")

MODEL = "stub/model-TEE"
KEY = "cpk_test_key_0123456789"


@pytest.fixture
def stack(tmp_path):
    started = []

    def make(env=None, **behaviour):
        stub = Stub(tmp_path / f"stub{len(started)}")
        if behaviour:
            stub.behave(**behaviour)
        # Attestation is tested in tests/verify; here the escape is set.
        proxy = Proxy(tmp_path / f"proxy{len(started)}",
                      {"CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base,
                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true", **(env or {})}).start()
        started.extend([proxy, stub])
        return stub, proxy

    yield make
    for item in started:
        item.stop()


def post(proxy, body, path="/v1/chat/completions"):
    request = urllib.request.Request(
        proxy.url + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def chat(text="hello world", **extra):
    return {"model": MODEL, "messages": [{"role": "user", "content": text}], **extra}


def events(text: str) -> list:
    out = []
    for line in text.splitlines():
        if line.startswith("data: "):
            data = line[6:]
            out.append(data if data == "[DONE]" else json.loads(data))
    return out


def content(evs) -> str:
    return "".join((c.get("delta") or {}).get("content") or ""
                   for e in evs if isinstance(e, dict) for c in e.get("choices") or [])


# --- integrity --------------------------------------------------------------------------


def test_a_complete_stream_ends_with_one_done(stack):
    stub, proxy = stack()
    status, text = post(proxy, chat(stream=True))
    evs = events(text)
    assert status == 200 and content(evs) == "echo: hello world"
    assert evs.count("[DONE]") == 1 and evs[-1] == "[DONE]"


def test_a_truncated_stream_ends_with_an_error_and_no_done(stack):
    stub, proxy = stack(truncate_after=3)
    status, text = post(proxy, chat(stream=True))
    evs = events(text)
    assert "[DONE]" not in evs
    assert evs[-1]["error"]["type"] == "e2e_stream_incomplete"


@pytest.mark.parametrize("behaviour,words", [
    ({"chunk_before_init": True}, "before the stream started"),
    ({"double_init": True}, "started twice"),
    ({"tamper_chunk": 2}, "decryption failed"),
])
def test_out_of_order_or_changed_chunks_end_the_stream(stack, behaviour, words):
    stub, proxy = stack(**behaviour)
    evs = events(post(proxy, chat(stream=True))[1])
    assert "[DONE]" not in evs and evs[-1]["error"]["type"] == "e2e_stream_error"
    assert words in evs[-1]["error"]["message"]


@pytest.mark.parametrize("behaviour", [{"crlf": True}, {"merge_chunks": True},
                                       {"crlf": True, "merge_chunks": True}])
def test_line_endings_and_several_events_per_chunk(stack, behaviour):
    stub, proxy = stack(**behaviour)
    evs = events(post(proxy, chat(stream=True))[1])
    assert content(evs) == "echo: hello world" and evs.count("[DONE]") == 1


def test_a_client_that_goes_away_closes_the_stream(stack):
    import socket as sockets
    stub, proxy = stack(chunk_delay=0.4)
    body = json.dumps(chat("one two three four five six seven", stream=True)).encode()
    conn = sockets.create_connection(("127.0.0.1", proxy.port))
    conn.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n"
                 b"Authorization: Bearer " + KEY.encode() + b"\r\nContent-Type: application/json\r\n"
                 b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    first = conn.recv(4096)
    assert b"200" in first.split(b"\r\n")[0]
    conn.close()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not any(
            "closed_by_client_after" in c for c in stub.calls("/e2e/invoke")):
        time.sleep(0.2)
    closed = [c["closed_by_client_after"] for c in stub.calls("/e2e/invoke")
              if "closed_by_client_after" in c]
    assert closed and closed[0] < 8, stub.calls("/e2e/invoke")


def test_a_repeated_chunk_is_refused(stack):
    stub, proxy = stack(duplicate_chunk=2)
    status, text = post(proxy, chat(stream=True))
    evs = events(text)
    assert "[DONE]" not in evs and evs[-1]["error"]["type"] == "e2e_stream_error"
    assert "repeated" in evs[-1]["error"]["message"]


def test_relay_plaintext_never_reaches_the_client(stack):
    stub, proxy = stack(plain_lines=[
        'data: {"usage": {"prompt_tokens": 999, "completion_tokens": 999}}',
        'data: {"e2e_error": "relay error text"}',
        'data: {"choices": [{"delta": {"content": "UNSEALED"}}]}',
        ": a comment",
    ])
    status, text = post(proxy, chat(stream=True))
    assert "999" not in text and "relay error" not in text and "UNSEALED" not in text
    assert content(events(text)) == "echo: hello world" and events(text)[-1] == "[DONE]"
    assert "ignored 4 plaintext relay lines" in proxy.output()  # three data lines, one comment


def test_only_finished_choices_complete_a_stream(stack):
    stub, proxy = stack(no_done=True)
    assert events(post(proxy, chat(stream=True))[1])[-1] == "[DONE]"
    stub.behave(no_finish=True)  # the sealed [DONE] comes, the finish_reason does not
    last = events(post(proxy, chat(stream=True))[1])[-1]
    assert last["error"]["type"] == "e2e_stream_incomplete"
    stub.behave(no_finish=True, no_done=True)
    last = events(post(proxy, chat(stream=True))[1])[-1]
    assert last["error"]["type"] == "e2e_stream_incomplete"


def test_messages_and_responses_streams_end_with_an_error_when_cut(stack):
    stub, proxy = stack(truncate_after=3)
    status, text = post(proxy, {"model": MODEL, "max_tokens": 16, "stream": True,
                                "messages": [{"role": "user", "content": "x"}]}, "/v1/messages")
    assert "event: error" in text and "e2e_stream_incomplete" in text
    assert "message_stop" not in text
    status, text = post(proxy, {"model": MODEL, "input": "x", "stream": True}, "/v1/responses")
    assert "event: error" in text and "e2e_stream_incomplete" in text
    assert "response.completed" not in text


# --- usage -------------------------------------------------------------------------------


def test_usage_is_sent_only_as_asked(stack):
    stub, proxy = stack()
    evs = [e for e in events(post(proxy, chat(stream=True))[1]) if isinstance(e, dict)]
    assert not any("usage" in e for e in evs)

    evs = [e for e in events(post(proxy, chat(stream=True, stream_options={
        "include_usage": True}))[1]) if isinstance(e, dict)]
    assert [e for e in evs if e.get("choices")] and not any("usage" in e for e in evs if e.get("choices"))
    usage_only = [e for e in evs if not e.get("choices") and "usage" in e]
    assert len(usage_only) == 1 and usage_only[0]["usage"]["prompt_tokens"] == 7

    evs = [e for e in events(post(proxy, chat(stream=True, stream_options={
        "include_usage": True, "continuous_usage_stats": True}))[1]) if isinstance(e, dict)]
    assert all("usage" in e for e in evs if e.get("choices"))


def test_messages_and_responses_keep_their_usage(stack):
    stub, proxy = stack()
    status, text = post(proxy, {"model": MODEL, "max_tokens": 16, "stream": True,
                                "messages": [{"role": "user", "content": "x"}]}, "/v1/messages")
    delta = [json.loads(line[6:]) for line in text.splitlines()
             if line.startswith("data: ") and '"message_delta"' in line][-1]
    assert delta["usage"]["output_tokens"] > 0 and "message_stop" in text
    status, text = post(proxy, {"model": MODEL, "input": "x", "stream": True}, "/v1/responses")
    completed = [json.loads(line[6:]) for line in text.splitlines()
                 if line.startswith("data: ") and '"response.completed"' in line][-1]
    assert completed["response"]["usage"]["input_tokens"] == 7


# --- buffered mode --------------------------------------------------------------------------


def test_buffered_mode_streams_a_complete_answer(stack):
    stub, proxy = stack(env={"E2EE_STREAM_MODE": "buffered"})
    status, text = post(proxy, chat("buffered please", stream=True,
                                    stream_options={"include_usage": True}))
    evs = events(text)
    assert status == 200 and content(evs) == "echo: buffered please" and evs[-1] == "[DONE]"
    assert [e["usage"]["total_tokens"] for e in evs if isinstance(e, dict) and "usage" in e] == [10]
    sent = stub.calls("/e2e/invoke")[-1]
    assert sent["body"]["stream"] is False and "stream_options" not in sent["body"]
    assert sent["headers"]["X-E2E-Stream"] == "false"
    status, text = post(proxy, {"model": MODEL, "max_tokens": 16, "stream": True,
                                "messages": [{"role": "user", "content": "claude"}]},
                        "/v1/messages")
    assert '"text":"echo: claude"' in text.replace(" ", "") or "echo: claude" in text
    assert "message_stop" in text


def test_a_bad_stream_mode_stops_the_start(tmp_path):
    proxy = Proxy(tmp_path, {"E2EE_STREAM_MODE": "fast"}).start(expect_failure=True)
    try:
        assert "E2EE_STREAM_MODE must be stream or buffered" in proxy.output()
    finally:
        proxy.stop()


# --- answers and errors ---------------------------------------------------------------------


@pytest.mark.parametrize("path,body", [
    ("/v1/chat/completions", chat()),
    ("/v1/chat/completions", chat(stream=True)),
    ("/v1/messages", {"model": MODEL, "max_tokens": 8, "messages": [{"role": "user", "content": "x"}]}),
    ("/v1/responses", {"model": MODEL, "input": "x", "stream": True}),
])
def test_a_relay_success_other_than_200_is_never_passed_on(stack, path, body):
    unsealed = {"object": "chat.completion", "choices": [{"index": 0, "finish_reason": "stop",
              "message": {"role": "assistant", "content": "UNSEALED"}}]}
    stub, proxy = stack(status=201, body=unsealed)
    status, text = post(proxy, body, path)
    assert status == 502 and "UNSEALED" not in text and "unexpected upstream status 201" in text


def test_a_sealed_error_detail_on_a_stream_request(stack):
    stub, proxy = stack(sealed_error=400)
    status, text = post(proxy, chat(stream=True))
    assert status == 400 and "context length exceeded" in text


def test_buffered_mode_keeps_the_request_bytes(stack):
    stub, proxy = stack(env={"E2EE_STREAM_MODE": "buffered"})
    raw = ('{"model":"stub/model-TEE","stream":true,"stream_options":{"include_usage":false},'
           '"seed":12345678901234567891,"tools":[],"stop":[],"temperature":0.30000000000000004,'
           '"messages":[{"role":"user","content":"exact"}]}')
    request = urllib.request.Request(proxy.url + "/v1/chat/completions", data=raw.encode(),
                                     method="POST", headers={"Authorization": f"Bearer {KEY}"})
    with urllib.request.urlopen(request, timeout=30) as response:
        text = response.read().decode()
    evs = events(text)
    assert content(evs) == "echo: exact" and not any("usage" in e for e in evs if isinstance(e, dict))
    sent = stub.calls("/e2e/invoke")[-1]["body"]
    assert sent["tools"] == [] and sent["stop"] == [] and sent["stream"] is False
    assert sent["seed"] == 12345678901234567891 and sent["temperature"] == 0.30000000000000004
    assert "stream_options" not in sent


def test_an_answer_that_does_not_open_is_a_502(stack):
    stub, proxy = stack(garbage_answer=True)
    status, text = post(proxy, chat())
    assert status == 502 and json.loads(text)["error"]["type"] == "e2e_decrypt_failed"


def test_a_sealed_error_detail_is_opened(stack):
    stub, proxy = stack(sealed_error=400)
    status, text = post(proxy, chat())
    error = json.loads(text)["error"]
    assert status == 400 and error["type"] == "upstream_error"
    assert "context length exceeded" in error["message"]


def test_a_base64_detail_that_does_not_open_is_the_relays_text(stack):
    import base64
    detail = base64.b64encode(os.urandom(1500)).decode()
    stub, proxy = stack(status=400, body={"detail": detail})
    status, text = post(proxy, chat())
    error = json.loads(text)["error"]
    assert status == 400 and error["type"] == "upstream_error" and error["status"] == 400
    assert json.loads(error["message"]) == {"detail": detail}


def test_an_unsealed_error_is_wrapped(stack):
    stub, proxy = stack(status=400, body={"detail": "Please use stream=True"})
    status, text = post(proxy, chat())
    error = json.loads(text)["error"]
    assert status == 400 and error["type"] == "upstream_error" and error["status"] == 400
    assert json.loads(error["message"]) == {"detail": "Please use stream=True"}


def raw_post(proxy, body, path="/v1/chat/completions"):
    request = urllib.request.Request(
        proxy.url + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, dict(response.headers), response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read().decode()


UNSEALED_COMPLETION = json.dumps({"object": "chat.completion", "choices": [
    {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "UNSEALED"}}]})
UNSEALED_STREAM = ('data: {"choices":[{"index":0,"delta":{"content":"UNSEALED"},'
                 '"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n')


@pytest.mark.parametrize("status,content_type,raw", [
    (400, "application/json", UNSEALED_COMPLETION),
    (429, "text/event-stream", UNSEALED_STREAM),
    (400, "text/html", "<html><script>alert(1)</script></html>"),
    (500, "text/plain", "\u00e9 caf\u00e9 \udcff"),
])
@pytest.mark.parametrize("path,body", [
    ("/v1/chat/completions", chat()),
    ("/v1/chat/completions", chat(stream=True)),
    ("/v1/messages", {"model": MODEL, "max_tokens": 8, "messages": [{"role": "user", "content": "x"}]}),
    ("/v1/responses", {"model": MODEL, "input": "x", "stream": True}),
])
def test_relay_error_bytes_are_never_passed_on(stack, status, content_type, raw, path, body):
    stub, proxy = stack(status=status, content_type=content_type, raw_body=raw)
    got, headers, text = raw_post(proxy, body, path)
    assert got == status
    assert headers["Content-Type"] == "application/json"
    assert headers["X-Content-Type-Options"] == "nosniff"
    document = json.loads(text)  # one JSON document, not the relay's bytes
    error = document["error"]
    assert error["type"] == "upstream_error" and error["status"] == status
    assert "choices" not in document and "data: " not in text.split('"message"')[0]
    if path == "/v1/messages":
        assert document["type"] == "error"
    if status == 500:
        assert error["message"] == "\u00e9 caf\u00e9 \ufffd"  # an invalid byte is replaced


def test_a_long_relay_error_is_cut(stack):
    stub, proxy = stack(status=500, raw_body="x" * 200000, content_type="text/plain")
    status, text = post(proxy, chat())
    error = json.loads(text)["error"]
    assert status == 500 and error["message"] == "x" * 4096


def test_a_forbidden_answer_is_wrapped(stack):
    stub, proxy = stack(status=403, body={"detail": "Chute access denied"})
    status, text = post(proxy, chat())
    error = json.loads(text)["error"]
    assert status == 403 and error["type"] == "upstream_error"
    assert "Chute access denied" in error["message"]


# --- n > 1 ------------------------------------------------------------------------------------


def test_n2_complete_stream(stack):
    stub, proxy = stack()
    evs = events(post(proxy, chat(stream=True, n=2))[1])
    assert evs[-1] == "[DONE]"
    indexes = {c["index"] for e in evs if isinstance(e, dict) for c in e.get("choices") or []}
    assert indexes == {0, 1}


def test_n2_stream_cut_before_the_second_choice_opens_is_incomplete(stack):
    # Choice 0: the role chunk, three words and its finish; the cut comes before any chunk
    # of choice 1.
    stub, proxy = stack(truncate_after=5, no_done=True)
    evs = events(post(proxy, chat(stream=True, n=2))[1])
    assert content(evs) == "echo: hello world"
    assert "[DONE]" not in evs and evs[-1]["error"]["type"] == "e2e_stream_incomplete"


def test_a_stream_whose_choice_chunks_were_all_dropped_is_incomplete(stack):
    # Role, three words and the finish of the only choice are not sent; the usage chunk and
    # the sealed [DONE] are.
    stub, proxy = stack(drop_chunks=[0, 1, 2, 3, 4])
    evs = events(post(proxy, chat(stream=True))[1])
    assert "[DONE]" not in evs and evs[-1]["error"]["type"] == "e2e_stream_incomplete"


# --- relay lines that carry nothing sealed --------------------------------------------------------


def test_relay_error_text_is_logged_escaped(stack):
    second = "2026/12/19 00:00:00 [notice] 1#1: SECOND LINE"
    stub, proxy = stack(plain_lines=['data: ' + json.dumps({"e2e_error": "x\n" + second})])
    status, text = post(proxy, chat(stream=True))
    assert events(text)[-1] == "[DONE]"
    log = proxy.output()
    assert "relay stream error text: x\\x0a2026/12/19" in log
    assert not any(line.startswith(second) for line in log.splitlines())


def test_too_many_relay_lines_end_the_stream(stack):
    stub, proxy = stack(plain_lines=[": keep-alive"] * 1200)
    evs = events(post(proxy, chat(stream=True))[1])
    assert "[DONE]" not in evs and evs[-1]["error"]["type"] == "e2e_stream_error"
    assert "too many relay lines" in evs[-1]["error"]["message"]
