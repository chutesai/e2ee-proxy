"""The /v1/messages and /v1/responses translators through the proxy, against
tests/stub/stub_chutes.py, and their unit checks (tests/translate/translate_unit.lua).

    make -C native
    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/translate
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

from harness import NATIVE_LIB, OPENRESTY_BIN, REPO, Proxy, Stub

RESTY = str(Path(OPENRESTY_BIN).parent / "resty") if OPENRESTY_BIN else None
READY = bool(OPENRESTY_BIN) and Path(NATIVE_LIB).exists()
if os.environ.get("CI") and not READY:
    raise RuntimeError("OpenResty and native/libe2ee.so are needed")
pytestmark = pytest.mark.skipif(not READY, reason="OpenResty or native/libe2ee.so is missing")

MODEL = "stub/model-TEE"
KEY = "cpk_test_key_0123456789"
TWO_CALLS = [{"name": "read_file", "arguments": '{"path": "a.txt"}'},
             {"name": "read_file", "arguments": '{"path": "b.txt", "n": 123456789012345678}'}]


@pytest.fixture
def stack(tmp_path):
    started = []

    def make(env=None, **behaviour):
        stub = Stub(tmp_path / f"stub{len(started)}")
        if behaviour:
            stub.behave(**behaviour)
        proxy = Proxy(tmp_path / f"proxy{len(started)}",
                      {"CHUTES_API_BASE": stub.base, "CHUTES_MODELS_BASE": stub.base,
                       "E2EE_ALLOW_UNVERIFIED_KEYS": "true", **(env or {})}).start()
        started.extend([proxy, stub])
        return stub, proxy

    yield make
    for item in started:
        item.stop()


def post(proxy, body, path):
    request = urllib.request.Request(
        proxy.url + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def sse(text: str) -> list[tuple[str, dict]]:
    out, name = [], None
    for line in text.splitlines():
        if line.startswith("event: "):
            name = line[7:]
        elif line.startswith("data: "):
            out.append((name, json.loads(line[6:])))
    return out


def messages(**extra):
    return {"model": MODEL, "max_tokens": 64, "messages": [{"role": "user", "content": "x"}],
            **extra}


def test_translator_unit_checks():
    result = subprocess.run([RESTY, "-I", str(REPO / "lua"),
                             str(REPO / "tests" / "translate" / "translate_unit.lua")],
                            capture_output=True, text=True, timeout=120,
                            env={**os.environ, "E2EE_NATIVE_LIB": NATIVE_LIB})
    assert result.returncode == 0 and result.stdout.strip().endswith(" 0 failed"), \
        result.stdout + result.stderr


# --- /v1/messages ------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["stream", "buffered"])
def test_two_parallel_tool_calls_stream_as_two_blocks(stack, mode):
    stub, proxy = stack(env={"E2EE_STREAM_MODE": mode}, tool_calls=TWO_CALLS)
    status, text = post(proxy, messages(stream=True), "/v1/messages")
    events = sse(text)
    assert status == 200 and events[-1][0] == "message_stop", text
    opened, inputs, order = None, {}, []
    for name, data in events:
        if name == "content_block_start":
            assert opened is None, "a block started before the previous one stopped"
            opened = data["index"]
            order.append((data["index"], data["content_block"].get("id")))
        elif name == "content_block_delta":
            assert data["index"] == opened
            inputs[opened] = inputs.get(opened, "") + data["delta"].get("partial_json", "")
        elif name == "content_block_stop":
            assert data["index"] == opened
            opened = None
    assert order == [(0, "call_0"), (1, "call_1")]
    assert [json.loads(inputs[0]), json.loads(inputs[1])] == [
        {"path": "a.txt"}, {"path": "b.txt", "n": 123456789012345678}]
    assert [d for n, d in events if n == "message_delta"][0]["delta"]["stop_reason"] == "tool_use"


def test_a_complete_answer_keeps_tool_arguments_as_sent(stack):
    stub, proxy = stack(tool_calls=TWO_CALLS)
    status, text = post(proxy, messages(), "/v1/messages")
    assert status == 200, text
    assert '"input":{"path": "b.txt", "n": 123456789012345678}' in text
    answer = json.loads(text)
    assert [b["id"] for b in answer["content"]] == ["call_0", "call_1"]
    assert answer["stop_reason"] == "tool_use"


@pytest.mark.parametrize("stream", [False, True])
def test_a_tool_call_cut_off_is_an_error(stack, stream):
    stub, proxy = stack(tool_calls=[{"name": "delete_tree",
                                     "arguments": '{"path": "/tmp/x", "recursive": tr'}],
                        finish_reason="length")
    status, text = post(proxy, messages(stream=stream), "/v1/messages")
    if stream:
        events = sse(text)
        assert events[-1][0] == "error" and "not a JSON object" in events[-1][1]["error"]["message"]
        assert not any(name in ("content_block_stop", "message_stop") for name, _ in events)
    else:
        assert status == 502 and "not a JSON object" in json.loads(text)["error"]["message"]


def test_max_tokens_is_kept(stack):
    stub, proxy = stack(finish_reason="length")
    status, text = post(proxy, messages(), "/v1/messages")
    assert json.loads(text)["stop_reason"] == "max_tokens"


def test_an_instance_error_in_a_stream_is_an_error_event(stack):
    stub, proxy = stack(stream_error={"message": "out of memory", "type": "server_error"})
    events = sse(post(proxy, messages(stream=True), "/v1/messages")[1])
    assert events[-1][0] == "error" and "out of memory" in events[-1][1]["error"]["message"]
    assert not any(name == "message_stop" for name, _ in events)
    events = sse(post(proxy, {"model": MODEL, "input": "x", "stream": True}, "/v1/responses")[1])
    assert events[-1][0] == "error" and "out of memory" in events[-1][1]["message"]
    assert not any(name == "response.completed" for name, _ in events)


def test_a_stream_without_a_finish_reason_is_an_error_event(stack):
    stub, proxy = stack(no_finish=True)  # the sealed [DONE] still comes
    events = sse(post(proxy, messages(stream=True), "/v1/messages")[1])
    assert events[-1][0] == "error" and events[-1][1]["error"]["type"] == "e2e_stream_incomplete"


@pytest.mark.parametrize("path,body", [
    ("/v1/messages", messages(stream=True)),
    ("/v1/responses", {"model": MODEL, "input": "x", "stream": True}),
])
def test_80000_spaces_in_one_event_take_linear_time(stack, path, body):
    stub, proxy = stack(env={"E2EE_STREAM_MODE": "buffered"}, answer_text="echo:" + " " * 80000)
    started = time.monotonic()
    status, text = post(proxy, body, path)
    assert status == 200 and time.monotonic() - started < 3, time.monotonic() - started
    assert sse(text)[-1][0] in ("message_stop", "response.completed")


@pytest.mark.parametrize("stream", [False, True])
def test_an_abort_finish_reason_is_not_a_complete_answer(stack, stream):
    stub, proxy = stack(finish_reason="abort")
    status, text = post(proxy, messages(stream=stream), "/v1/messages")
    if stream:
        events = sse(text)
        assert events[-1][0] == "error" and "abort" in events[-1][1]["error"]["message"]
    else:
        assert status == 502 and "abort" in json.loads(text)["error"]["message"]


@pytest.mark.parametrize("body,words", [
    (messages(tool_choice={"type": "something_new"}), "not supported"),
    (messages(tool_choice={"type": "tool"}), "needs a name"),
    (messages(messages=[3]), "each message must be an object"),
    (messages(messages=[{"role": "user", "content": [
        {"type": "document", "source": {"type": "text", "data": "x"}}]}]), "document"),
])
def test_requests_that_cannot_be_mapped_are_refused(stack, body, words):
    stub, proxy = stack()
    status, text = post(proxy, body, "/v1/messages")
    answer = json.loads(text)
    assert status == 400 and answer["type"] == "error" and words in answer["error"]["message"]
    assert not stub.calls("/e2e/")


def test_tool_choice_is_mapped(stack):
    stub, proxy = stack()
    status, _ = post(proxy, messages(tool_choice={"type": "none"}, tools=[
        {"name": "ls", "input_schema": {"type": "object", "properties": {}}}]), "/v1/messages")
    assert status == 200
    status, _ = post(proxy, messages(tool_choice={"type": "any", "disable_parallel_tool_use": True},
                                     tools=[{"name": "ls", "input_schema": {"type": "object"}}]),
                     "/v1/messages")
    assert status == 200
    sent = [c["body"] for c in stub.calls("/e2e/invoke")]
    assert sent[0]["tool_choice"] == "none"
    assert sent[1]["tool_choice"] == "required" and sent[1]["parallel_tool_calls"] is False


# --- /v1/responses -----------------------------------------------------------------------------


def test_responses_two_tool_calls(stack):
    stub, proxy = stack(tool_calls=TWO_CALLS)
    events = sse(post(proxy, {"model": MODEL, "input": "x", "stream": True}, "/v1/responses")[1])
    added = [(d["output_index"], d["item"]["type"]) for n, d in events
             if n == "response.output_item.added"]
    assert added == [(0, "function_call"), (1, "function_call")]
    final = events[-1]
    assert final[0] == "response.completed"
    assert [o["arguments"] for o in final[1]["response"]["output"]] == [
        '{"path": "a.txt"}', '{"path": "b.txt", "n": 123456789012345678}']


def test_responses_cut_by_length_is_incomplete(stack):
    stub, proxy = stack(finish_reason="length")
    events = sse(post(proxy, {"model": MODEL, "input": "x", "stream": True}, "/v1/responses")[1])
    assert events[-1][0] == "response.incomplete"
    assert events[-1][1]["response"]["incomplete_details"]["reason"] == "max_output_tokens"
    status, text = post(proxy, {"model": MODEL, "input": "x"}, "/v1/responses")
    assert json.loads(text)["status"] == "incomplete"


def test_responses_short_form_items_reach_the_model(stack):
    stub, proxy = stack()
    status, _ = post(proxy, {"model": MODEL, "input": [
        {"role": "developer", "content": "be brief"}, {"role": "user", "content": "hi"}]},
        "/v1/responses")
    assert status == 200
    sent = stub.calls("/e2e/invoke")[-1]["body"]["messages"]
    assert sent == [{"role": "developer", "content": "be brief"}, {"role": "user", "content": "hi"}]


@pytest.mark.parametrize("body,words", [
    ({"model": MODEL, "input": [{"type": "web_search_call", "id": "x"}]}, "web_search_call"),
    ({"model": MODEL, "input": "x", "tool_choice": {"type": "file_search"}}, "not supported"),
    ({"model": MODEL, "input": 3}, "input must be"),
    ({"model": MODEL, "input": "x", "previous_response_id": "resp_1"}, "previous_response_id"),
    ({"model": MODEL, "input": [{"role": "user", "content": [{"type": "input_file", "file_id": "f"}]}]},
     "input_file"),
])
def test_responses_requests_that_cannot_be_mapped_are_refused(stack, body, words):
    stub, proxy = stack()
    status, text = post(proxy, body, "/v1/responses")
    assert status == 400 and words in json.loads(text)["error"]["message"]
    assert not stub.calls("/e2e/")
