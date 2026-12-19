"""A local stand-in for the Chutes API and its E2E v1 instances, for tests.

It serves the three routes the proxy calls:

    GET  /v1/models                    the model list (two TEE models, one plain model; all
                                       three chutes list the same instances)
    GET  /e2e/instances/{chute_id}     a random sample of at most five of the instances
                                       (--instances), their ML-KEM-768 keys and ten nonces
                                       each, bound to the API key, chute and instance
    POST /e2e/invoke                   opens the E2E v1 request as the instance would,
                                       answers like an OpenAI chat-completions server
                                       and seals the answer to the request's response key

Streams are sealed chunk by chunk ("e2e-stream-v1"), and every chunk carries usage, as
production instances send it; the relay's plaintext usage lines are not sent (the API
drops them unless asked). The answer echoes the last user message, once per choice (the
request's n; a stream sends the choices one after the other).

Behaviour switches (for tests), as a JSON object in the file named by --behaviour,
re-read on every request:

    {"nonce_expires_in": S}    the listing's nonce lifetime (default 60)
    {"listing_delay": S}       answer listings after S seconds
    {"bad_key": "<instance id>"}   list that instance with a key that fails the ML-KEM check
    {"instance_status": {"<instance id>": S}}   that instance answers /e2e/invoke with S
    {"status_detail": "..."}   the detail of those answers (default: at maximum capacity)
    {"models_status": S}       /v1/models answers S
    {"models_extra": [entry]}  add these entries to the model list
    {"listing_extra": [entry]} add these entries to every listing
    {"listing_padding": N}     add a member of N bytes to every listing
    {"bad_nonces": true}       list a nonce with CR/LF in it before the real ones

    {"truncate_after": N}      end the stream after N sealed chunks, with no final chunk
    {"inject_plain": [line]}   add these plaintext SSE lines after the first sealed chunk
    {"duplicate_chunk": N}     send sealed chunk N twice
    {"drop_chunks": [N, ...]}  do not send these sealed chunks
    {"status": S, "body": B}   answer /e2e/invoke with status S and body B
    {"status": S, "raw_body": T, "content_type": C}   ... with the text T as type C (UTF-8;
                               a lone surrogate U+DCNN is the byte NN)
    {"sealed_error": S}        answer with status S and {"detail": <sealed error blob>}
    {"garbage_answer": true}   answer a non-streaming request with bytes that do not open
    {"no_finish": true}        never send finish_reason
    {"no_done": true}          never send the sealed [DONE]
    {"chunk_before_init": true}   send a sealed chunk before e2e_init
    {"double_init": true}      send e2e_init twice
    {"tamper_chunk": N}        change one byte of sealed chunk N
    {"crlf": true}             end the relay's lines with \r\n
    {"merge_chunks": true}     seal two events in each chunk
    {"chunk_delay": S}         wait S seconds before each sealed chunk

    {"answer_text": T}         answer T instead of the echo
    {"tool_calls": [{"name": N, "arguments": A}]}   answer with these tool calls (ids call_0,
                               call_1, ...; streamed one after the other, the arguments in two
                               pieces each) and finish_reason tool_calls
    {"finish_reason": F}       the answer's finish_reason
    {"stream_error": E}        a stream sends the error object E instead of its finish

Each request is appended to --log as one JSON line (path, headers without the
Authorization value, and the opened request body).

    python stub_chutes.py --port 18080 --log calls.jsonl
"""

from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import random
import secrets
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768

CHUTE_ID = "6a4c2d8e-1b3f-4c5d-8e9f-0a1b2c3d4e5f"
OTHER_CHUTE_ID = "7b5d3e9f-2c4a-4d6e-9fa0-1b2c3d4e5f60"
PLAIN_CHUTE_ID = "11111111-2222-3333-4444-555555555555"
MODEL = "stub/model-TEE"
PLAIN_MODEL = "stub/plain-model"
INSTANCE_IDS = [f"9f8e7d6c-5b4a-4321-8765-0fedcba9876{i}" for i in range(10)]

MLKEM_CT = 1088


def derive(shared: bytes, mlkem_ct: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=mlkem_ct[:16], info=info).derive(shared)


def seal_v1(pk: bytes, plaintext: bytes, info: bytes) -> bytes:
    mlkem_ct, shared = ml_kem_768.encrypt(pk)
    key = derive(shared, mlkem_ct, info)
    nonce = os.urandom(12)
    return mlkem_ct + nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)


class Instance:
    def __init__(self, instance_id: str) -> None:
        self.instance_id = instance_id
        self.pk, self.sk = ml_kem_768.generate_keypair()
        self.nonces: dict[str, float] = {}
        self.lock = threading.Lock()

    def issue(self, owner: tuple, count: int = 10) -> list[str]:
        with self.lock:
            tokens = [secrets.token_urlsafe(24) for _ in range(count)]
            for token in tokens:
                self.nonces[token] = (time.time() + 75, owner)
            return tokens

    def consume(self, token: str, owner: tuple) -> bool:
        with self.lock:
            entry = self.nonces.pop(token, None)
            return entry is not None and entry[0] > time.time() and entry[1] == owner

    def open_request(self, blob: bytes) -> dict:
        mlkem_ct, nonce, sealed = blob[:MLKEM_CT], blob[MLKEM_CT:MLKEM_CT + 12], blob[MLKEM_CT + 12:]
        shared = ml_kem_768.decrypt(self.sk, mlkem_ct)
        key = derive(shared, mlkem_ct, b"e2e-req-v1")
        return json.loads(gzip.decompress(ChaCha20Poly1305(key).decrypt(nonce, sealed, None)))


def last_user_text(body: dict) -> str:
    for message in reversed(body.get("messages") or []):
        if message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(part.get("text", "") for part in content if isinstance(part, dict))
    return body.get("prompt") or ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "stub-chutes"

    def log_message(self, *args) -> None:  # quiet
        pass

    @property
    def state(self):
        return self.server.state  # type: ignore[attr-defined]

    def behaviour(self) -> dict:
        path = self.state["behaviour"]
        if path and os.path.exists(path):
            with open(path) as stream:
                return json.load(stream)
        return {}

    def record(self, entry: dict) -> None:
        if self.state["log"]:
            headers = {k: (v if k.lower() != "authorization" else "<set>")
                       for k, v in self.headers.items()}
            entry = {"path": self.path, "method": self.command, "headers": headers, **entry}
            with self.state["lock"], open(self.state["log"], "a") as stream:
                stream.write(json.dumps(entry) + "\n")

    def send_json(self, status: int, value, extra: dict | None = None) -> None:
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, header in (extra or {}).items():
            self.send_header(name, header)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        behaviour = self.behaviour()
        if self.path.split("?")[0] == "/v1/models":
            self.record({})
            if "models_status" in behaviour:
                self.send_json(behaviour["models_status"], {"detail": "stub models error"})
                return
            self.send_json(200, {"object": "list", "data": [
                {"id": MODEL, "object": "model", "chute_id": CHUTE_ID, "confidential_compute": True},
                {"id": "stub/other-TEE", "object": "model", "chute_id": OTHER_CHUTE_ID,
                 "confidential_compute": True},
                {"id": PLAIN_MODEL, "object": "model", "chute_id": PLAIN_CHUTE_ID,
                 "confidential_compute": False},
                *behaviour.get("models_extra", []),
            ]}, {"Access-Control-Allow-Origin": "*"})
            return
        if self.path.startswith("/e2e/instances/"):
            chute_id = self.path.rsplit("/", 1)[1]
            self.record({})
            if chute_id not in (CHUTE_ID, OTHER_CHUTE_ID, PLAIN_CHUTE_ID):
                self.send_json(404, {"detail": "Chute not found"})
                return
            ttl = behaviour.get("nonce_expires_in", 60)
            time.sleep(behaviour.get("listing_delay", 0))
            listed = list(self.state["instances"].values())
            random.shuffle(listed)
            owner = (self.headers.get("Authorization", ""), chute_id)
            bad = ["bad\r\nX-Extra: from-the-listing"] if behaviour.get("bad_nonces") else []
            listing = {"instances": [{
                "instance_id": instance.instance_id,
                "e2e_pubkey": base64.b64encode(
                    b"\xff" * 1184 if behaviour.get("bad_key") == instance.instance_id
                    else instance.pk).decode(),
                "nonces": bad + instance.issue(owner),
                "config_id": "c0nf1g00-0000-4000-8000-000000000001",
                "version": "stub-1",
            } for instance in listed[:5]] + behaviour.get("listing_extra", []),
                "nonce_expires_in": ttl, "nonce_expires_at": int(time.time()) + ttl}
            if behaviour.get("listing_padding"):
                listing["padding"] = "x" * behaviour["listing_padding"]
            self.send_json(200, listing)
            return
        self.send_json(404, {"detail": "Not Found"})

    def do_POST(self) -> None:
        if self.path != "/e2e/invoke":
            self.send_json(404, {"detail": "Not Found"})
            return
        blob = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        behaviour = self.behaviour()
        instance = self.state["instances"].get(self.headers.get("X-Instance-Id", ""))
        owner = (self.headers.get("Authorization", ""), self.headers.get("X-Chute-Id", ""))
        if instance is None or not instance.consume(self.headers.get("X-E2E-Nonce", ""), owner):
            self.record({"refused": "nonce"})
            self.send_json(403, {"detail": "Invalid, expired, or already-used nonce"})
            return
        try:
            body = instance.open_request(blob)
        except Exception as exc:  # noqa: BLE001
            self.record({"refused": f"open: {type(exc).__name__}"})
            self.send_json(400, {"detail": "E2E decryption failed"})
            return
        response_pk = base64.b64decode(body.pop("e2e_response_pk"))
        self.record({"body": body, "instance": instance.instance_id})

        status = behaviour.get("instance_status", {}).get(instance.instance_id)
        if status:
            detail = behaviour.get("status_detail", "Instance is at maximum capacity, try again later")
            self.send_json(status, {"detail": detail})
            return

        if "status" in behaviour and "raw_body" in behaviour:
            data = behaviour["raw_body"].encode("utf-8", "surrogateescape")
            self.send_response(behaviour["status"])
            self.send_header("Content-Type", behaviour.get("content_type", "text/plain"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if "status" in behaviour:
            self.send_json(behaviour["status"], behaviour.get("body", {"detail": "stub error"}))
            return
        if "sealed_error" in behaviour:
            sealed = seal_v1(response_pk, gzip.compress(json.dumps(
                {"detail": "stub sealed error: context length exceeded"}).encode()), b"e2e-resp-v1")
            self.send_json(behaviour["sealed_error"], {"detail": base64.b64encode(sealed).decode()})
            return

        if behaviour.get("garbage_answer") and not body.get("stream"):
            junk = os.urandom(1200)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(junk)))
            self.end_headers()
            self.wfile.write(junk)
            return

        text = behaviour.get("answer_text", "echo: " + last_user_text(body))
        model = body.get("model", MODEL)
        usage = {"prompt_tokens": 7, "completion_tokens": len(text.split()),
                 "total_tokens": 7 + len(text.split())}
        choices = body.get("n") if isinstance(body.get("n"), int) and body["n"] > 1 else 1
        calls = behaviour.get("tool_calls")
        finish = behaviour.get("finish_reason", "tool_calls" if calls else "stop")
        if not body.get("stream"):
            message = {"role": "assistant", "content": None if calls else text}
            if calls:
                message["tool_calls"] = [
                    {"id": f"call_{i}", "type": "function",
                     "function": {"name": call["name"], "arguments": call["arguments"]}}
                    for i, call in enumerate(calls)]
            answer = {
                "id": "chatcmpl-" + uuid.uuid4().hex, "object": "chat.completion",
                "created": int(time.time()), "model": model,
                "choices": [{"index": index, "message": message, "finish_reason": finish}
                            for index in range(choices)],
                "usage": usage,
            }
            sealed = seal_v1(response_pk, gzip.compress(json.dumps(answer).encode()), b"e2e-resp-v1")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(sealed)))
            self.end_headers()
            self.wfile.write(sealed)
            return
        self.stream(response_pk, text, model, usage, choices, behaviour)

    def stream(self, response_pk: bytes, text: str, model: str, usage: dict, choices: int,
               behaviour: dict) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def write(data: bytes) -> None:
            self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
            self.wfile.flush()

        mlkem_ct, shared = ml_kem_768.encrypt(response_pk)
        key = ChaCha20Poly1305(derive(shared, mlkem_ct, b"e2e-stream-v1"))
        newline = "\r\n" if behaviour.get("crlf") else "\n"

        def sealed_line(plaintext: bytes, tamper: bool = False) -> bytes:
            nonce = os.urandom(12)
            blob = bytearray(nonce + key.encrypt(nonce, plaintext, None))
            if tamper:
                blob[20] ^= 1
            return f'data: {json.dumps({"e2e": base64.b64encode(bytes(blob)).decode()})}{newline}{newline}'.encode()

        if behaviour.get("chunk_before_init"):
            write(sealed_line(b"data: {}\n\n"))
        init = f'data: {json.dumps({"e2e_init": base64.b64encode(mlkem_ct).decode()})}{newline}{newline}'.encode()
        write(init)
        if behaviour.get("double_init"):
            write(init)

        chunk_id = "chatcmpl-" + uuid.uuid4().hex
        created = int(time.time())

        def event(delta: dict, finish=None, with_usage=True, choices=True, index=0) -> bytes:
            value = {"id": chunk_id, "object": "chat.completion.chunk", "created": created,
                     "model": model,
                     "choices": [{"index": index, "delta": delta, "finish_reason": finish}]
                     if choices else []}
            if with_usage:
                value["usage"] = usage
            return f"data: {json.dumps(value)}\n\n".encode()

        calls = behaviour.get("tool_calls")
        finish = behaviour.get("finish_reason", "tool_calls" if calls else "stop")
        plaintexts = []
        words = [] if calls else text.split(" ")
        for index in range(choices):
            plaintexts.append(event({"role": "assistant", "content": ""}, index=index))
            for i, word in enumerate(words):
                plaintexts.append(event({"content": word if i == 0 else " " + word}, index=index))
            for i, call in enumerate(calls or []):
                plaintexts.append(event({"tool_calls": [{
                    "index": i, "id": f"call_{i}", "type": "function",
                    "function": {"name": call["name"], "arguments": ""}}]}, index=index))
                half = len(call["arguments"]) // 2
                for piece in (call["arguments"][:half], call["arguments"][half:]):
                    plaintexts.append(event({"tool_calls": [{
                        "index": i, "function": {"arguments": piece}}]}, index=index))
            if "stream_error" in behaviour:
                plaintexts.append(f"data: {json.dumps({'error': behaviour['stream_error']})}\n\n"
                                  .encode())
            elif not behaviour.get("no_finish"):
                plaintexts.append(event({}, finish=finish, index=index))
        plaintexts.append(event({}, choices=False))  # the include_usage chunk
        if not behaviour.get("no_done"):
            plaintexts.append(b"data: [DONE]\n\n")

        if behaviour.get("merge_chunks"):
            plaintexts = [b"".join(plaintexts[i:i + 2]) for i in range(0, len(plaintexts), 2)]
        sent = 0
        for index, plaintext in enumerate(plaintexts):
            if "truncate_after" in behaviour and sent >= behaviour["truncate_after"]:
                break
            if index in behaviour.get("drop_chunks", []):
                continue
            line = sealed_line(plaintext, tamper=behaviour.get("tamper_chunk") == index)
            time.sleep(behaviour.get("chunk_delay", 0))
            try:
                write(line)
            except OSError:
                self.state["closed_early"] = self.state.get("closed_early", 0) + 1
                self.record({"closed_by_client_after": sent})
                return
            if behaviour.get("duplicate_chunk") == index:
                write(line)
            sent += 1
            if index == 0:
                for plain in behaviour.get("inject_plain", []):
                    write(f"{plain}{newline}{newline}".encode())
        write(b"")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--log", default="")
    parser.add_argument("--behaviour", default="")
    parser.add_argument("--instances", type=int, default=1)
    parser.add_argument("--seed", type=int, default=None, help="seed the listing order")
    args = parser.parse_args()
    if args.seed is not None:
        random.seed(args.seed)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    instances = {i: Instance(i) for i in INSTANCE_IDS[:args.instances]}
    server.state = {"instances": instances, "log": args.log, "behaviour": args.behaviour,
                    "lock": threading.Lock()}
    print(f"stub listening on {args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
