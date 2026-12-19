"""The chutes-attest e2e-verifier socket server with scripted verdicts, for tests.

The real server runs (chutes_attest.e2e_verifier: Verifier, its cache and limits, serve() and the
socket API v1); only the profile that decides a verdict is replaced. Verdicts come from a JSON
file, re-read on every verification:

    {"verdicts": {"<chute_id>|<instance_id>": "ok" | "<refusal code>"},
     "keys": {"<chute_id>|<instance_id>": "<the only e2e_pubkey that may pass>"},
     "workloads": {"<chute_id>|<instance_id>": {"chute_id", "config_id", "image_digest"}},
     "layouts": {"<chute_id>|<instance_id>": "bound" | "unbound"},
     "gpu": {"attested": 1, "of": 8, "mode": "nvle", "one_gpu": true},
     "default": "not_listed",
     "delay": 0,
     "valid_seconds": 900}

A verdict of "ok" passes only for the key in "keys" (when one is given). A pass carries the
slot's attested workload from "workloads" (none: null, a quote that binds no workload), its
layout from "layouts" (none: "bound" with a workload, else "unbound") and the "gpu" summary
(none: null). Every verification is
appended to --log as one JSON line: chute_id, instance_id, e2e_pubkey, config_id, version and
whether an Authorization header came with it (never its value).

    python scripted_sidecar.py --socket /tmp/v.sock --script verdicts.json --log calls.jsonl \\
        [--timeout 30] [--refusal-seconds 60]
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import os

from chutes_attest import e2e_verifier as ev


class ScriptedProfile:
    name = "inference-v1"

    def __init__(self, script: str, log: str):
        self.script = script
        self.log = log

    def _load(self) -> dict:
        if os.path.exists(self.script):
            with open(self.script) as stream:
                return json.load(stream)
        return {}

    async def verify(self, request: ev.VerifyRequest) -> ev.Answer:
        script = self._load()
        slot = f"{request.chute_id}|{request.instance_id}"
        with open(self.log, "a") as stream:
            stream.write(json.dumps({
                "chute_id": request.chute_id, "instance_id": request.instance_id,
                "e2e_pubkey": request.e2e_pubkey, "config_id": request.config_id,
                "version": request.version, "authorization": request.api_key is not None,
            }) + "\n")
        if script.get("delay"):
            await asyncio.sleep(script["delay"])
        code = script.get("verdicts", {}).get(slot, script.get("default", "not_listed"))
        wanted = script.get("keys", {}).get(slot)
        if code == "ok" and (wanted is None or wanted == request.e2e_pubkey):
            now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            workload = script.get("workloads", {}).get(slot)
            return ev.Answer(
                verified=True, code="ok", reason="scripted pass", profile=self.name,
                valid_until=now + dt.timedelta(seconds=script.get("valid_seconds", 900)),
                verified_at=now, measurement={"name": "scripted", "version": "1.6.0"},
                gpu_mode="off",
                layout=script.get("layouts", {}).get(slot, "bound" if workload else "unbound"),
                gpu=script.get("gpu"), workload=workload)
        if code == "ok":
            code = "key_binding"
        return ev.refusal(code, f"scripted refusal: {code}", self.name)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    parser.add_argument("--script", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--refusal-seconds", type=int, default=60)
    args = parser.parse_args()
    verifier = ev.Verifier(ScriptedProfile(args.script, args.log), timeout=args.timeout,
                           refusal_seconds=args.refusal_seconds)
    health = ev.health_document(verifier, {"evidence_base": "https://scripted.invalid",
                                           "measurements": "live", "gpu": "off",
                                           "require_workload_binding": False,
                                           "pin_image_digests": False, "max_age_seconds": 900,
                                           "api_key": "none"})
    server = await ev.serve(verifier, health, args.socket)
    print("listening", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
