"""No log call in the Lua sources carries a nonce, an API key or a key prefix."""

from __future__ import annotations

import re
from pathlib import Path

LUA = Path(__file__).resolve().parents[2] / "lua"
FORBIDDEN = re.compile(r"\b(nonce|nonces|api_key|auth|authorization|response_sk|stream_key|"
                       r"sym_key|shared_secret|payload|decrypted|"
                       r"\w*body\w*|\w*blob\w*|\w*headers?\w*|\w*secret\w*|\w*_sk)\b",
                       re.IGNORECASE)


def log_calls(text: str):
    for match in re.finditer(r"ngx\.log\(", text):
        depth, i = 1, match.end()
        while depth and i < len(text):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
            i += 1
        yield text[match.start():i]


def test_log_calls_carry_no_secrets():
    offenders = []
    for path in sorted(LUA.glob("*.lua")):
        for call in log_calls(path.read_text()):
            # String literals may name things ("nonce rejected") and a length
            # (#inst.nonces) reveals nothing; the rest of the code is checked.
            code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', call)
            code = re.sub(r"#[\w.]+", "0", code)
            if FORBIDDEN.search(code):
                offenders.append(f"{path.name}: {' '.join(call.split())}")
    assert not offenders, "\n".join(offenders)
