"""Interop tests of libe2ee and lua/e2ee_crypto.lua against independent implementations.

- libe2ee (through ctypes) against pqcrypto's ML-KEM-768 and pyca/cryptography's
  ChaCha20-Poly1305 and HKDF, both directions;
- the v1 envelope built by the Lua module opened by a Python reference of the instance side,
  and a Python-sealed answer opened by the Lua module;
- the fixed vectors in vectors.json, under the Lua module.

Needs: native/libe2ee.so (make -C native) or E2EE_NATIVE_LIB, and `resty` (RESTY_BIN, or
next to OPENRESTY_BIN, or on PATH) for the Lua tests.

    python -m pytest tests/crypto
"""

from __future__ import annotations

import base64
import ctypes
import gzip
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768

ROOT = Path(__file__).resolve().parents[2]
LIB_PATH = os.environ.get("E2EE_NATIVE_LIB") or str(ROOT / "native" / "libe2ee.so")
VECTORS = ROOT / "tests" / "crypto" / "vectors.json"


def resty_bin() -> str | None:
    if os.environ.get("RESTY_BIN"):
        return os.environ["RESTY_BIN"]
    if os.environ.get("OPENRESTY_BIN"):
        candidate = Path(os.environ["OPENRESTY_BIN"]).parent / "resty"
        if candidate.exists():
            return str(candidate)
    return shutil.which("resty")


def missing(reason: str):
    """Skip locally; in CI a missing prerequisite is a failure, never a skip."""
    if os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def lib():
    if not Path(LIB_PATH).exists():
        missing(f"{LIB_PATH} is not built (make -C native)")
    library = ctypes.CDLL(LIB_PATH)
    p, n = ctypes.c_char_p, ctypes.c_size_t
    library.e2ee_mlkem_keygen.argtypes = [p, p]
    library.e2ee_mlkem_encapsulate.argtypes = [p, p, p]
    library.e2ee_mlkem_decapsulate.argtypes = [p, p, p]
    library.e2ee_hkdf_sha256.argtypes = [p, n, p, n, p, n, p, n]
    library.e2ee_chacha20poly1305_seal.argtypes = [p, p, p, n, p, n, p, p]
    library.e2ee_chacha20poly1305_open.argtypes = [p, p, p, n, p, n, p, p]
    assert library.e2ee_abi_version() == 2
    assert library.e2ee_init() == 0
    return library


def buf(n: int):
    return ctypes.create_string_buffer(n)


def hkdf(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


# --- libe2ee against pqcrypto and pyca/cryptography ------------------------------


@pytest.mark.parametrize("_", range(16))
def test_mlkem_interop_both_ways(lib, _):
    pk, sk = buf(1184), buf(2400)
    assert lib.e2ee_mlkem_keygen(pk, sk) == 0
    ct, ss = ml_kem_768.encrypt(pk.raw)
    ss_lib = buf(32)
    assert lib.e2ee_mlkem_decapsulate(sk, ct, ss_lib) == 0
    assert ss_lib.raw == ss

    ppk, psk = ml_kem_768.generate_keypair()
    ct_lib, ss_lib = buf(1088), buf(32)
    assert lib.e2ee_mlkem_encapsulate(ppk, ct_lib, ss_lib) == 0
    assert ml_kem_768.decrypt(psk, ct_lib.raw) == ss_lib.raw


def test_mlkem_vectors(lib):
    for case in json.loads(VECTORS.read_text())["mlkem768"]:
        ss = buf(32)
        assert lib.e2ee_mlkem_decapsulate(bytes.fromhex(case["dk"]), bytes.fromhex(case["ct"]), ss) == 0
        assert ss.raw.hex() == case["ss"]
        assert ml_kem_768.decrypt(bytes.fromhex(case["dk"]), bytes.fromhex(case["ct"])).hex() == case["ss"]


@pytest.mark.parametrize("pt_len,aad_len", [(0, 0), (1, 0), (63, 21), (4096, 0), (70000, 64)])
def test_aead_interop_both_ways(lib, pt_len, aad_len):
    key, nonce, aad, pt = os.urandom(32), os.urandom(12), os.urandom(aad_len), os.urandom(pt_len)
    ct, tag = buf(max(pt_len, 1)), buf(16)
    assert lib.e2ee_chacha20poly1305_seal(key, nonce, aad or None, aad_len, pt, pt_len, ct, tag) == 0
    sealed = ct.raw[:pt_len] + tag.raw
    assert ChaCha20Poly1305(key).decrypt(nonce, sealed, aad or None) == pt

    reference = ChaCha20Poly1305(key).encrypt(nonce, pt, aad or None)
    out = buf(max(pt_len, 1))
    assert lib.e2ee_chacha20poly1305_open(key, nonce, aad or None, aad_len, reference[:-16],
                                          pt_len, reference[-16:], out) == 0
    assert out.raw[:pt_len] == pt
    assert lib.e2ee_chacha20poly1305_open(key, nonce, b"x", 1, reference[:-16], pt_len,
                                          reference[-16:], out) == -2


def test_hkdf_interop(lib):
    for _ in range(8):
        ikm, salt, info = os.urandom(32), os.urandom(16), os.urandom(13)
        okm = buf(32)
        assert lib.e2ee_hkdf_sha256(ikm, 32, salt, 16, info, 13, okm, 32) == 0
        assert okm.raw == hkdf(ikm, salt, info)


# --- the v1 envelope under the Lua module ---------------------------------------


def run_lua(*args: str) -> subprocess.CompletedProcess:
    resty = resty_bin()
    if not resty:
        missing("resty is not installed")
    env = {**os.environ, "E2EE_NATIVE_LIB": LIB_PATH}
    return subprocess.run([resty, "-I", str(ROOT / "lua"), str(ROOT / "tests" / "crypto" / "v1_lua.lua"),
                           *args], capture_output=True, text=True, env=env, timeout=60)


def test_lua_vectors(lib):
    result = run_lua("vectors", str(VECTORS))
    assert result.returncode == 0 and result.stdout.strip().endswith("ok"), result.stdout + result.stderr


def instance_open(blob: bytes, instance_sk: bytes) -> dict:
    """The instance side of a v1 request (reference implementation)."""
    mlkem_ct, nonce, sealed = blob[:1088], blob[1088:1100], blob[1100:]
    key = hkdf(ml_kem_768.decrypt(instance_sk, mlkem_ct), mlkem_ct[:16], b"e2e-req-v1")
    return ChaCha20Poly1305(key).decrypt(nonce, sealed, None)


def test_v1_round_trip_with_the_reference_instance(lib, tmp_path):
    instance_pk, instance_sk = ml_kem_768.generate_keypair()
    payload = ('{"model":"m","seed":12345678901234567890,"messages":'
               '[{"role":"user","content":"caf\\u00e9 世"}],"tools":[] }  \n').encode()
    (tmp_path / "payload.json").write_bytes(payload)
    result = run_lua("request", base64.b64encode(instance_pk).decode(),
                     str(tmp_path / "payload.json"), str(tmp_path / "request.json"))
    assert result.returncode == 0, result.stderr
    request = json.loads((tmp_path / "request.json").read_text())

    plaintext = gzip.decompress(instance_open(base64.b64decode(request["blob"]), instance_sk))
    # The body's bytes are kept; the response key is appended as the last member.
    assert plaintext.startswith(payload.rstrip()[:-1])
    body = json.loads(plaintext)
    response_pk = base64.b64decode(body.pop("e2e_response_pk"))
    assert len(response_pk) == 1184 and body["seed"] == 12345678901234567890

    answer = json.dumps({"choices": [{"message": {"content": "sealed é"}}]}).encode()
    mlkem_ct, ss = ml_kem_768.encrypt(response_pk)
    nonce = os.urandom(12)
    blob = mlkem_ct + nonce + ChaCha20Poly1305(hkdf(ss, mlkem_ct[:16], b"e2e-resp-v1")).encrypt(
        nonce, gzip.compress(answer), None)
    (tmp_path / "answer.bin").write_bytes(blob)
    (tmp_path / "response_sk.hex").write_text(request["response_sk"])
    result = run_lua("response", str(tmp_path / "response_sk.hex"), str(tmp_path / "answer.bin"),
                     str(tmp_path / "answer.json"))
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "answer.json").read_bytes() == answer
