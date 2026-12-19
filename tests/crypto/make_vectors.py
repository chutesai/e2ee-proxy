"""Generate the crypto test vectors: tests/crypto/vectors.json and native/tests/vectors.h.

Every value is deterministic, so running this again reproduces both files byte for byte:

- ML-KEM-768 from kyber-py (an independent pure-Python FIPS 203 implementation), through its
  derandomized KeyGen_internal(d, z) and Encaps_internal(ek, m); each case is cross-checked by
  decapsulating with pqcrypto's ml_kem_768.
- ChaCha20-Poly1305: the RFC 8439 section 2.8.2 vector, plus cases without additional data and
  with an empty plaintext (computed with pyca/cryptography).
- HKDF-SHA256: RFC 5869 test cases 1 and 3.
- E2E v1: a response blob and a stream (e2e_init and chunks) sealed to a fixed response key, as
  the instance side builds them, and a fixed instance key pair for request round trips.

    pip install -r tests/requirements.txt
    python tests/crypto/make_vectors.py
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from kyber_py.ml_kem import ML_KEM_768
from pqcrypto.kem import ml_kem_768 as pqcrypto_mlkem

ROOT = Path(__file__).resolve().parents[2]


def seed(label: str, n: int = 32) -> bytes:
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(f"e2ee-proxy test vector {label} {counter}".encode()).digest()
        counter += 1
    return out[:n]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def mlkem_case(label: str) -> dict:
    d, z, m = seed(label + " d"), seed(label + " z"), seed(label + " m")
    ek, dk = ML_KEM_768._keygen_internal(d, z)
    ss, ct = ML_KEM_768._encaps_internal(ek, m)
    assert pqcrypto_mlkem.decrypt(dk, ct) == ss, "kyber-py and pqcrypto disagree"
    # Implicit rejection: the secret for the ciphertext with byte 17 changed.
    changed = bytearray(ct)
    changed[17] ^= 1
    rejected = ML_KEM_768.decaps(dk, bytes(changed))
    assert pqcrypto_mlkem.decrypt(dk, bytes(changed)) == rejected != ss
    return {"d": d.hex(), "z": z.hex(), "m": m.hex(), "ek": ek.hex(), "dk": dk.hex(),
            "ct": ct.hex(), "ss": ss.hex(), "ss_rejected_byte17": rejected.hex()}


def aead_cases() -> list[dict]:
    rfc_key = bytes(range(0x80, 0xA0))
    rfc_nonce = bytes.fromhex("070000004041424344454647")
    rfc_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    rfc_pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
              b"for the future, sunscreen would be it.")
    cases = [("rfc8439-2.8.2", rfc_key, rfc_nonce, rfc_aad, rfc_pt),
             ("no-aad", seed("aead key 2"), seed("aead nonce 2", 12), b"", b"v1 has no AAD"),
             ("empty-plaintext", seed("aead key 3"), seed("aead nonce 3", 12),
              b"chutes-e2e-v2 request", b"")]
    out = []
    for name, key, nonce, aad, pt in cases:
        sealed = ChaCha20Poly1305(key).encrypt(nonce, pt, aad or None)
        out.append({"name": name, "key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
                    "pt": pt.hex(), "ct": sealed[:-16].hex(), "tag": sealed[-16:].hex()})
    assert out[0]["tag"] == "1ae10b594f09e26a7e902ecbd0600691", "RFC 8439 tag"
    return out


def hkdf_cases() -> list[dict]:
    case1 = {"name": "rfc5869-1", "ikm": "0b" * 22, "salt": bytes(range(13)).hex(),
             "info": bytes(range(0xF0, 0xFA)).hex(), "length": 42,
             "okm": "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                    "34007208d5b887185865"}
    case3 = {"name": "rfc5869-3", "ikm": "0b" * 22, "salt": "", "info": "", "length": 42,
             "okm": "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                    "9d201395faa4b61a96c8"}
    for case in (case1, case3):
        got = hkdf(bytes.fromhex(case["ikm"]), bytes.fromhex(case["salt"]) or None,
                   bytes.fromhex(case["info"]), case["length"])
        assert got.hex() == case["okm"], case["name"]
    return [case1, case3]


def seal_v1(ek: bytes, label: str, plaintext: bytes, info: bytes) -> tuple[bytes, bytes]:
    """(mlkem_ct, nonce || ciphertext || tag), deterministic for the label."""
    ss, mlkem_ct = ML_KEM_768._encaps_internal(ek, seed(label + " m"))
    key = hkdf(ss, mlkem_ct[:16], info)
    nonce = seed(label + " nonce", 12)
    return mlkem_ct, nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)


def v1_vectors() -> dict:
    response_ek, response_dk = ML_KEM_768._keygen_internal(seed("response d"), seed("response z"))
    instance_ek, instance_dk = ML_KEM_768._keygen_internal(seed("instance d"), seed("instance z"))

    answer = json.dumps({
        "id": "chatcmpl-vector", "object": "chat.completion", "created": 1700000000,
        "model": "vector/model-TEE",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "hello é世"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
    }, separators=(",", ":")).encode()
    mlkem_ct, sealed = seal_v1(response_ek, "response blob", gzip.compress(answer, mtime=0),
                               b"e2e-resp-v1")

    ss, init_ct = ML_KEM_768._encaps_internal(response_ek, seed("stream m"))
    stream_key = hkdf(ss, init_ct[:16], b"e2e-stream-v1")
    chunk_plaintexts = [
        b'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"hi"},'
        b'"finish_reason":null}]}\n\n',
        b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n',
        b"data: [DONE]\n\n",
    ]
    chunks = []
    for index, plaintext in enumerate(chunk_plaintexts):
        nonce = seed(f"stream nonce {index}", 12)
        chunks.append(base64.b64encode(
            nonce + ChaCha20Poly1305(stream_key).encrypt(nonce, plaintext, None)).decode())

    return {
        "response_sk": response_dk.hex(),
        "response_blob": (mlkem_ct + sealed).hex(),
        "response_plaintext": answer.decode(),
        "stream_init": base64.b64encode(init_ct).decode(),
        "stream_key": stream_key.hex(),
        "stream_chunks": chunks,
        "stream_plaintexts": [p.decode() for p in chunk_plaintexts],
        "instance_pk": base64.b64encode(instance_ek).decode(),
        "instance_sk": instance_dk.hex(),
    }


def c_bytes(name: str, data: bytes) -> str:
    body = ",".join(f"0x{b:02x}" for b in data) or "0"
    return f"static const uint8_t {name}[] = {{{body}}};\nstatic const size_t {name}_len = {len(data)};\n"


def c_header(vectors: dict) -> str:
    out = ["/* Generated by tests/crypto/make_vectors.py; do not edit. */",
           "#include <stddef.h>", "#include <stdint.h>", ""]
    for i, case in enumerate(vectors["mlkem768"]):
        coins = bytes.fromhex(case["d"]) + bytes.fromhex(case["z"])
        out.append(c_bytes(f"kem{i}_keygen_coins", coins))
        out.append(c_bytes(f"kem{i}_enc_coins", bytes.fromhex(case["m"])))
        for field in ("ek", "dk", "ct"):
            out.append(c_bytes(f"kem{i}_{field}_sha256",
                               hashlib.sha256(bytes.fromhex(case[field])).digest()))
        out.append(c_bytes(f"kem{i}_ss", bytes.fromhex(case["ss"])))
        out.append(c_bytes(f"kem{i}_ss_rejected", bytes.fromhex(case["ss_rejected_byte17"])))
    out.append(f"#define KEM_CASES {len(vectors['mlkem768'])}")
    for i, case in enumerate(vectors["chacha20poly1305"]):
        for field in ("key", "nonce", "aad", "pt", "ct", "tag"):
            out.append(c_bytes(f"aead{i}_{field}", bytes.fromhex(case[field])))
    out.append(f"#define AEAD_CASES {len(vectors['chacha20poly1305'])}")
    for i, case in enumerate(vectors["hkdf_sha256"]):
        for field in ("ikm", "salt", "info", "okm"):
            out.append(c_bytes(f"hkdf{i}_{field}", bytes.fromhex(case[field])))
    out.append(f"#define HKDF_CASES {len(vectors['hkdf_sha256'])}")
    return "\n".join(out) + "\n"


def main() -> None:
    vectors = {
        "mlkem768": [mlkem_case(f"kem {i}") for i in range(3)],
        "chacha20poly1305": aead_cases(),
        "hkdf_sha256": hkdf_cases(),
        "v1": v1_vectors(),
    }
    (ROOT / "tests" / "crypto" / "vectors.json").write_text(json.dumps(vectors, indent=1) + "\n")
    (ROOT / "native" / "tests").mkdir(exist_ok=True)
    (ROOT / "native" / "tests" / "vectors.h").write_text(c_header(vectors))


if __name__ == "__main__":
    main()
