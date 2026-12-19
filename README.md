# E2EE Local Proxy

An OpenResty-based reverse proxy that provides **end-to-end encryption** for the Chutes AI API. It takes OpenAI-compatible requests, encrypts them with post-quantum cryptography (ML-KEM-768 + ChaCha20-Poly1305), and forwards them to GPU instances. Before it encrypts, it checks the instance's hardware attestation: a request is encrypted only to an E2E key that a TDX quote binds and that the bundled verifier (`chutes-attest`) checked (see [Verified E2E keys](#verified-e2e-keys)).

## Architecture

```
Client (OpenAI SDK / Anthropic SDK / Claude Code / Codex / ...)
    │
    ▼  HTTP on the loopback interface (or HTTPS, see "Listener and TLS")
┌──────────────┐
│  E2EE Proxy  │  ← You are here
│  (OpenResty) │
└──────┬───────┘
       │  HTTPS + E2EE envelope
       ▼
  api.chutes.ai
       │
       ▼
  GPU Instance (decrypts with instance private key)
```

The proxy runs locally (or in your infrastructure) and speaks the standard OpenAI API, the Claude Messages API, and the OpenAI Responses API. Clients point at `http://127.0.0.1:8000` instead of `api.chutes.ai`. The proxy handles format translation, key exchange, encryption, nonce management, and streaming decryption.

> **This README describes version 0.1.0, which is not published as an image: build it from this repository (see [Building](#building)).** The published `parachutes/e2ee-proxy:latest` and `:0.0.1` are an older image (its `/health` answer has no `posture`). It serves a certificate for `e2ee-local-proxy.chutes.dev` whose private key is inside the image, and a certificate for that name with that key (serial `B0C2BE15DBC5601D`) is valid until it is revoked. Do not run that image, do not use that name, and do not turn off certificate verification in a client: point clients at `http://127.0.0.1:8000`, or at your own HTTPS listener with your own certificate or the local CA (below).

## Quick Start

Build the image (see [Building](#building)), then publish its port on the host's loopback interface only:

```bash
docker run --rm -p 127.0.0.1:8000:8000 e2ee-proxy
```

```python
# OpenAI SDK
from openai import OpenAI
client = OpenAI(
    api_key="cpk_...",
    base_url="http://127.0.0.1:8000/v1",
)
resp = client.chat.completions.create(
    model="deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE",
    messages=[{"role": "user", "content": "Hello!"}],
)

# Anthropic SDK
import anthropic
client = anthropic.Anthropic(
    api_key="cpk_...",
    base_url="http://127.0.0.1:8000",
)
resp = client.messages.create(
    model="deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE",
    max_tokens=128,
    messages=[{"role": "user", "content": "Hello!"}],
)

# OpenAI Responses API
client = OpenAI(
    api_key="cpk_...",
    base_url="http://127.0.0.1:8000/v1",
)
resp = client.responses.create(
    model="deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE",
    input="Hello!",
)
```

Plain HTTP is safe here because the hop from the client to the proxy stays on the machine's loopback interface; everything that leaves the machine goes over HTTPS, and the request body is end-to-end encrypted. Your Chutes API key travels from the client to the proxy as it would to any local tool. Do not publish the port on other interfaces (`-p 8000:8000` publishes it on all of them); use HTTPS for a proxy that other machines reach.

### Clients

Every client below takes a base URL and works with `http://`. Each was run against the proxy (with a local stand-in for the Chutes API) for a non-streaming and a streaming request in the plain HTTP mode, and all but Open WebUI also in the local-CA mode.

| Client | Base URL setting (plain HTTP) | Trusting the local CA (`TLS_LOCAL_CA`) | Checked with |
|---|---|---|---|
| OpenAI Python SDK | `OpenAI(base_url="http://127.0.0.1:8000/v1")` | `SSL_CERT_FILE=ca.pem` | openai 3.74.1 (chat completions, Responses API) |
| Anthropic Python SDK | `Anthropic(base_url="http://127.0.0.1:8000")` | `SSL_CERT_FILE=ca.pem` | anthropic 2.23.0 |
| Claude Code | `ANTHROPIC_BASE_URL=http://127.0.0.1:8000` | `NODE_EXTRA_CA_CERTS=ca.pem` | 2.1.346 (`claude -p`) |
| Codex | a `[model_providers.<name>]` entry with `base_url = "http://127.0.0.1:8000/v1"` and `wire_api = "responses"` (Codex accepts only `responses`) | `SSL_CERT_FILE=ca.pem` | codex-cli 0.179.0 (`codex exec`) |
| LiteLLM | `api_base="http://127.0.0.1:8000/v1"` with an `openai/` model, or `http://127.0.0.1:8000` with an `anthropic/` model | `SSL_CERT_FILE=ca.pem` | litellm 1.114.1 |
| Open WebUI | OpenAI API connection URL `http://127.0.0.1:8000/v1` (`OPENAI_API_BASE_URL`); in one compose stack `http://e2ee-proxy:8000/v1` with `PROXY_HOSTNAMES=e2ee-proxy` | — | open-webui 0.14.3 (model list, chat) |

In one Docker Compose stack, reach the proxy by its service name and add that name to `PROXY_HOSTNAMES`; do not publish its port at all:

```yaml
services:
  e2ee-proxy:
    image: e2ee-proxy
    environment:
      PROXY_HOSTNAMES: e2ee-proxy
  open-webui:
    image: ghcr.io/open-webui/open-webui:main
    environment:
      OPENAI_API_BASE_URL: http://e2ee-proxy:8000/v1
      OPENAI_API_KEY: ${CHUTES_API_KEY}
    ports:
      - "127.0.0.1:3000:8080"
```

## Listener and TLS

The listener mode is selected with environment variables at container start; the first match wins.

### 1. Plain HTTP (default)

HTTP on port 8000. The container listens on all interfaces of its own network namespace; the `-p 127.0.0.1:8000:8000` above keeps it on the host's loopback interface. With `--network host` there is no such separation: set `PROXY_LISTEN_ADDRESS=127.0.0.1`.

The proxy listens on port 8000 (plain HTTP) or 8443 (the TLS modes): map `-p 127.0.0.1:8000:8000`, or `-p 127.0.0.1:8443:8443`.

### 2. Your own certificate

For a proxy that other machines reach. HTTPS on port 8443 with your certificate and key:

```bash
docker run --rm -p 8443:8443 \
  -v /path/to/cert.pem:/certs/cert.pem:ro \
  -v /path/to/key.pem:/certs/key.pem:ro \
  -e TLS_CERT=/certs/cert.pem \
  -e TLS_KEY=/certs/key.pem \
  -e PROXY_HOSTNAMES=proxy.example.internal \
  e2ee-proxy
```

`TLS_CA` (optional) names a file with the intermediate certificates; it is appended to the chain. The files are read once, by the OpenResty master process when it starts (before it drops privileges), so a key file that only root can read works.

### 3. Per-install local CA

For clients that refuse `http://`. On first start the proxy creates a certificate authority for this installation in `/data/tls` and issues the server certificate from it:

```bash
docker run --rm -p 127.0.0.1:8443:8443 -v e2ee-proxy-data:/data \
  -e TLS_LOCAL_CA=true e2ee-proxy
docker cp <container>:/data/tls/ca.pem ./e2ee-proxy-ca.pem
```

- The CA may certify only `localhost`, the DNS names in `PROXY_HOSTNAMES` and names under them (its name constraints permit those names and exclude every IP address), so even a copy of its key cannot certify other sites. Connect with a name: `https://localhost:8443`. IP addresses are not in the certificate. If a client resolves `localhost` to `::1` only, also publish the port there (`-p [::1]:8443:8443`).
- The CA key and the server key stay in the volume (`0600`). At start, the server certificate is reissued when it is within 30 days of expiry, when the names change, or when it no longer matches the CA or its key. A name that the CA does not cover stops the start with a message; remove `/data/tls` to create a new CA (clients then need to trust the new one).
- Trust `ca.pem` in each client (table above) or in the system store: macOS `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain e2ee-proxy-ca.pem`, Debian/Ubuntu `cp e2ee-proxy-ca.pem /usr/local/share/ca-certificates/e2ee-proxy.crt && update-ca-certificates`, Windows `Import-Certificate -FilePath e2ee-proxy-ca.pem -CertStoreLocation Cert:\LocalMachine\Root`.
- The certificates have the fields that Python 3.13's strict verification (`VERIFY_X509_STRICT`) requires.

`TLS_SELF_SIGNED=true` (deprecated) selects this mode and prints a deprecation line; `TLS_DOMAIN` (deprecated) is added to `PROXY_HOSTNAMES`.

### Local access

- **Host names.** The proxy answers only requests whose `Host` is `localhost`, `127.0.0.1`, `[::1]` or a name in `PROXY_HOSTNAMES`; others get `403`. This keeps a web page from reaching the proxy through DNS rebinding.
- **CORS** is off: no `Access-Control-*` headers are sent and preflight requests are refused. To let a browser application call the proxy, set `CORS_ALLOW_ORIGINS` to its origins (comma-separated, for example `http://localhost:3000`), or to `*`.
- **Logs** carry no nonce, API key or key prefix; the access log records the path without its query string. Request bodies are kept in memory, never in temporary files.

### Environment variable reference

| Variable | Description | Default |
|----------|-------------|---------|
| `PROXY_PORT` | Listener port | `8000` (HTTP), `8443` (TLS) |
| `PROXY_LISTEN_ADDRESS` | Listener address inside the container | `0.0.0.0` |
| `PROXY_HOSTNAMES` | Extra names the proxy answers to (comma-separated); also the local CA's names | *(none)* |
| `CORS_ALLOW_ORIGINS` | Origins allowed to call the proxy from a browser, or `*` | *(none: CORS off)* |
| `TLS_CERT` / `TLS_KEY` | Your certificate and key (PEM) | *(none)* |
| `TLS_CA` | Intermediate certificates appended to `TLS_CERT` | *(none)* |
| `TLS_LOCAL_CA` | `true`: HTTPS with a per-install local CA in `$E2EE_DATA_DIR/tls` | `false` |
| `E2EE_DATA_DIR` | Directory for the local CA | `/data` |
| `E2EE_RUN_DIR` | The pid file and OpenResty's temporary files (in the image the generated configuration is always in `/run/e2ee-proxy/generated`) | `/run/e2ee-proxy` |
| `ALLOW_NON_CONFIDENTIAL` | Deprecated: `true` allows models that are not listed as confidential, with unverified keys | `false` |
| `E2EE_ALLOW_UNVERIFIED_KEYS` | `true` encrypts to E2E keys without attestation (not recommended) | `false` |
| `E2EE_VERIFIER_SOCKET` | Use another verifier's socket instead of the bundled one | *(bundled)* |
| `CHUTES_EVIDENCE_BASE` | Where the verifier fetches attestation evidence (`https://` only) | `CHUTES_API_BASE` |
| `E2EE_MEASUREMENTS` | The verifier's measurement source: `live` (the API's published list) or a file | `live` |
| `E2EE_GPU_ATTESTATION` | GPU attestation by NVIDIA's service: `nras`, or `off` | `nras` |
| `E2EE_REQUIRE_WORKLOAD_BINDING` | `true` refuses instances whose quote does not bind the chute and image | `false` |
| `E2EE_PIN_IMAGE_DIGESTS` | `true`: the attested image must be the digest the API's `/chutes/image_digests` lists for the instance's version | `false` |
| `E2EE_PINS` | Your own model → chute (→ image digests) map; only those models are served (see [Pinning models](#pinning-models-e2ee_pins)) | *(none: the API's model list)* |
| `E2EE_STREAM_MODE` | `stream` relays streams as they come; `buffered` asks the instance for a complete answer and streams it from the proxy (see [Streams](#streams)) | `stream` |
| `CHUTES_API_BASE` | Instance listing and `/e2e/invoke` | `https://api.chutes.ai` |
| `CHUTES_MODELS_BASE` | The model list (`/v1/models`) | `https://llm.chutes.ai` |

`CHUTES_API_BASE` and `CHUTES_MODELS_BASE` take `https://host[:port]` with no path; plain `http://` is accepted only for `127.0.0.1` or `[::1]` (a local test server), because your API key travels in these requests. A bad value stops the proxy at start.

## Building

```bash
docker build -t e2ee-proxy .
```

The image is built from this repository and pinned downloads, on the official OpenResty image (pinned by digest, with OpenSSL 3.5):

- `native/libe2ee.c` is the cryptographic core: ML-KEM-768 from the vendored [mlkem-native](https://github.com/pq-code-package/mlkem-native) (`native/third_party/mlkem-native`, see `VENDORED` there), and HKDF-SHA256, ChaCha20-Poly1305 and SHA-256 from OpenSSL. Its known-answer tests run during the build.
- [lua-resty-http](https://github.com/ledgetech/lua-resty-http) is vendored in `third_party/`.
- The attestation verifier, chutes-attest 0.12.0, is installed with its own Python (uv, pinned by digest) from `verifier/requirements.txt`: released wheels only, every one pinned by hash, none built.

The image carries no certificate or key, and its `org.opencontainers.image.version` label and `/health` name its version. Without Docker: `make -C native` builds `native/libe2ee.so`; point the proxy at it with `E2EE_NATIVE_LIB`.

### Releasing (maintainers)

`.github/workflows/release.yml` publishes `parachutes/e2ee-proxy:<version>`, and `:latest` for the highest version, from a tag `v<version>` on a commit of `main`. It runs CI on the tagged commit, builds the image twice, publishes it only when both builds are identical, never replaces a published version with other bytes, stops on any registry error other than "manifest unknown", and checks that the published digest is the built one.

It needs, in the repository's settings:

- an environment `release` with required reviewers, whose deployments are limited to tags `v*`, holding the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (a Docker Hub access token with write access to `parachutes/e2ee-proxy`); the secrets exist only in that environment;
- a tag ruleset for `v*` that lets only the maintainers create, update or delete those tags.

To release: on `main`, commit the version in `Dockerfile` (`ARG VERSION`), a `## <version>` heading in `CHANGELOG.md` and the README's note at the top; push the tag `v<version>` on that commit; approve the `release` deployment.

## Tests

```bash
make -C native test                    # C known-answer tests (make -C native asan: the same under ASan/UBSan)
pip install -r tests/requirements.txt
python -m pytest tests/crypto          # libe2ee and lua/e2ee_crypto.lua against pqcrypto and pyca/cryptography
OPENRESTY_BIN=/usr/local/openresty/bin/openresty SIDECAR_PYTHON=/path/to/python-with-chutes-attest \
    python3.13 -m pytest tests
```

CI (`.github/workflows/ci.yml`) runs the C tests normally and under ASan/UBSan, every Python and Lua suite with OpenResty 1.31.9.1 and the verifier's hash-locked packages (no skips allowed), the listener tests as root, and builds the image twice without cache to check that both builds are identical, then smoke-tests it (`tests/image/smoke.sh`: with a read-only root filesystem, the users and groups of the workers and the verifier, and `no_new_privs`).

- **Crypto.** The C tests check ML-KEM-768 against derandomized known answers from an independent FIPS 203 implementation, ChaCha20-Poly1305 and HKDF against the RFC 8439 and RFC 5869 vectors, and the failure paths (changed tag or additional data, key checks, gzip bounds). The Python tests run ML-KEM and the AEAD both ways against `pqcrypto` and `cryptography`, and the v1 envelope both ways between the Lua module and a reference of the instance side. `tests/crypto/make_vectors.py` regenerates the fixed vectors.
- **Listener.** The listener tests start `entrypoint.sh` with a local OpenResty and check the listener modes, the Host allowlist, CORS, that the TLS key is read only at start, and that the local CA's certificate passes Python 3.13's strict verification.
- **Verified keys.** `tests/verify` runs the proxy against the chutes-attest verifier's socket server with scripted verdicts (`tests/sidecar/scripted_sidecar.py`; `SIDECAR_PYTHON` names a Python with chutes-attest installed, for example from `verifier/requirements.txt`), and `tests/verify/verifier_runtime.lua` checks the verifier client, its caches and the instance choice under `resty`.
- **Posture.** `tests/posture` checks `/health`, `X-E2EE-Key`, the pin file (`E2EE_PINS`), the verifier settings the entrypoint passes, and a start in which no directory of the installation is writable.
- **Translation.** `tests/translate` runs `/v1/messages` and `/v1/responses` through the proxy (parallel tool calls, cut tool calls, stop reasons, instance errors, request mapping, an 80,000-space answer) and `tests/translate/translate_unit.lua` checks the translators under `resty`.
- **Streams.** `tests/stream` checks cut and repeated stream content, relay lines outside the sealed stream, the completion rule, the usage rules for all three APIs, the buffered mode, answers that do not open and sealed error details; `tests/stream/stream_unit.lua` checks the event rules and the buffered-mode synthesis (tool calls, reasoning) under `resty`.
- **Proxy.** `tests/proxy` runs the proxy against `tests/stub/stub_chutes.py`, a local stand-in for the Chutes API and its E2E v1 instances: requests and streams end to end, the model list passthrough, model and chute-UUID resolution, instance affinity, logs, and the checks on request paths, body types and what the API sends (ids, nonces, sizes).

## Verified E2E keys

The instance listing (`/e2e/instances`) and the `confidential_compute` flag come from the API; neither is a hardware attestation. So the proxy encrypts only to an E2E key that the attestation verifier vouches for. The image bundles it: `chutes-attest e2e-verifier` (from [chutes-attest](https://github.com/chutesai/chutes-attest), license PolyForm Shield 1.0.0) runs beside OpenResty as its own unprivileged user and answers over a Unix socket (see [Processes and files](#processes-and-files)).

For each listed instance the proxy is about to use, the verifier checks the evidence the API serves for it (`/chutes/{id}/evidence`, or `/instances/{id}/evidence` with your API key):

- an Intel TDX quote, verified against Intel's root with current collateral, not in debug mode;
- that the quote binds this E2E key (and a fresh nonce), and that the evidence is signed with the certificate the quote binds;
- that the measurements equal a row of the measurement list (`E2EE_MEASUREMENTS`: the API's published list by default, or your own file);
- that NVIDIA's attestation service vouches for the GPUs (`E2EE_GPU_ATTESTATION=nras`);
- for VM images from 1.6.0, that the quote also binds the chute, its launch configuration and image (`E2EE_REQUIRE_WORKLOAD_BINDING=true` refuses older images).

### Choosing what a pass rests on

A pass shows that a genuine Intel TDX guest, running a VM image whose measurements are on the measurement list, holds the E2E key the request is encrypted to, and that NVIDIA vouches for its GPUs. By default it relies on the API for the inputs below; pin them to rely on your own values:

| Input | Default | Pin it with |
|---|---|---|
| The measurement list (which VM images are accepted) | the API's list (`E2EE_MEASUREMENTS=live`) | `E2EE_MEASUREMENTS=/path` to a list you reviewed; `/health` reports its sha256 |
| The model name → chute map | the API's model list (`/v1/models`) | `E2EE_PINS`: your own model → chute map ([Pinning models](#pinning-models-e2ee_pins)) |
| Which chute an instance runs | named by the quote for VM images from 1.6.0; for older VM images, a pass does not identify the chute (see [Security model](#security-model)) | `E2EE_REQUIRE_WORKLOAD_BINDING=true`: only instances whose quote names the chute |
| The image an instance runs | not checked; with `E2EE_PIN_IMAGE_DIGESTS=true`, the API's digest list (`/chutes/image_digests`) | image digests in `E2EE_PINS` |

### Pinning models (`E2EE_PINS`)

`E2EE_PINS=/path/to/pins.json` makes the model → chute map yours, so the API's model list is not used at all:

```json
{"models": {
  "deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE": {
    "chute_id": "<chute UUID>",
    "image_digests": ["sha256:<64 lowercase hex>"]
  }
}}
```

- Only the models in the file are served (others get `404`); a chute UUID given as the model must be one of the pinned chutes. The verifier is asked about the pinned chute.
- `image_digests` (optional): an instance is used only when the verifier's answer names the image its quote binds (`workload.image_digest`, for this chute) and it is one of these. VM images from 1.6.0 bind it; any other instance of that chute is refused (`model_attestation_failed`, logged as `image_unreported`, `workload_chute` or `image_not_pinned`). A chute pinned by several models must list the same digests in each, and digests cannot be combined with `E2EE_ALLOW_UNVERIFIED_KEYS=true` (the start stops).
- The file is read once at start; a file that does not parse, or has unknown fields, stops the start. `/health` reports its sha256.

`E2EE_PIN_IMAGE_DIGESTS=true` is the other way to check images: the verifier compares the attested image with the digest the API's `/chutes/image_digests` lists for the instance's chute version. That list is served by the API, like the model list.

How the proxy uses the answers:

- Only TDX instances are verified; others are refused.
- A pass holds until its `valid_until`, which the proxy caps at 15 minutes, and only for the same key, chute, launch configuration and version; the proxy re-checks it immediately before it encrypts. A refusal is asked again after 5 seconds (the bundled verifier keeps it for a minute).
- Requests go only to verified instances, with [instance affinity](#instance-affinity). The verifier is asked about the instances a request could use, in order, and the first that passes is used; an instance that is not verified is never encrypted to. After a verifier timeout the request asks about no further instances.
- When no listed instance is verified the request is answered `503` with type `model_attestation_failed`, or `model_attestation_unavailable` when the verifier could not decide (evidence, collateral or NVIDIA's answer missing, or a timeout). When this machine's clock is behind NVIDIA's attestation service, the message says so: set the system clock (for example with NTP). The message carries no other verifier text; the proxy's log names the verifier's code for each instance, and, for a pass, the GPUs NVIDIA's verdict covers (for example `GPUs attested 1 of 8` for a pod on one GPU of a shared VM). A listing shorter than the API's sample of five is answered from until its nonces expire; a full sample is listed again at most every 5 seconds.
- Without a verifier (the bundled one missing and `E2EE_VERIFIER_SOCKET` unset), every E2EE request is refused before any API call (with `ALLOW_NON_CONFIDENTIAL=true` the model list is fetched first).

The bundled verifier needs outbound HTTPS to the evidence origin (`CHUTES_EVIDENCE_BASE`, which receives your API key for per-instance evidence), Intel's PCS (`api.trustedservices.intel.com`, `certificates.trustedservices.intel.com`) and NVIDIA's attestation service (`nras.attestation.nvidia.com`). `CHUTES_EVIDENCE_BASE`, `E2EE_MEASUREMENTS`, `E2EE_GPU_ATTESTATION`, `E2EE_REQUIRE_WORKLOAD_BINDING` and `E2EE_PIN_IMAGE_DIGESTS` configure the bundled verifier and are ignored when `E2EE_VERIFIER_SOCKET` names another one. A measurements file must be readable by the `e2ee-verifier` user.

**Unverified keys.** `E2EE_ALLOW_UNVERIFIED_KEYS=true` turns verification off: the API's listing alone decides which key a request is encrypted to. The proxy warns at start and on every request.

**Models that are not confidential.** Only models with `confidential_compute: true` in `/v1/models` are served. A chute UUID given as the model is looked up in the same list by its `chute_id` and checked the same way; an unknown UUID is refused. If the model list cannot be fetched and no copy from the last hour is cached, the request fails with `502` and the fetch error. `ALLOW_NON_CONFIDENTIAL=true` (deprecated) also serves the models that are not listed as confidential, and chute UUIDs the model list does not name, with unverified keys and a warning per request; the API's model list then decides which models get unverified keys.

## Security model

- **Sealed and verified.** The request body is sealed to the instance's E2E key, and the answer, streamed or whole, to a key made for that one request. By default (posture `verify` on `/health`) the proxy encrypts only to a key the verifier vouches for; `E2EE_ALLOW_UNVERIFIED_KEYS=true` turns that off for every model, and `ALLOW_NON_CONFIDENTIAL=true` for the models the model list does not mark confidential and the chute UUIDs it does not name. The Chutes API, which relays requests and answers, and the network see neither.
- **What the relay controls under E2E v1:**
  - which path and which instance a sealed request goes to: the request blob binds neither;
  - how many times a request runs: instances keep no replay cache, and the API's single-use nonce is the only replay check, so the API can make an instance run a request more than once (each answer is sealed to that request's one-time key);
  - the HTTP status of an answer: it is not authenticated;
  - in stream mode (`E2EE_STREAM_MODE=stream`, the default), which sealed chunks inside a choice arrive and in what order, and the size of each chunk, so of each streamed token. With `E2EE_STREAM_MODE=buffered` the answer is sealed as one piece: a dropped or reordered part makes it fail to open, and only its total size shows.
- **What a pass rests on.** A pass proves that a TDX guest running a VM image on the measurement list holds the key. A pass does not prove which code the chute's image runs. With image digests in `E2EE_PINS`, the instance's quote binds an image you listed; with `E2EE_PIN_IMAGE_DIGESTS=true`, an image the API lists for the chute's version; with neither, the image is not checked.
- **VM images before 1.6.0.** Their quotes bind no workload, so a pass for such an instance does not identify the chute: the API could present another chute's instance as this chute's. `E2EE_REQUIRE_WORKLOAD_BINDING=true` refuses them, so every instance used has a quote that names the chute.

## Streams

The relay passes the instance's sealed stream on line by line. The proxy uses only the two kinds of line the E2E protocol defines (`e2e_init`, then `e2e` chunks); any other line the relay sends (plaintext usage, error text) is not authenticated, so it is ignored and never reaches the client. The proxy also:

- refuses a chunk before the stream's start, a second start, a chunk that does not open, and a chunk it has already seen;
- ends the client's stream with `data: [DONE]` only when every choice (`n`) has had a `finish_reason`. A stream that breaks off before that, or whose sealed `[DONE]` comes first, ends with an error event (`e2e_stream_incomplete`) and no `[DONE]`, so a connection that drops mid-answer is not taken for a complete answer. On `/v1/messages` and `/v1/responses` it is an `error` event, without the closing events;
- sends usage as the client asked: Chutes instances add usage to every chunk, so the proxy removes it from chunks with `choices`, keeps the final usage chunk only with `stream_options.include_usage`, and keeps per-chunk usage only with both `include_usage` and `continuous_usage_stats`. The usage member is removed from the event's text; every other byte is sent as the instance wrote it. `/v1/messages` and `/v1/responses` report usage in their own events, as those APIs do;
- closes the stream from the instance when the client goes away.

`E2EE_STREAM_MODE=buffered` asks the instance for a complete answer (one sealed blob; only the request's `stream` and `stream_options` members change) and makes the stream from it in the proxy. Use it for answers whose every part matters, such as tool calls an agent runs: the whole answer is sealed as one piece, so no part of it can be dropped or reordered unnoticed, and the relay sees only its total size instead of each streamed chunk's. Nothing reaches the client until the answer is complete, and the whole generation must finish within the proxy's 5-minute read timeout.

A non-streaming answer that does not open under the request's key is answered `502` (`e2e_decrypt_failed`), never passed on. An instance's error detail that is sealed to the request (base64 in `{"detail": ...}`) is opened and returned (`upstream_error`). Any other error answer becomes the proxy's own JSON error: `{"error": {"type": "upstream_error", "status": <the API's status>, "message": <the API's text, at most 4 KiB>}}` with the API's status, as `application/json`. The API's bytes and content type are never passed on as they are, and every answer carries `X-Content-Type-Options: nosniff`. nginx's own errors (a malformed request, a URI or headers over nginx's limits, a body over 10 MiB) are JSON errors too.

**Limits on what the API sends.** The proxy reads at most 16 MiB of the model list, 1 MiB of an instance listing, 64 MiB of a non-streaming answer and 64 KiB of an error answer. A model list entry whose `chute_id` is not a UUID, and a listing entry whose `instance_id` is not a UUID, are not used; nonces must be short tokens (letters, digits, `_`, `-`, `.`). In a stream, relay lines that carry nothing sealed are limited (1,024 plus four per sealed chunk, 16 MiB in all), and five minutes without a sealed line ends the stream with an error. Relay text in the log is escaped.

## Instance affinity

Requests for a model stay on the instance they used last, so the instance's prefix cache keeps serving them (a long shared prompt prefix is not recomputed). When that instance has used up its listed nonces, the proxy lists the chute again instead of moving. The API lists a random sample of at most five instances, so on a chute with more instances the last one used is sometimes not in the sample; the proxy then takes the most recent of the last three it used that is listed. It moves when none of them is listed, or when the instance is at capacity, gone or failing (`429` for capacity, `404`, `410`, `5xx`), or its key or answer does not work.

## Checking the posture

`GET /health` answers `{"status": "ok"}` with the posture the proxy runs with:

| Field | Meaning |
|---|---|
| `version` | the proxy's version (`null` when it runs outside the image) |
| `posture` | `verify` (only attested E2E keys), `unverified` (`E2EE_ALLOW_UNVERIFIED_KEYS=true`) or `refuse` (no verifier) |
| `non_confidential_models` | `refused`, or `unverified` with `ALLOW_NON_CONFIDENTIAL=true` |
| `verifier` | `kind` (`bundled` or `configured`), `reachable`, and the verifier's own settings: `chutes_attest` (its version), `profile`, `measurements` (`live` or `file:<name>`), `measurements_sha256` (the bundled verifier's measurement file; `null` for `live`), `gpu`, `require_workload_binding`, `pin_image_digests`, `evidence_base`; `null` without a verifier |
| `pins` | the pin file's `file`, `sha256`, `models` and whether it pins `image_digests`; `null` without one |
| `stream_mode` | `stream` or `buffered` |

Every successful E2E answer carries `X-E2EE-Key: attested` (the key was verified) or `X-E2EE-Key: unverified` (an escape is set).

## Processes and files

Started as root (the image), the entrypoint runs:

- OpenResty's master as root (it reads the TLS key once) and its workers as `nobody`, in the group `e2ee-socket`;
- the verifier as its own user `e2ee-verifier` (uid 10001), in the group `e2ee-socket`; its socket is in `/run/e2ee-verifier` (`0750`, socket `0660`), so only the workers can reach it, and the workers and the verifier cannot signal or trace each other;
- both with `no_new_privs`; the verifier's `HOME` does not exist and Python's user site directory is off.

The proxy writes only to `/run` (`E2EE_RUN_DIR`, the verifier's socket), `/tmp` and `/data` (the local CA), so it runs with a read-only root filesystem:

```bash
docker run --rm --read-only --tmpfs /run --tmpfs /tmp --security-opt no-new-privileges \
  -p 127.0.0.1:8000:8000 e2ee-proxy
```

(add `-v e2ee-proxy-data:/data` for `TLS_LOCAL_CA`).

## API Endpoints

The proxy serves three API formats; requests to `/v1/messages` and `/v1/responses` are translated to chat completions before encryption:

| Endpoint | Behavior |
|----------|----------|
| `GET /health` | `{"status":"ok"}` and the posture (see [Checking the posture](#checking-the-posture)) |
| `GET /v1/models` | Passthrough to `CHUTES_MODELS_BASE` (no E2EE); an error answer becomes the proxy's JSON error |
| `POST /v1/chat/completions` | E2EE encrypted |
| `POST /v1/messages` | E2EE encrypted (Claude Messages API format, translated to chat completions) |
| `POST /v1/responses` | E2EE encrypted (OpenAI Responses API format, translated to chat completions) |
| `POST /v1/completions` | E2EE encrypted |
| `POST /v1/*` | E2EE encrypted (any v1 path made of letters, digits, `/`, `_`, `.` and `-`; other paths are refused with `400`) |
| `OPTIONS *` | CORS preflight: `204` for an origin in `CORS_ALLOW_ORIGINS`, else `403` |

All other paths return 404.

### Messages and Responses translation

`/v1/messages` and `/v1/responses` are translated to chat completions and back:

- **Tool calls.** A tool call's input (`/v1/messages`) or arguments (`/v1/responses`) is the instance's JSON text, unchanged (`{}` when it sent none). A tool call without an id or name, or whose arguments are not a JSON object (for example cut off by the token limit), is an error: `502` for a complete answer, an `error` event in a stream. Arguments must be exactly JSON (RFC 8259, UTF-8): text that only a lenient parser reads (a raw control character inside a string, `1.`, `NaN`) is an error too, so a client never runs a tool with arguments the model did not write. In a stream, each content block or output item (thinking, text, each tool call) has its own index, the open one is closed before the next starts, and a tool call is closed only once its arguments are a complete JSON object.
- **How an answer ended.** `/v1/messages`: `stop` is `end_turn` (`tool_use` with tool calls), `length` is `max_tokens`, `tool_calls` is `tool_use`, `content_filter` is `refusal`. `/v1/responses`: `length` and `content_filter` end with `response.incomplete` (status `incomplete`, with the reason), the others with `response.completed`. Any other `finish_reason` (`abort`, `error`), a stream with no finish reason, and an error object from the instance end with an `error` event (`502` for a complete answer).
- **Requests.** `tool_choice` is mapped (`/v1/messages`: `auto`, `any`, `none`, `tool`, `disable_parallel_tool_use`; `/v1/responses`: `auto`, `required`, `none`, a function). `/v1/responses` input items may be typed or the short form `{"role", "content"}`; `input_image` parts become image parts, `text.format` becomes `response_format` and `reasoning.effort` becomes `reasoning_effort`. Images in `/v1/messages` tool results go into the user message after the tool messages (tool messages carry text only). A `tool_choice`, input item, content block or part, `text.format`, `previous_response_id` or `conversation` that cannot be mapped is answered `400`. `/v1/responses` passes on `function` tools only, and redacted thinking blocks in `/v1/messages` history are left out.

## E2EE Protocol

For each request, the proxy:

1. **Resolves** the model name to a chute ID via `/v1/models`
2. **Fetches** an available GPU instance and single-use nonce from `api.chutes.ai`
3. **Generates** an ephemeral ML-KEM-768 keypair
4. **Encapsulates** a shared secret using the instance's public key
5. **Derives** symmetric keys via HKDF-SHA256
6. **Compresses** the request body with gzip
7. **Encrypts** with ChaCha20-Poly1305
8. **Sends** the encrypted blob to `api.chutes.ai/e2e/invoke`
9. **Decrypts** the response (or streaming SSE chunks) and returns plaintext to the client

| Primitive | Purpose | Implementation |
|-----------|---------|----------------|
| ML-KEM-768 | Post-quantum key encapsulation (FIPS 203) | mlkem-native (vendored) |
| HKDF-SHA256 | Key derivation from shared secret | OpenSSL |
| ChaCha20-Poly1305 | Authenticated encryption (AEAD) | OpenSSL |
| Gzip | Payload compression before encryption | zlib |

Every request makes a fresh ML-KEM key pair for its answer, so an answer is sealed to a key that exists only for that request. The request itself is encapsulated to the instance's long-term E2E key.
