# Changelog

## Unreleased (0.1.0)

### Security

- **The embedded certificate mode is removed.** The `0.0.1` image serves a certificate for `e2ee-local-proxy.chutes.dev` whose private key is inside the image, and a certificate for that name with that key (serial `B0C2BE15DBC5601D`) is valid until it is revoked. The embedded certificate and key, and the build that embedded them, are removed; the image carries no certificate or key. Stop using `e2ee-local-proxy.chutes.dev` and the `0.0.1` image, and do not turn off certificate verification in a client: use `http://127.0.0.1:8000`, or HTTPS with your own certificate or the local CA.
- **Encrypt only to attested E2E keys.** The proxy asks the bundled attestation verifier (chutes-attest `e2e-verifier`) about each instance before it encrypts to its key: an Intel TDX quote that binds the key, a listed measurement row, NVIDIA's GPU verdict, and, from VM image 1.6.0, the chute, launch configuration and image. Without a verified key a request is refused (`503`, `model_attestation_failed` or `model_attestation_unavailable`).
- **v1 streams:** only the protocol's sealed lines are used; relay text never reaches the client; repeated, early or unopenable chunks end the stream with an error; a stream that breaks off ends with an `e2e_stream_incomplete` error instead of `[DONE]`. A relay answer with a status other than 200 is never passed on as a success.
- Logs carry no nonces or API key prefixes. The `/v1/models` passthrough verifies the upstream certificate.
- **Requests and answers are checked.** Error answers from the API become the proxy's own JSON error (`upstream_error` with the API's status and text); the API's bytes are never passed on, and every answer carries `X-Content-Type-Options: nosniff`. Request paths outside `[A-Za-z0-9/_.-]` are refused before they reach the `X-E2E-Path` header. Chute ids from the model list and instance ids from listings must be UUIDs, nonces short tokens. A request body that is not a JSON object, or a `model` that is not a string, is a JSON `400` on every endpoint, and nginx's own errors (a malformed request, a URI, headers or body over the limits, an uncaught error) are JSON too. Every answer read from the API has a size limit, and relay lines that carry nothing sealed are bounded. Relay text in the log is escaped.
- **Streams end with `[DONE]` only when every requested choice (`n`) has finished**, also when the instance's sealed `[DONE]` comes first or no choice arrived at all; otherwise they end with `e2e_stream_incomplete`.
- **Process separation.** The verifier runs as its own user (`e2ee-verifier`), sharing its socket with the OpenResty workers (`nobody`) through the group `e2ee-socket`; OpenResty and the verifier run with `no_new_privs`. The proxy writes only to `/run`, `/tmp` and `/data`, so the image runs with a read-only root filesystem (`--read-only --tmpfs /run --tmpfs /tmp`).

### Added

- Plain HTTP listener on port 8000 (the default) and `TLS_LOCAL_CA=true` for a per-install CA (port 8443); `PROXY_PORT`, `PROXY_LISTEN_ADDRESS`, `E2EE_DATA_DIR`.
- Host allowlist (`localhost`, `127.0.0.1`, `[::1]`, `PROXY_HOSTNAMES`); CORS off unless `CORS_ALLOW_ORIGINS` is set.
- Upstream settings: `CHUTES_API_BASE`, `CHUTES_MODELS_BASE`, `CHUTES_EVIDENCE_BASE`.
- Verifier settings: `E2EE_VERIFIER_SOCKET`, `E2EE_MEASUREMENTS`, `E2EE_GPU_ATTESTATION`, `E2EE_REQUIRE_WORKLOAD_BINDING`, and the escape `E2EE_ALLOW_UNVERIFIED_KEYS`.
- `E2EE_STREAM_MODE=buffered`: the instance answers in one sealed piece and the proxy makes the stream from it.
- Instance affinity: requests for a model stay on the instance they used last (prefix cache), and move after a capacity `429`, `404`, `410`, `5xx`, or a key or answer that does not work.
- Sealed error details from the instance are opened and returned.
- `E2EE_PINS`: your own model → chute (→ image digests) map; only the pinned models are served and the API's model list is not used. With image digests, an instance is used only when the verifier's answer names one of them as the image its quote binds. `E2EE_PIN_IMAGE_DIGESTS=true`: the verifier checks the attested image against the digests the API lists.
- `/health` reports the proxy's version and its posture (verify, unverified or refuse; the verifier's version and settings, the measurement source and file sha256, the pin file), and E2E answers carry `X-E2EE-Key: attested` or `unverified`. The image has an `org.opencontainers.image.version` label.
- A refusal because this machine's clock is behind NVIDIA's attestation service says so. The log names the GPUs each pass covers (`GPUs attested 1 of 8`).
- The verifier reads NVIDIA's GPU reports in both layouts, also the one that newer NVIDIA drivers write, and accepts an instance with a single H100 or H200 GPU.
- `.github/workflows/release.yml` publishes `parachutes/e2ee-proxy:<version>` (and `:latest` for the highest version) from a tag `v<version>` on a commit of `main`, after CI passes on the tagged commit and two builds of the image are identical; README "Releasing (maintainers)" lists the setup it needs.
- `E2EE_RUN_DIR` (default `/run/e2ee-proxy`) for the generated configuration, the pid file and temporary files.
- A public cryptographic core (`native/libe2ee.c`: vendored mlkem-native for ML-KEM-768, OpenSSL for HKDF, ChaCha20-Poly1305 with additional data and SHA-256), built from this repository; known-answer and interop tests; CI that runs every test suite and builds the image twice to compare it.

### Changed

- Your own certificate (`TLS_CERT`, `TLS_KEY`, optional `TLS_CA` appended to the chain) is served on port 8443, and the key is read once by the master process at start (a key only root can read works).
- The image is based on OpenResty 1.31.9.1 (Ubuntu 24.04, OpenSSL 3.5), pinned by digest, and bundles the attestation verifier, chutes-attest 0.13.0 (its released wheel, pinned by hash), with its own Python.
- A chute UUID given as the model goes through the model list and the confidential-compute check like a name.
- Streams send usage as the client asked: per-chunk usage only with `stream_options.include_usage` and `continuous_usage_stats`, the final usage chunk only with `include_usage`.
- `/v1/messages` errors have the Messages API's shape.

### Fixed

- **`/v1/messages` and `/v1/responses` translation.** Each streamed content block or output item gets its own index, so parallel tool calls are separate blocks. Tool arguments are the instance's JSON text, unchanged; a tool call cut off, or with arguments that are not exactly a JSON object, is an error (`502`, or an `error` event), never an empty or rewritten input. `max_tokens` is kept with tool calls, `content_filter` is `refusal` / `incomplete`, and `/v1/responses` ends a cut answer with `response.incomplete`. A stream with no finish reason, an unknown or `abort` finish reason, or an instance error ends with an `error` event. `tool_choice` `none`, `any` and `disable_parallel_tool_use`, short-form Responses input items, image parts (also in `/v1/messages` tool results), `text.format` and `reasoning.effort` are mapped; what cannot be mapped (including `previous_response_id`) is a `400`. JSON `null` values are treated as absent, and the translators run in linear time.

### Deprecated

- `TLS_SELF_SIGNED=true` selects `TLS_LOCAL_CA=true`; `TLS_DOMAIN` is added to `PROXY_HOSTNAMES`.
- `ALLOW_NON_CONFIDENTIAL=true` serves the models that are not listed as confidential, and chute UUIDs the model list does not name, with unverified keys.

### Removed

- The embedded TLS mode and the port-80 redirect.

### Migration

- **Base URL:** `https://e2ee-local-proxy.chutes.dev:8443/v1` becomes `http://127.0.0.1:8000/v1` (Anthropic SDK and Claude Code: `http://127.0.0.1:8000`). Publish the port on the loopback interface only: `docker run -p 127.0.0.1:8000:8000 ...`; the proxy listens on 8000 or 8443, not 443.
- **HTTPS:** use your own certificate (`TLS_CERT`, `TLS_KEY`) or the local CA (`TLS_LOCAL_CA=true` with a `/data` volume; trust `/data/tls/ca.pem`). The local CA's certificate carries DNS names only: connect to `https://localhost:8443`, not `https://127.0.0.1:...`.
- **Refusals:** requests to models whose instances cannot be verified are answered `503` (`model_attestation_failed` or `model_attestation_unavailable`). Models that are not confidential are refused unless `ALLOW_NON_CONFIDENTIAL=true`, which serves them, and chute UUIDs the model list does not name, with unverified keys.
- **Outbound access:** the verifier needs HTTPS to the evidence origin (`api.chutes.ai`), Intel's PCS (`api.trustedservices.intel.com`, `certificates.trustedservices.intel.com`) and NVIDIA's attestation service (`nras.attestation.nvidia.com`).
- **Streams:** usage appears only as requested; a stream that ends before every choice has its `finish_reason` ends with an error event instead of `[DONE]`.
- **Other names:** in one Compose stack, add the proxy's service name to `PROXY_HOSTNAMES`. Browser applications need `CORS_ALLOW_ORIGINS`.
- **What a pass rests on:** the measurement list and the model → chute map come from the API by default, and only VM images from 1.6.0 name their chute in the quote. Pin them with `E2EE_MEASUREMENTS=/path`, `E2EE_PINS` and `E2EE_REQUIRE_WORKLOAD_BINDING=true` (README "Choosing what a pass rests on").
- **Files:** a measurements file must be readable by the `e2ee-verifier` user.
