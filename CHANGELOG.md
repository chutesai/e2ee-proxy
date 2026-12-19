# Changelog

## Unreleased (0.1.0)

### Security

- **The embedded certificate mode is withdrawn.** Earlier images served a certificate for `e2ee-local-proxy.chutes.dev` whose private key was shipped inside the public image, and a private key distributed that way is not secret. The embedded certificate and key, and the build that embedded them, are removed; the image carries no certificate or key. The embedded certificate has expired, but a later certificate for the same name and the same key (serial `B0C2BE15DBC5601D`) stays valid until it is revoked. Stop using `e2ee-local-proxy.chutes.dev`, and never turn off certificate verification in a client as a workaround: use `http://127.0.0.1:8000`, or HTTPS with your own certificate or the local CA. The published images `parachutes/e2ee-proxy:latest` and `:0.0.1` still contain that mode: do not run them.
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
- `E2EE_PINS`: your own model → chute (→ image digests) map; only the pinned models are served and the API's model list is not used. Image digests need a verifier that reports the attested image; the bundled chutes-attest does not yet, so chutes pinned with digests are refused until it does. `E2EE_PIN_IMAGE_DIGESTS=true`: the verifier checks the attested image against the digests the API lists.
- `/health` reports the posture (verify, unverified or refuse; the verifier's version and settings, the measurement source and file sha256, the pin file), and E2E answers carry `X-E2EE-Key: attested` or `unverified`.
- `E2EE_RUN_DIR` (default `/run/e2ee-proxy`) for the generated configuration, the pid file and temporary files.
- A public cryptographic core (`native/libe2ee.c`: vendored mlkem-native for ML-KEM-768, OpenSSL for HKDF, ChaCha20-Poly1305 with additional data and SHA-256), built from this repository; known-answer and interop tests; CI that runs every test suite and builds the image twice to compare it.

### Changed

- Your own certificate (`TLS_CERT`, `TLS_KEY`, optional `TLS_CA` appended to the chain) is served on port 8443, and the key is read once by the master process at start (a key only root can read works).
- The image is based on OpenResty 1.31.9.1 (Ubuntu 24.04, OpenSSL 3.5), pinned by digest, and bundles the attestation verifier with its own Python.
- A chute UUID given as the model goes through the model list and the confidential-compute check like a name.
- Streams send usage as the client asked: per-chunk usage only with `stream_options.include_usage` and `continuous_usage_stats`, the final usage chunk only with `include_usage`.
- `/v1/messages` errors have the Messages API's shape.

### Fixed

- **`/v1/messages` and `/v1/responses` translation.** Each streamed content block or output item gets its own index (parallel tool calls no longer share one). Tool arguments are the instance's JSON text, unchanged; a tool call cut off, or with arguments that are not exactly a JSON object, is an error (`502`, or an `error` event), never an empty or rewritten input. `max_tokens` is kept with tool calls, `content_filter` is `refusal` / `incomplete`, and `/v1/responses` ends a cut answer with `response.incomplete`. A stream with no finish reason, an unknown or `abort` finish reason, or an instance error ends with an `error` event. `tool_choice` `none`, `any` and `disable_parallel_tool_use`, short-form Responses input items, image parts (also in `/v1/messages` tool results), `text.format` and `reasoning.effort` are mapped; what cannot be mapped (including `previous_response_id`) is a `400`. JSON `null` values no longer raise errors, and the translators run in linear time.

### Deprecated

- `TLS_SELF_SIGNED=true` selects `TLS_LOCAL_CA=true`; `TLS_DOMAIN` is added to `PROXY_HOSTNAMES`. Both will be removed.
- `ALLOW_NON_CONFIDENTIAL=true` now means unverified keys for models that are not listed as confidential only. It will be removed.

### Removed

- The embedded TLS mode and the port-80 redirect.

### Migration

- **Base URL:** `https://e2ee-local-proxy.chutes.dev:8443/v1` becomes `http://127.0.0.1:8000/v1` (Anthropic SDK and Claude Code: `http://127.0.0.1:8000`). Publish the port on the loopback interface only: `docker run -p 127.0.0.1:8000:8000 ...`. Old `-p 8443:443` mappings reach nothing.
- **HTTPS:** use your own certificate (`TLS_CERT`, `TLS_KEY`) or the local CA (`TLS_LOCAL_CA=true` with a `/data` volume; trust `/data/tls/ca.pem`). The local CA's certificate carries DNS names only: connect to `https://localhost:8443`, not `https://127.0.0.1:...`.
- **Refusals:** requests to models whose instances cannot be verified are answered `503` (`model_attestation_failed` or `model_attestation_unavailable`). Models that are not confidential are refused, as before, unless `ALLOW_NON_CONFIDENTIAL=true`, which now also means unverified keys for them.
- **Outbound access:** the verifier needs HTTPS to the evidence origin (`api.chutes.ai`), Intel's PCS (`api.trustedservices.intel.com`, `certificates.trustedservices.intel.com`) and NVIDIA's attestation service (`nras.attestation.nvidia.com`).
- **Streams:** usage appears only as requested; a stream that ends before every choice has its `finish_reason` ends with an error event instead of `[DONE]`.
- **Other names:** in one Compose stack, add the proxy's service name to `PROXY_HOSTNAMES`. Browser applications need `CORS_ALLOW_ORIGINS`.
- **What a pass proves:** the measurement list (by default) and the model → chute map are served by the API; a pass for a VM image before 1.6.0 does not identify the chute. Pin what you rely on with `E2EE_MEASUREMENTS=/path`, `E2EE_PINS` and `E2EE_REQUIRE_WORKLOAD_BINDING=true` (README "What a pass proves").
- **Files:** a measurements file must be readable by the `e2ee-verifier` user.
