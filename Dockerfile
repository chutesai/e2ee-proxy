# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# =============================================================================
# e2ee-proxy image, built from this repository and pinned downloads:
#
#   docker build -t e2ee-proxy .
#
# The native library (native/) is compiled from source against the OpenSSL
# that OpenResty bundles, and its known-answer tests run during the build.
# lua-resty-http is vendored (third_party/). The attestation verifier
# (chutes-attest) is installed with its own Python (uv, which checks the
# Python download's hash) from verifier/requirements.txt: released wheels only,
# every one pinned by hash, none built; it runs beside OpenResty (entrypoint.sh). The bundled Python packages' license texts are in
# their dist-info directories under /opt/chutes-attest.
# The image carries no certificate or private key. By default the proxy
# listens with plain HTTP on port 8000; publish it on the host's loopback
# only (docker run -p 127.0.0.1:8000:8000 ...). See README "Listener and TLS".
# It writes only under /run, /tmp and /data, so it runs with a read-only root
# filesystem (docker run --read-only --tmpfs /run --tmpfs /tmp ...); the
# OpenResty workers run as nobody and the verifier as e2ee-verifier (README
# "Processes").
# =============================================================================

# OpenResty 1.31.9.1 on Ubuntu 24.04, with OpenSSL 3.5 (multi-arch index digest).
ARG OPENRESTY_IMAGE=openresty/openresty:1.31.9.1-2-noble@sha256:50ac0e82855819fa3ee1260e036da8e6413a5c4b7e542fa211cbf3737d743102
# uv 0.13.15 (multi-arch index digest), to install the verifier's Python and packages.
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027
ARG VERIFIER_PYTHON=3.12.16

FROM ${UV_IMAGE} AS uv

# ---------------------------------------------------------------------------
# Build: libe2ee.so; its C tests, and the shipped library under the Lua module
# ---------------------------------------------------------------------------
FROM ${OPENRESTY_IMAGE} AS build

WORKDIR /build
COPY native/ native/
RUN make -C native OPENSSL_PREFIX=/usr/local/openresty/openssl3 libe2ee.so test \
    && strip --strip-unneeded native/libe2ee.so
COPY lua/ lua/
COPY tests/crypto/v1_lua.lua tests/crypto/vectors.json tests/crypto/
RUN E2EE_NATIVE_LIB=/build/native/libe2ee.so \
    resty -I lua tests/crypto/v1_lua.lua vectors tests/crypto/vectors.json
# The verifier's own user and the group that shares its socket with the
# OpenResty workers (fixed ids, written as text: reproducible), and the link
# that puts the generated configuration under /run (read-only root filesystem).
RUN mkdir -p /build/image/etc /build/image/conf \
    && { cat /etc/passwd; \
         echo "e2ee-verifier:x:10001:10001:e2ee-proxy attestation verifier:/nonexistent:/usr/sbin/nologin"; \
       } > /build/image/etc/passwd \
    && { cat /etc/group; echo "e2ee-socket:x:10001:"; } > /build/image/etc/group \
    && ln -s /run/e2ee-proxy/generated /build/image/conf/generated

# ---------------------------------------------------------------------------
# The attestation verifier: chutes-attest (verifier/requirements.txt, every
# package pinned by hash) in its own Python under /opt
# ---------------------------------------------------------------------------
FROM ${OPENRESTY_IMAGE} AS verifier

ARG VERIFIER_PYTHON
COPY --from=uv /uv /usr/local/bin/uv
# No bytecode files: they would carry the build's timestamps (reproducibility).
ENV UV_PYTHON_INSTALL_DIR=/opt/python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_NO_CACHE=1 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=0 \
    PYTHONDONTWRITEBYTECODE=1
COPY verifier/requirements.txt /build/verifier/
RUN uv python install "${VERIFIER_PYTHON}" \
    && uv venv --python "${VERIFIER_PYTHON}" /opt/chutes-attest \
    && uv pip install --python /opt/chutes-attest/bin/python --require-hashes --no-deps \
        --no-build -r /build/verifier/requirements.txt \
    && /opt/chutes-attest/bin/chutes-attest e2e-verifier --help > /dev/null \
    && rm -f /opt/python/.lock

# ---------------------------------------------------------------------------
# Runtime: the base image plus copied files only
# ---------------------------------------------------------------------------
FROM ${OPENRESTY_IMAGE}

# The proxy's version: the image label, and "version" on /health.
ARG VERSION=0.1.0
ENV E2EE_PROXY_VERSION=${VERSION}
LABEL org.opencontainers.image.title="e2ee-proxy" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/chutesai/e2ee-proxy" \
      org.opencontainers.image.licenses="MIT AND (Apache-2.0 OR ISC OR MIT) AND BSD-2-Clause AND LicenseRef-PolyForm-Shield-1.0.0" \
      org.opencontainers.image.description="E2EE local proxy for the Chutes API; bundles chutes-attest (PolyForm Shield 1.0.0) as its attestation verifier"

COPY --from=verifier /opt/python /opt/python
COPY --from=verifier /opt/chutes-attest /opt/chutes-attest
COPY --from=build /build/native/libe2ee.so /usr/local/openresty/lib/libe2ee.so
# File modes are set here, not taken from the checkout (reproducible builds).
COPY --chmod=u=rwX,go=rX third_party/lua-resty-http/lib/resty/ /usr/local/openresty/site/lualib/resty/
COPY --chmod=0644 third_party/lua-resty-http/LICENSE /usr/share/doc/e2ee-proxy/LICENSE.lua-resty-http
COPY --chmod=0644 native/third_party/mlkem-native/LICENSE /usr/share/doc/e2ee-proxy/LICENSE.mlkem-native
COPY --chmod=0644 LICENSE /usr/share/doc/e2ee-proxy/LICENSE
COPY --chmod=u=rwX,go=rX lua/ /usr/local/openresty/lua/
COPY --chmod=0644 conf/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY --from=build /build/image/conf/ /usr/local/openresty/nginx/conf/
COPY --from=build --chmod=0644 /build/image/etc/passwd /build/image/etc/group /etc/
COPY --chmod=0755 entrypoint.sh /entrypoint.sh

# 8000: plain HTTP (default). 8443: TLS_CERT or TLS_LOCAL_CA.
EXPOSE 8000 8443

CMD ["/entrypoint.sh"]
