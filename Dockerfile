# syntax=docker/dockerfile:1
# =============================================================================
# e2ee-proxy image, built from this repository alone:
#
#   docker build -t e2ee-proxy .
#
# The native library (native/) is compiled from source against the OpenSSL
# that OpenResty bundles, and its known-answer tests run during the build.
# lua-resty-http is vendored (third_party/); the build needs no download
# besides the base image.
# The image carries no certificate or private key. By default the proxy
# listens with plain HTTP on port 8000; publish it on the host's loopback
# only (docker run -p 127.0.0.1:8000:8000 ...). See README "Listener and TLS".
# =============================================================================

# OpenResty 1.31.9.1 on Ubuntu 24.04, with OpenSSL 3.5 (multi-arch index digest).
ARG OPENRESTY_IMAGE=openresty/openresty:1.31.9.1-2-noble@sha256:50ac0e82855819fa3ee1260e036da8e6413a5c4b7e542fa211cbf3737d743102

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

# ---------------------------------------------------------------------------
# Runtime: the base image plus copied files only
# ---------------------------------------------------------------------------
FROM ${OPENRESTY_IMAGE}

LABEL org.opencontainers.image.title="e2ee-proxy" \
      org.opencontainers.image.source="https://github.com/chutesai/e2ee-proxy" \
      org.opencontainers.image.licenses="MIT AND (Apache-2.0 OR ISC OR MIT) AND BSD-2-Clause"

COPY --from=build /build/native/libe2ee.so /usr/local/openresty/lib/libe2ee.so
COPY third_party/lua-resty-http/lib/resty/ /usr/local/openresty/site/lualib/resty/
COPY third_party/lua-resty-http/LICENSE /usr/share/doc/e2ee-proxy/LICENSE.lua-resty-http
COPY native/third_party/mlkem-native/LICENSE /usr/share/doc/e2ee-proxy/LICENSE.mlkem-native
COPY LICENSE /usr/share/doc/e2ee-proxy/LICENSE
COPY lua/ /usr/local/openresty/lua/
COPY conf/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY --chmod=0755 entrypoint.sh /entrypoint.sh

# 8000: plain HTTP (default). 8443: TLS_CERT or TLS_LOCAL_CA.
EXPOSE 8000 8443

CMD ["/entrypoint.sh"]
