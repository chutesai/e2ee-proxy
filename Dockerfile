# =============================================================================
# E2EE Local Proxy - Multi-stage Docker Build
#
# Use build.sh, which prepares the build context with the crypto sources:
#   ./build.sh --crypto /path/to/crypto
#
# The image carries no certificate or private key. By default the proxy
# listens with plain HTTP on port 8000; publish it on the host's loopback
# only (docker run -p 127.0.0.1:8000:8000 ...). See README "Listener and TLS".
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Build the native library
# ---------------------------------------------------------------------------
FROM --platform=linux/amd64 ubuntu:22.04 AS native-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential libssl-dev zlib1g-dev binutils \
    && rm -rf /var/lib/apt/lists/*

COPY crypto/ /build/crypto/
COPY native/ /build/native/

RUN CRYPTO_DIR=/build/crypto OUT_DIR=/out bash /build/native/build.sh

# ---------------------------------------------------------------------------
# Stage 2: Runtime
# ---------------------------------------------------------------------------
FROM --platform=linux/amd64 openresty/openresty:1.25.3.2-0-jammy

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*
RUN opm get ledgetech/lua-resty-http

COPY --from=native-builder /out/libe2ee_proxy.so /usr/local/openresty/lib/libe2ee_proxy.so
COPY lua/ /usr/local/openresty/lua/
COPY conf/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && ldd /usr/local/openresty/lib/libe2ee_proxy.so

# 8000: plain HTTP (default). 8443: TLS_CERT or TLS_LOCAL_CA.
EXPOSE 8000 8443

CMD ["/entrypoint.sh"]
