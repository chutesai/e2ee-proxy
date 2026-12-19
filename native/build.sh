#!/bin/bash
#
# Build the e2ee proxy shared library with a plain compiler: no obfuscation
# pass, no packer and no certificate material.
#
# Expected environment:
#   CRYPTO_DIR   - directory with secure_crypto.{c,h} and mlkem/ (ML-KEM-768)
#   OUT_DIR      - output directory (default: /out)
#   CC           - C compiler (default: cc)
#

set -euo pipefail

: "${CRYPTO_DIR:?CRYPTO_DIR not set}"
: "${OUT_DIR:=/out}"
: "${CC:=cc}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OBJ_DIR="$(mktemp -d)"
trap 'rm -rf "$OBJ_DIR"' EXIT
MLKEM_DIR="${CRYPTO_DIR}/mlkem"
CFLAGS="-O2 -fPIC -Wall -Wno-unused-parameter -Wno-unused-function"

mkdir -p "$OUT_DIR"

$CC $CFLAGS -I"$CRYPTO_DIR" -c -o "$OBJ_DIR/secure_crypto.o" "$CRYPTO_DIR/secure_crypto.c"

for f in kem indcpa poly polyvec ntt cbd reduce verify fips202 symmetric-shake randombytes; do
    $CC $CFLAGS -DKYBER_K=3 -I"$MLKEM_DIR" -c -o "$OBJ_DIR/mlkem_${f}.o" "$MLKEM_DIR/${f}.c"
done

$CC $CFLAGS -DKYBER_K=3 -I"$SCRIPT_DIR" -I"$CRYPTO_DIR" -I"$MLKEM_DIR" \
    -c -o "$OBJ_DIR/e2ee_proxy_api.o" "$SCRIPT_DIR/e2ee_proxy_api.c"

$CC -shared -Wl,--version-script="$SCRIPT_DIR/exports.map" \
    -o "$OUT_DIR/libe2ee_proxy.so" \
    "$OBJ_DIR/e2ee_proxy_api.o" "$OBJ_DIR/secure_crypto.o" "$OBJ_DIR"/mlkem_*.o \
    -lz -lpthread

strip --strip-unneeded "$OUT_DIR/libe2ee_proxy.so"
ls -la "$OUT_DIR/libe2ee_proxy.so"
