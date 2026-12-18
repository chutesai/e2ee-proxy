#!/bin/bash
#
# Build the e2ee-proxy Docker image.
#
# Usage:
#   ./build.sh --crypto /path/to/crypto [--tag e2ee-proxy]
#
# --crypto names the directory with the ML-KEM-768, HKDF and ChaCha20-Poly1305
# sources (secure_crypto.{c,h} and mlkem/) the native library is built from.
# The image carries no certificate or key.
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --crypto)     CRYPTO_DIR="$2"; shift 2 ;;
        --tag)        TAG="$2"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 1 ;;
    esac
done

: "${CRYPTO_DIR:?pass --crypto /path/to/crypto}"
: "${TAG:=e2ee-proxy}"

if [ ! -f "$CRYPTO_DIR/secure_crypto.c" ] || [ ! -d "$CRYPTO_DIR/mlkem" ]; then
    echo "ERROR: crypto dir not valid: $CRYPTO_DIR" >&2
    exit 1
fi

BUILD_CTX=$(mktemp -d)
trap 'rm -rf "$BUILD_CTX"' EXIT

cp -r "$SCRIPT_DIR/native" "$BUILD_CTX/native"
cp -r "$SCRIPT_DIR/lua" "$BUILD_CTX/lua"
cp -r "$SCRIPT_DIR/conf" "$BUILD_CTX/conf"
cp "$SCRIPT_DIR/entrypoint.sh" "$BUILD_CTX/entrypoint.sh"
cp "$SCRIPT_DIR/Dockerfile" "$BUILD_CTX/Dockerfile"
cp -r "$CRYPTO_DIR" "$BUILD_CTX/crypto"

docker build -t "$TAG" "$BUILD_CTX"

echo ""
echo "Run with:"
echo "  docker run --rm -p 127.0.0.1:8000:8000 $TAG"
echo "  then use http://127.0.0.1:8000/v1 as the base URL"
