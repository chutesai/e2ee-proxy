#!/bin/bash
#
# Build the e2ee-proxy Docker image from this repository.
#
# Usage:
#   ./build.sh [--tag e2ee-proxy]
#
# Equivalent to: docker build -t e2ee-proxy .
#

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TAG=e2ee-proxy

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        *) echo "Unknown arg: $1" >&2; exit 1 ;;
    esac
done

docker build -t "$TAG" "$SCRIPT_DIR"

echo ""
echo "Run with:"
echo "  docker run --rm -p 127.0.0.1:8000:8000 $TAG"
echo "  then use http://127.0.0.1:8000/v1 as the base URL"
