#!/bin/bash
#
# Smoke test of a built image (no Chutes API calls):
#   bash tests/image/smoke.sh <image>
#
# Default mode: plain HTTP, the Host allowlist, the bundled verifier running as
# nobody on its socket (0750 directory) and answering /v1/health, the OpenResty
# workers running as nobody. Local-CA mode: HTTPS for localhost with the CA it
# creates.
set -euo pipefail
IMAGE=${1:?usage: smoke.sh <image>}
PORT=${SMOKE_PORT:-18000}
TLS_PORT=${SMOKE_TLS_PORT:-18443}

cid=$(docker run -d -p "127.0.0.1:$PORT:8000" "$IMAGE")
tls_cid=""
cleanup() {
    docker logs "$cid" 2>&1 | tail -40 || true
    if [ -n "$tls_cid" ]; then
        docker logs "$tls_cid" 2>&1 | tail -40 || true
    fi
    docker rm -f "$cid" ${tls_cid:+"$tls_cid"} > /dev/null 2>&1 || true
    rm -f smoke-ca.pem
}
trap cleanup EXIT

for _ in $(seq 60); do
    curl -fsS -H "Host: localhost" "http://127.0.0.1:$PORT/health" > /dev/null 2>&1 && break
    sleep 1
done
grep -q '"ok"' <<< "$(curl -fsS -H "Host: localhost" "http://127.0.0.1:$PORT/health")"
echo "ok   health over plain HTTP"

status=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: attacker.example" "http://127.0.0.1:$PORT/health")
[ "$status" = 403 ]
echo "ok   a foreign Host is refused"

docker exec "$cid" test -S /run/e2ee-verifier/verifier.sock
[ "$(docker exec "$cid" stat -c '%U:%G %a' /run/e2ee-verifier)" = "nobody:nogroup 750" ]
grep -q '"chutes.e2e-verifier.v1"' <<< "$(docker exec "$cid" curl -fsS \
    --unix-socket /run/e2ee-verifier/verifier.sock http://localhost/v1/health)"
echo "ok   the verifier answers on its socket"

owners=$(docker exec "$cid" sh -c '
    for status in /proc/[0-9]*/status; do
        name=$(sed -n "s/^Name:[[:space:]]*//p" "$status")
        uid=$(sed -n "s/^Uid:[[:space:]]*\([0-9]*\).*/\1/p" "$status")
        cmd=$(tr "\0" " " < "${status%/status}/cmdline")
        echo "$uid $name $cmd"
    done' 2>/dev/null)
workers=$(grep -E "nginx: worker process" <<< "$owners")
verifiers=$(grep -E "e2e-verifier" <<< "$owners")
[ -n "$workers" ] && [ -n "$verifiers" ]
if grep -qv "^65534 " <<< "$workers"$'\n'"$verifiers"; then
    echo "FAIL: a worker or the verifier does not run as nobody"
    echo "$owners"
    exit 1
fi
echo "ok   workers and the verifier run as nobody"

status=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: localhost" \
    -H "Origin: http://localhost:3000" -X OPTIONS "http://127.0.0.1:$PORT/v1/chat/completions")
[ "$status" = 403 ]
echo "ok   CORS is off"

tls_cid=$(docker run -d -e TLS_LOCAL_CA=true -p "127.0.0.1:$TLS_PORT:8443" "$IMAGE")
for _ in $(seq 60); do
    docker cp "$tls_cid:/data/tls/ca.pem" smoke-ca.pem > /dev/null 2>&1 && break
    sleep 1
done
for _ in $(seq 30); do
    curl -fsS --cacert smoke-ca.pem --resolve "localhost:$TLS_PORT:127.0.0.1" \
        "https://localhost:$TLS_PORT/health" > /dev/null 2>&1 && break
    sleep 1
done
grep -q '"ok"' <<< "$(curl -fsS --cacert smoke-ca.pem --resolve "localhost:$TLS_PORT:127.0.0.1" \
    "https://localhost:$TLS_PORT/health")"
echo "ok   local CA mode serves HTTPS for localhost"
echo "smoke test passed"
