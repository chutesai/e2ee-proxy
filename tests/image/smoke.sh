#!/bin/bash
#
# Smoke test of a built image (no Chutes API calls):
#   bash tests/image/smoke.sh <image>
#
# Default mode, with a read-only root filesystem: plain HTTP, /health with the
# posture, the Host allowlist, the bundled verifier running as e2ee-verifier on
# its socket (0750 directory, group e2ee-socket) and answering /v1/health, the
# OpenResty workers running as nobody in the group e2ee-socket, no_new_privs on
# both. Local-CA mode: HTTPS for localhost with the CA it creates.
set -euo pipefail
IMAGE=${1:?usage: smoke.sh <image>}
PORT=${SMOKE_PORT:-18000}
TLS_PORT=${SMOKE_TLS_PORT:-18443}

cid=$(docker run -d --read-only --tmpfs /run --tmpfs /tmp -p "127.0.0.1:$PORT:8000" "$IMAGE")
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
health=$(curl -fsS -H "Host: localhost" "http://127.0.0.1:$PORT/health")
jq -e '.status == "ok" and (.version | test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))
       and .posture == "verify" and .verifier.kind == "bundled"
       and .verifier.reachable == true and (.verifier.chutes_attest | type) == "string"
       and .verifier.measurements == "live" and .pins == null' <<< "$health" > /dev/null \
    || { echo "FAIL: /health: $health"; exit 1; }
echo "ok   health and posture over plain HTTP, read-only root filesystem"

status=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: other.example" "http://127.0.0.1:$PORT/health")
[ "$status" = 403 ]
echo "ok   a foreign Host is refused"

docker exec "$cid" test -S /run/e2ee-verifier/verifier.sock
[ "$(docker exec "$cid" stat -c '%U:%G %a' /run/e2ee-verifier)" = "e2ee-verifier:e2ee-socket 750" ]
[ "$(docker exec "$cid" stat -c '%U:%G %a' /run/e2ee-verifier/verifier.sock)" \
    = "e2ee-verifier:e2ee-socket 660" ]
grep -q '"chutes.e2e-verifier.v1"' <<< "$(docker exec "$cid" curl -fsS \
    --unix-socket /run/e2ee-verifier/verifier.sock http://localhost/v1/health)"
echo "ok   the verifier answers on its socket"

owners=$(docker exec "$cid" sh -c '
    for status in /proc/[0-9]*/status; do
        name=$(sed -n "s/^Name:[[:space:]]*//p" "$status")
        uid=$(sed -n "s/^Uid:[[:space:]]*\([0-9]*\).*/\1/p" "$status")
        gid=$(sed -n "s/^Gid:[[:space:]]*\([0-9]*\).*/\1/p" "$status")
        nnp=$(sed -n "s/^NoNewPrivs:[[:space:]]*//p" "$status")
        cmd=$(tr "\0" " " < "${status%/status}/cmdline")
        echo "$uid $gid $nnp $name $cmd"
    done' 2>/dev/null)
workers=$(grep -E "nginx: worker process" <<< "$owners")
master=$(grep -E "nginx: master process" <<< "$owners")
verifiers=$(grep -E "e2e-verifier" <<< "$owners")
[ -n "$workers" ] && [ -n "$master" ] && [ -n "$verifiers" ]
if grep -qv "^65534 10001 1 " <<< "$workers" || grep -qv "^10001 10001 1 " <<< "$verifiers" \
        || grep -qv "^0 0 1 " <<< "$master"; then
    echo "FAIL: users, groups or no_new_privs (uid gid NoNewPrivs name):"
    echo "$owners"
    exit 1
fi
echo "ok   workers run as nobody, the verifier as e2ee-verifier, all with no_new_privs"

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
