#!/bin/bash
#
# e2ee-proxy entrypoint: picks the listener, writes the generated nginx
# fragments and starts OpenResty in the foreground.
#
# Listener modes (first match wins):
#   1. TLS_CERT + TLS_KEY   HTTPS on PROXY_PORT (default 8443) with your own
#                           certificate; TLS_CA (optional) is appended to the
#                           chain.
#   2. TLS_LOCAL_CA=true    HTTPS on PROXY_PORT (default 8443) with a leaf from
#                           a CA created for this installation in
#                           $E2EE_DATA_DIR/tls (default /data/tls).
#   3. (default)            plain HTTP on PROXY_PORT (default 8000).
#
# The container listens on PROXY_LISTEN_ADDRESS (default 0.0.0.0) inside its
# own network namespace; publish the port on the host's loopback only
# (docker run -p 127.0.0.1:8000:8000 ...).
#
# Certificate and key files are read once by the master process at start
# (static ssl_certificate directives), never by the workers.
#
# Everything written at run time goes under E2EE_RUN_DIR (default
# /run/e2ee-proxy: the generated configuration, the pid file and OpenResty's
# temporary files; in the image conf/generated links there), the verifier's
# socket under E2EE_VERIFIER_DIR (/run/e2ee-verifier) and the local CA under
# E2EE_DATA_DIR (/data), so the root filesystem can be read-only.
#
# Processes, when started as root (the image): OpenResty's master stays root
# (it reads the TLS key), its workers run as nobody in the group e2ee-socket,
# and the attestation verifier runs as its own user e2ee-verifier (group
# e2ee-socket, which shares the socket with the workers). Both run with
# no_new_privs.
#
# For running outside the image: OPENRESTY_BIN and NGINX_PREFIX point at
# another OpenResty installation.
#
set -euo pipefail

# Set below and reported on /health: never taken from the environment.
unset E2EE_VERIFIER_KIND E2EE_MEASUREMENTS_SHA256

OPENRESTY_BIN=${OPENRESTY_BIN:-/usr/local/openresty/bin/openresty}
NGINX_PREFIX=${NGINX_PREFIX:-/usr/local/openresty/nginx}
GEN_DIR="$NGINX_PREFIX/conf/generated"
RUN_DIR=${E2EE_RUN_DIR:-/run/e2ee-proxy}
DATA_DIR=${E2EE_DATA_DIR:-/data}
LISTEN_ADDRESS=${PROXY_LISTEN_ADDRESS:-0.0.0.0}

log() { echo "e2ee-proxy: $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

openssl_bin() {
    if [ -x /usr/local/openresty/openssl3/bin/openssl ]; then
        echo /usr/local/openresty/openssl3/bin/openssl
    else
        command -v openssl || die "openssl is needed for TLS_LOCAL_CA"
    fi
}

# --- Names the proxy answers to (Host allowlist and local-CA SANs) ---------

NAMES=(localhost 127.0.0.1 ::1)
add_name() {
    local name
    name=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    name=${name#\[}
    name=${name%\]}
    [ -n "$name" ] || return 0
    [[ "$name" =~ ^[a-z0-9.:_-]+$ ]] || die "invalid name in PROXY_HOSTNAMES: '$1'"
    if [[ "$name" == *:* ]] && ! { [[ "$name" =~ ^[0-9a-f:.]+$ ]] \
            && { [[ "$name" == *::* ]] || [ "$(tr -cd ':' <<< "$name" | wc -c)" -eq 7 ]; }; }; then
        die "invalid name in PROXY_HOSTNAMES: '$1' (names carry no port)"
    fi
    local existing
    for existing in "${NAMES[@]}"; do
        [ "$existing" = "$name" ] && return 0
    done
    NAMES+=("$name")
}
IFS=', ' read -r -a hostnames <<< "${PROXY_HOSTNAMES:-}"
for name in "${hostnames[@]}"; do
    add_name "$name"
done
if [ -n "${TLS_DOMAIN:-}" ]; then
    log "TLS_DOMAIN is deprecated: add the name to PROXY_HOSTNAMES instead."
    add_name "$TLS_DOMAIN"
fi

is_ipv4() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
is_ipv6() { [[ "$1" == *:* ]]; }

[[ "$LISTEN_ADDRESS" =~ ^[0-9a-fA-F.:]+$ ]] || die "invalid PROXY_LISTEN_ADDRESS: '$LISTEN_ADDRESS'"
if is_ipv6 "$LISTEN_ADDRESS"; then
    LISTEN_ADDRESS="[$LISTEN_ADDRESS]"
fi
[[ "${PROXY_PORT:-8000}" =~ ^[0-9]{1,5}$ ]] || die "invalid PROXY_PORT: '${PROXY_PORT}'"

# --- Listener mode ------------------------------------------------------------

if [ "${TLS_SELF_SIGNED:-}" = "true" ]; then
    log "TLS_SELF_SIGNED is deprecated: it selects TLS_LOCAL_CA=true."
    TLS_LOCAL_CA=true
fi

case "${TLS_LOCAL_CA:-false}" in
    true|false) ;;
    *) die "TLS_LOCAL_CA must be true or false, not '${TLS_LOCAL_CA}'" ;;
esac

if [ -n "${TLS_CERT:-}" ] || [ -n "${TLS_KEY:-}" ]; then
    [ -n "${TLS_CERT:-}" ] && [ -n "${TLS_KEY:-}" ] || die "set both TLS_CERT and TLS_KEY"
    MODE=tls-cert
elif [ "${TLS_LOCAL_CA:-false}" = "true" ]; then
    MODE=tls-local-ca
else
    MODE=http
fi

# conf/generated may be a link into RUN_DIR (the image): create its target.
# RUN_DIR goes into the nginx configuration; it is checked here, where die
# stops the start (inside a command substitution it would not).
[[ "$RUN_DIR" != *[\"\;\$\\]* && "$RUN_DIR" != *$'\n'* ]] \
    || die "unsupported character in E2EE_RUN_DIR: $RUN_DIR"
mkdir -p "$RUN_DIR" "$(readlink -m "$GEN_DIR")"
umask 022

conf_path() {
    [[ "$1" != *[\"\;\$\\]* && "$1" != *$'\n'* ]] || die "unsupported character in path: $1"
    printf '"%s"' "$1"
}

write_tls_listen() {
    local chain key port=${PROXY_PORT:-8443}
    chain=$(conf_path "$1")
    key=$(conf_path "$2")
    cat > "$GEN_DIR/listen.conf" <<EOF
listen $LISTEN_ADDRESS:$port ssl;
ssl_certificate $chain;
ssl_certificate_key $key;
ssl_protocols TLSv1.2 TLSv1.3;
ssl_session_tickets off;
EOF
    log "listening on https://$LISTEN_ADDRESS:$port"
}

# Creates (once) a P-256 CA that may certify only the DNS names in NAMES (its
# name constraints permit those names and exclude every IP address), and
# issues (again when it expires within 30 days or the names change) a leaf for
# those DNS names. IP addresses are left out of the certificate: some clients
# refuse an IP address in a leaf under a CA with IP-address constraints.
local_ca() {
    local openssl tls_dir san constraints name
    local -a dns_names=()
    openssl=$(openssl_bin)
    tls_dir="$DATA_DIR/tls"
    if ! mountpoint -q "$DATA_DIR" 2>/dev/null; then
        log "WARNING: $DATA_DIR is not a mounted volume; the local CA changes when the container is recreated."
    fi
    (umask 077 && mkdir -p "$tls_dir")
    chmod 0700 "$tls_dir"

    for name in "${NAMES[@]}"; do
        if is_ipv4 "$name" || is_ipv6 "$name"; then
            continue
        fi
        dns_names+=("$name")
    done
    san=""
    constraints=""
    for name in "${dns_names[@]}"; do
        san+="DNS:$name,"
        constraints+="permitted;DNS:$name,"
    done
    san=${san%,}
    constraints+="excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::"

    local names_now
    names_now=$(printf '%s\n' "${dns_names[@]}" | sort -u)

    if [ ! -s "$tls_dir/ca.pem" ] || [ ! -s "$tls_dir/ca.key" ]; then
        log "creating a local CA in $tls_dir"
        rm -f "$tls_dir/ca.pem" "$tls_dir/ca.key" "$tls_dir/ca-names" \
              "$tls_dir/server.pem" "$tls_dir/server.key" "$tls_dir/server-names"
        cat > "$tls_dir/ca.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = e2ee-proxy local CA $("$openssl" rand -hex 4)
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
nameConstraints = critical, $constraints
EOF
        (umask 077 && "$openssl" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
            -out "$tls_dir/ca.key" 2>/dev/null)
        "$openssl" req -x509 -new -key "$tls_dir/ca.key" -sha256 -days 3650 \
            -config "$tls_dir/ca.cnf" -extensions v3_ca -out "$tls_dir/ca.pem"
        printf '%s\n' "$names_now" > "$tls_dir/ca-names"
        rm -f "$tls_dir/ca.cnf"
    fi

    # The CA's name constraints are fixed when it is created.
    local missing
    missing=$(comm -23 <(printf '%s\n' "$names_now") <(sort -u "$tls_dir/ca-names"))
    if [ -n "$missing" ]; then
        die "the local CA in $tls_dir does not cover: $(echo $missing). Remove $tls_dir to create a new CA (clients then need to trust the new one)."
    fi

    if [ ! -s "$tls_dir/server.pem" ] || [ ! -s "$tls_dir/server.key" ] \
        || ! "$openssl" x509 -in "$tls_dir/server.pem" -noout -checkend 2592000 >/dev/null \
        || ! "$openssl" verify -CAfile "$tls_dir/ca.pem" "$tls_dir/server.pem" >/dev/null 2>&1 \
        || [ "$("$openssl" x509 -in "$tls_dir/server.pem" -noout -pubkey 2>/dev/null)" \
             != "$("$openssl" pkey -in "$tls_dir/server.key" -pubout 2>/dev/null)" ] \
        || [ "$names_now" != "$(cat "$tls_dir/server-names" 2>/dev/null)" ]; then
        log "issuing the server certificate for: $(echo "${dns_names[@]}")"
        cat > "$tls_dir/server.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = ${dns_names[0]}
[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $san
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
        (umask 077 && "$openssl" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
            -out "$tls_dir/server.key.new" 2>/dev/null)
        "$openssl" req -new -key "$tls_dir/server.key.new" -config "$tls_dir/server.cnf" \
            -out "$tls_dir/server.csr"
        "$openssl" x509 -req -in "$tls_dir/server.csr" -CA "$tls_dir/ca.pem" \
            -CAkey "$tls_dir/ca.key" -set_serial "0x$("$openssl" rand -hex 16)" -days 365 \
            -sha256 -extfile "$tls_dir/server.cnf" -extensions v3_leaf \
            -out "$tls_dir/server.pem.new" 2>/dev/null
        mv "$tls_dir/server.key.new" "$tls_dir/server.key"
        mv "$tls_dir/server.pem.new" "$tls_dir/server.pem"
        printf '%s\n' "$names_now" > "$tls_dir/server-names"
        rm -f "$tls_dir/server.csr" "$tls_dir/server.cnf"
    fi
    chmod 0600 "$tls_dir/ca.key" "$tls_dir/server.key"
    chmod 0644 "$tls_dir/ca.pem" "$tls_dir/server.pem"

    cat "$tls_dir/server.pem" "$tls_dir/ca.pem" > "$GEN_DIR/tls-chain.pem"
    write_tls_listen "$GEN_DIR/tls-chain.pem" "$tls_dir/server.key"

    log "local CA certificate: $tls_dir/ca.pem (valid only for: $(echo "${dns_names[@]}"))"
    log "connect with a name, for example https://localhost:${PROXY_PORT:-8443}; IP addresses are not in the certificate"
    log "trust it in each client, for example:"
    log "  copy it out:  docker cp <container>:$tls_dir/ca.pem ./e2ee-proxy-ca.pem"
    log "  Node clients: NODE_EXTRA_CA_CERTS=./e2ee-proxy-ca.pem"
    log "  Python:       SSL_CERT_FILE=./e2ee-proxy-ca.pem (or REQUESTS_CA_BUNDLE)"
    log "  system store: macOS 'security add-trusted-cert', Debian/Ubuntu 'update-ca-certificates',"
    log "                Windows 'Import-Certificate -FilePath ./e2ee-proxy-ca.pem -CertStoreLocation Cert:\\LocalMachine\\Root'"
}

case "$MODE" in
    tls-cert)
        [ -r "$TLS_CERT" ] || die "TLS_CERT $TLS_CERT is not readable"
        [ -r "$TLS_KEY" ] || die "TLS_KEY $TLS_KEY is not readable"
        log "TLS mode: your certificate ($TLS_CERT)"
        chain="$TLS_CERT"
        if [ -n "${TLS_CA:-}" ]; then
            [ -r "$TLS_CA" ] || die "TLS_CA $TLS_CA is not readable"
            { cat "$TLS_CERT"; echo; cat "$TLS_CA"; } > "$GEN_DIR/tls-chain.pem"
            chain="$GEN_DIR/tls-chain.pem"
        fi
        write_tls_listen "$chain" "$TLS_KEY"
        ;;
    tls-local-ca)
        log "TLS mode: local CA"
        local_ca
        ;;
    http)
        port=${PROXY_PORT:-8000}
        echo "listen $LISTEN_ADDRESS:$port;" > "$GEN_DIR/listen.conf"
        log "listening on http://$LISTEN_ADDRESS:$port (publish it on the host's loopback only)"
        ;;
esac

# --- Host allowlist -----------------------------------------------------------

{
    for name in "${NAMES[@]}"; do
        if is_ipv6 "$name"; then
            echo "[$name]"
        else
            echo "$name"
        fi
    done
} > "$GEN_DIR/hostnames"
log "accepted Host names: $(tr '\n' ' ' < "$GEN_DIR/hostnames")"

# --- Users, pid file and temporary files ---------------------------------------------

# no_new_privs for OpenResty and the verifier (setpriv is in the image).
NO_NEW_PRIVS=()
if command -v setpriv > /dev/null; then
    NO_NEW_PRIVS=(setpriv --no-new-privs)
fi

SEPARATE_VERIFIER=false
{
    echo "pid $(conf_path "$RUN_DIR/nginx.pid");"
    if [ "$(id -u)" = 0 ]; then
        if getent passwd e2ee-verifier > /dev/null && getent group e2ee-socket > /dev/null; then
            SEPARATE_VERIFIER=true
            echo "user nobody e2ee-socket;"
        else
            log "WARNING: no e2ee-verifier user or e2ee-socket group: the verifier runs as the workers' user (nobody)"
        fi
    fi
} > "$GEN_DIR/main.conf"
for kind in client_body proxy fastcgi uwsgi scgi; do
    echo "${kind}_temp_path $(conf_path "$RUN_DIR/${kind}_temp");"
done > "$GEN_DIR/temp.conf"

# --- Attestation verifier (chutes-attest e2e-verifier) ------------------------------
#
# The proxy encrypts only to E2E keys the verifier vouches for. The image bundles
# it; E2EE_VERIFIER_SOCKET points at another one instead, and
# E2EE_ALLOW_UNVERIFIED_KEYS=true turns verification off (not recommended).

VERIFIER_BIN=${E2EE_VERIFIER_BIN:-/opt/chutes-attest/bin/chutes-attest}
VERIFIER_DIR=${E2EE_VERIFIER_DIR:-/run/e2ee-verifier}
SIDECAR_PID=""

case "${E2EE_STREAM_MODE:-stream}" in
    stream|buffered) ;;
    *) die "E2EE_STREAM_MODE must be stream or buffered" ;;
esac

for switch in E2EE_ALLOW_UNVERIFIED_KEYS E2EE_REQUIRE_WORKLOAD_BINDING E2EE_PIN_IMAGE_DIGESTS \
        ALLOW_NON_CONFIDENTIAL; do
    case "${!switch:-false}" in
        true|false) ;;
        *) die "$switch must be true or false" ;;
    esac
done
if [ "${ALLOW_NON_CONFIDENTIAL:-false}" = "true" ]; then
    log "ALLOW_NON_CONFIDENTIAL is deprecated: it serves the models that are not listed as confidential, and chute UUIDs the model list does not name, with unverified E2E keys."
fi
if [ -n "${E2EE_PINS:-}" ]; then
    [ -r "$E2EE_PINS" ] || die "E2EE_PINS $E2EE_PINS is not readable"
    log "model pins: $E2EE_PINS (only the pinned models are served; image digests need instances whose quote binds the image: VM image 1.6.0 or later)"
fi

if [ "${E2EE_ALLOW_UNVERIFIED_KEYS:-false}" = "true" ]; then
    log "WARNING: E2EE_ALLOW_UNVERIFIED_KEYS=true: E2E keys are used without attestation."
elif [ -n "${E2EE_VERIFIER_SOCKET:-}" ]; then
    log "attestation verifier: $E2EE_VERIFIER_SOCKET"
    export E2EE_VERIFIER_KIND=configured
elif [ -x "$VERIFIER_BIN" ]; then
    measurements=${E2EE_MEASUREMENTS:-live}
    verifier_args=(e2e-verifier --socket "$VERIFIER_DIR/verifier.sock"
        --evidence-base "${CHUTES_EVIDENCE_BASE:-${CHUTES_API_BASE:-https://api.chutes.ai}}"
        --measurements "$measurements"
        --gpu "${E2EE_GPU_ATTESTATION:-nras}")
    if [ "${E2EE_REQUIRE_WORKLOAD_BINDING:-false}" = "true" ]; then
        verifier_args+=(--require-workload-binding)
    fi
    if [ "${E2EE_PIN_IMAGE_DIGESTS:-false}" = "true" ]; then
        verifier_args+=(--pin-image-digests)
    fi
    # The verifier's user and group, and how to start a command as them.
    if [ "$SEPARATE_VERIFIER" = true ]; then
        as_verifier=(setpriv --reuid=e2ee-verifier --regid=e2ee-socket --clear-groups --no-new-privs --)
    elif [ "$(id -u)" = 0 ]; then
        as_verifier=(setpriv --reuid=nobody --regid=nogroup --clear-groups --no-new-privs --)
    else
        as_verifier=("${NO_NEW_PRIVS[@]}")
    fi
    if [ "$measurements" != "live" ]; then
        "${as_verifier[@]}" test -r "$measurements" \
            || die "E2EE_MEASUREMENTS $measurements is not readable by the verifier's user"
        E2EE_MEASUREMENTS_SHA256=$(sha256sum < "$measurements" | cut -d' ' -f1)
        export E2EE_MEASUREMENTS_SHA256
        log "measurement list: $measurements (sha256 $E2EE_MEASUREMENTS_SHA256)"
    fi
    if [ -d "$VERIFIER_DIR" ] && [ -n "$(find "$VERIFIER_DIR" -mindepth 1 -maxdepth 1 \
            ! -name verifier.sock -print -quit)" ]; then
        die "$VERIFIER_DIR is not empty; it must hold only the verifier's socket"
    fi
    mkdir -p "$VERIFIER_DIR"
    # A socket left by an earlier run must not be taken for the new one.
    rm -f "$VERIFIER_DIR/verifier.sock"
    # The verifier runs as its own user; the group e2ee-socket shares its socket
    # with the OpenResty workers only (0750 directory, 0660 socket). Without
    # that user (outside the image) it runs as the workers' user, nobody. Its
    # HOME is a directory that does not exist and Python's user site is off,
    # so nothing another user can write is loaded.
    if [ "$SEPARATE_VERIFIER" = true ]; then
        chown e2ee-verifier:e2ee-socket "$VERIFIER_DIR"
    elif [ "$(id -u)" = 0 ]; then
        chown nobody:nogroup "$VERIFIER_DIR"
    fi
    chmod 0750 "$VERIFIER_DIR"
    env HOME=/nonexistent PYTHONNOUSERSITE=1 "${as_verifier[@]}" \
        "$VERIFIER_BIN" "${verifier_args[@]}" &
    SIDECAR_PID=$!
    export E2EE_VERIFIER_KIND=bundled
    trap 'kill -TERM "$SIDECAR_PID" 2>/dev/null; exit 143' TERM INT QUIT
    for _ in $(seq 300); do
        [ -S "$VERIFIER_DIR/verifier.sock" ] && break
        kill -0 "$SIDECAR_PID" 2>/dev/null || die "the attestation verifier did not start"
        sleep 0.1
    done
    if [ ! -S "$VERIFIER_DIR/verifier.sock" ]; then
        kill -TERM "$SIDECAR_PID" 2>/dev/null || true
        die "the attestation verifier did not open its socket"
    fi
    export E2EE_VERIFIER_SOCKET="$VERIFIER_DIR/verifier.sock"
    log "attestation verifier started (pid $SIDECAR_PID)"
else
    log "WARNING: no attestation verifier: every E2EE request will be refused (set E2EE_VERIFIER_SOCKET, or E2EE_ALLOW_UNVERIFIED_KEYS=true)."
fi

# --- DNS resolvers for the Lua HTTP client --------------------------------------

resolvers=""
while read -r keyword address _; do
    [ "$keyword" = "nameserver" ] || continue
    address=${address%%%*}
    if is_ipv6 "$address"; then
        resolvers+="[$address] "
    else
        resolvers+="$address "
    fi
done < /etc/resolv.conf
[ -n "$resolvers" ] || resolvers="1.1.1.1 8.8.8.8"
echo "resolver $resolvers valid=60s ipv6=off;" > "$GEN_DIR/resolver.conf"

if [ -z "$SIDECAR_PID" ]; then
    exec "${NO_NEW_PRIVS[@]}" "$OPENRESTY_BIN" -p "$NGINX_PREFIX/" -c conf/nginx.conf -g "daemon off;"
fi

# Two processes: when either ends, stop the other and exit with its status.
"${NO_NEW_PRIVS[@]}" "$OPENRESTY_BIN" -p "$NGINX_PREFIX/" -c conf/nginx.conf -g "daemon off;" &
NGINX_PID=$!
stop_all() {
    kill -QUIT "$NGINX_PID" 2>/dev/null || true
    kill -TERM "$SIDECAR_PID" 2>/dev/null || true
}
trap stop_all QUIT TERM INT
status=0
wait -n "$NGINX_PID" "$SIDECAR_PID" || status=$?
stop_all
wait || true
exit "$status"
