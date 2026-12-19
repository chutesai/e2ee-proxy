"""Listener, TLS and local-access tests: run entrypoint.sh with a local OpenResty.

Needs OpenResty (OPENRESTY_BIN, default: `openresty` on PATH) and the openssl
command. The native library is not needed: these requests never reach the
E2EE handlers. The local-CA test needs Python 3.13 or newer, whose default
TLS context verifies with VERIFY_X509_STRICT.

    OPENRESTY_BIN=/usr/local/openresty/bin/openresty python -m pytest tests/listener
"""

from __future__ import annotations

import http.client
import os
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
OPENRESTY_BIN = os.environ.get("OPENRESTY_BIN") or shutil.which("openresty")

if not OPENRESTY_BIN and os.environ.get("CI"):
    raise RuntimeError("OpenResty is not installed (OPENRESTY_BIN)")
pytestmark = pytest.mark.skipif(not OPENRESTY_BIN, reason="OpenResty is not installed")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Proxy:
    """One entrypoint.sh run in a scratch prefix that mirrors the image layout."""

    def __init__(self, root: Path, env: dict[str, str]):
        self.root = root
        self.port = free_port()
        nginx = root / "openresty" / "nginx"
        (nginx / "conf").mkdir(parents=True, exist_ok=True)
        (nginx / "logs").mkdir(exist_ok=True)
        shutil.copy(REPO / "conf" / "nginx.conf", nginx / "conf" / "nginx.conf")
        lua = root / "openresty" / "lua"
        if not lua.exists():
            lua.symlink_to(REPO / "lua")
        self.data = root / "data"
        self.log_path = root / "proxy.log"
        self.env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "OPENRESTY_BIN": OPENRESTY_BIN,
            "NGINX_PREFIX": str(nginx),
            "E2EE_DATA_DIR": str(self.data),
            "PROXY_LISTEN_ADDRESS": "127.0.0.1",
            "PROXY_PORT": str(self.port),
            **env,
        }
        self.process: subprocess.Popen | None = None

    def start(self, expect_failure: bool = False) -> "Proxy":
        self.log = open(self.log_path, "ab")
        self.process = subprocess.Popen(
            ["bash", str(REPO / "entrypoint.sh")],
            env=self.env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                if expect_failure:
                    return self
                raise AssertionError(f"proxy exited early:\n{self.output()}")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise AssertionError(f"proxy did not listen:\n{self.output()}")
        if expect_failure:
            raise AssertionError("proxy started although it should have refused")
        return self

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if getattr(self, "log", None):
            self.log.close()

    def output(self) -> str:
        return self.log_path.read_text(errors="replace") if self.log_path.exists() else ""

    def generated(self, name: str) -> str:
        return (self.root / "openresty" / "nginx" / "conf" / "generated" / name).read_text()


@pytest.fixture
def proxy_factory(tmp_path):
    started: list[Proxy] = []

    def make(env: dict[str, str] | None = None, root: Path | None = None) -> Proxy:
        proxy = Proxy(root or tmp_path, env or {})
        started.append(proxy)
        return proxy

    yield make
    for proxy in started:
        proxy.stop()


def http_get(port: int, path: str = "/health", headers: dict[str, str] | None = None,
             method: str = "GET") -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=headers or {})
    response = conn.getresponse()
    body = response.read()
    result = response.status, {k.lower(): v for k, v in response.getheaders()}, body
    conn.close()
    return result


def tls_get(port: int, context: ssl.SSLContext, server_hostname: str,
            path: str = "/health") -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=server_hostname) as tls:
            host = f"[{server_hostname}]" if ":" in server_hostname else server_hostname
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while chunk := tls.recv(4096):
                data += chunk
    return int(data.split(b" ", 2)[1])


def openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


# --- default listener ---------------------------------------------------------


def test_default_is_plain_http_on_the_configured_port(proxy_factory):
    proxy = proxy_factory().start()
    status, _, body = http_get(proxy.port, headers={"Host": "127.0.0.1"})
    assert status == 200 and b'"ok"' in body
    listen = proxy.generated("listen.conf")
    assert listen.strip() == f"listen 127.0.0.1:{proxy.port};"
    assert "ssl" not in listen
    assert "http://127.0.0.1:" in proxy.output()


def test_no_redirect_listener_and_no_tls_material(proxy_factory):
    proxy_factory().start()
    config = (REPO / "conf" / "nginx.conf").read_text()
    assert "listen 80" not in config and "return 301" not in config
    assert "ssl_certificate_by_lua" not in config
    for path in (REPO / "native").rglob("*"):
        assert "embedded_cert" not in path.name
        if path.is_file() and path.suffix in {".c", ".h", ".map", ".sh"}:
            text = path.read_text(errors="replace")
            assert "privkey" not in text.lower() and "embedded_cert" not in text.lower()


# --- Host allowlist -----------------------------------------------------------


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "[::1]", "LOCALHOST"])
def test_default_names_are_accepted(proxy_factory, host):
    proxy = proxy_factory().start()
    status, _, _ = http_get(proxy.port, headers={"Host": f"{host}:{proxy.port}"})
    assert status == 200


@pytest.mark.parametrize("host", ["attacker.example", "e2ee-local-proxy.chutes.dev",
                                  "127.0.0.1.attacker.example", "localhost.attacker.example"])
def test_other_names_are_refused(proxy_factory, host):
    proxy = proxy_factory().start()
    for path, method in (("/health", "GET"), ("/v1/chat/completions", "POST"),
                         ("/v1/models", "GET"), ("/v1/chat/completions", "OPTIONS"),
                         ("/not-a-route", "GET")):
        status, _, body = http_get(proxy.port, path, {"Host": host}, method)
        assert status == 403, (path, method)
        assert b"PROXY_HOSTNAMES" in body


def test_proxy_hostnames_extends_the_allowlist(proxy_factory):
    proxy = proxy_factory({"PROXY_HOSTNAMES": "e2ee-proxy, Proxy.Internal [fd00::5]"}).start()
    for host in ("e2ee-proxy", "proxy.internal:8000", "localhost", "[fd00::5]:8000"):
        assert http_get(proxy.port, headers={"Host": host})[0] == 200
    assert http_get(proxy.port, headers={"Host": "other"})[0] == 403


@pytest.mark.parametrize("names", ["bad/name", "*", "ok, x;y", "host:8000", "abc:8000"])
def test_invalid_hostname_is_refused_at_start(proxy_factory, names):
    proxy = proxy_factory({"PROXY_HOSTNAMES": names}).start(expect_failure=True)
    assert proxy.process.returncode != 0
    assert "invalid name" in proxy.output()


# --- CORS ---------------------------------------------------------------------


def test_repeated_origin_header_is_not_allowed(proxy_factory):
    proxy = proxy_factory({"CORS_ALLOW_ORIGINS": "http://localhost:3000"}).start()
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    conn.putrequest("GET", "/health", skip_host=True)
    conn.putheader("Host", "localhost")
    conn.putheader("Origin", "http://localhost:3000")
    conn.putheader("Origin", "http://attacker.example")
    conn.endheaders()
    response = conn.getresponse()
    response.read()
    assert response.status == 200
    assert response.getheader("Access-Control-Allow-Origin") is None


def test_cors_is_off_by_default(proxy_factory):
    proxy = proxy_factory().start()
    status, headers, _ = http_get(
        proxy.port, headers={"Host": "localhost", "Origin": "http://localhost:3000"})
    assert status == 200
    assert not any(name.startswith("access-control-") for name in headers)
    status, headers, _ = http_get(
        proxy.port, "/v1/chat/completions",
        {"Host": "localhost", "Origin": "http://localhost:3000",
         "Access-Control-Request-Method": "POST"}, "OPTIONS")
    assert status == 403
    assert "access-control-allow-origin" not in headers


def test_cors_allow_list(proxy_factory):
    proxy = proxy_factory({"CORS_ALLOW_ORIGINS": "http://localhost:3000"}).start()
    status, headers, _ = http_get(
        proxy.port, "/v1/chat/completions",
        {"Host": "localhost", "Origin": "http://localhost:3000",
         "Access-Control-Request-Method": "POST",
         "Access-Control-Request-Headers": "authorization, content-type, x-stainless-os"},
        "OPTIONS")
    assert status == 204
    assert headers["access-control-allow-origin"] == "http://localhost:3000"
    assert headers["vary"] == "Origin"
    assert "x-stainless-os" in headers["access-control-allow-headers"]
    status, headers, _ = http_get(
        proxy.port, headers={"Host": "localhost", "Origin": "http://localhost:3000"})
    assert status == 200 and headers["access-control-allow-origin"] == "http://localhost:3000"
    status, headers, _ = http_get(
        proxy.port, "/v1/chat/completions",
        {"Host": "localhost", "Origin": "http://attacker.example",
         "Access-Control-Request-Method": "POST"}, "OPTIONS")
    assert status == 403 and "access-control-allow-origin" not in headers


def test_cors_any_origin(proxy_factory):
    proxy = proxy_factory({"CORS_ALLOW_ORIGINS": "*"}).start()
    _, headers, _ = http_get(proxy.port, headers={"Host": "localhost", "Origin": "http://a.b"})
    assert headers["access-control-allow-origin"] == "*"


# --- TLS with your certificate ----------------------------------------------


def make_self_signed(directory: Path, name: str = "localhost") -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "key.pem", "-out", "cert.pem", "-days", "2", "-subj", f"/CN={name}",
            "-addext", f"subjectAltName=DNS:{name},IP:127.0.0.1", cwd=directory)
    (directory / "key.pem").chmod(0o600)
    return directory / "cert.pem", directory / "key.pem"


def test_tls_cert_mode_loads_the_key_once_at_start(proxy_factory, tmp_path):
    cert, key = make_self_signed(tmp_path / "user-cert")
    proxy = proxy_factory({"TLS_CERT": str(cert), "TLS_KEY": str(key)}).start()
    listen = proxy.generated("listen.conf")
    assert "ssl;" in listen and f'ssl_certificate_key "{key}";' in listen
    context = ssl.create_default_context(cafile=str(cert))
    assert tls_get(proxy.port, context, "localhost") == 200

    # The workers never read the key file: with no permission on it left,
    # new handshakes still succeed (the key was loaded by the master at start).
    if os.geteuid() == 0:
        workers = subprocess.run(["ps", "-o", "user=", "--ppid", str(proxy_master_pid(proxy))],
                                 capture_output=True, text=True).stdout.split()
        assert workers and "root" not in workers
    key.chmod(0)
    try:
        assert tls_get(proxy.port, context, "localhost") == 200
        assert tls_get(proxy.port, context, "127.0.0.1") == 200
    finally:
        key.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert "failed to open" not in proxy.output()


def proxy_master_pid(proxy: Proxy) -> int:
    pid_file = proxy.root / "openresty" / "nginx" / "logs" / "nginx.pid"
    return int(pid_file.read_text().strip())


def test_tls_ca_is_appended_to_the_chain(proxy_factory, tmp_path):
    cert, key = make_self_signed(tmp_path / "user-cert")
    # A certificate file without a final newline must still form a valid chain.
    cert.write_text(cert.read_text().rstrip("\n"))
    extra, _ = make_self_signed(tmp_path / "extra", "extra.example")
    proxy = proxy_factory({"TLS_CERT": str(cert), "TLS_KEY": str(key),
                           "TLS_CA": str(extra)}).start()
    chain = proxy.generated("tls-chain.pem")
    assert chain.count("-----BEGIN CERTIFICATE-----") == 2
    assert cert.read_text() in chain and extra.read_text() in chain
    context = ssl.create_default_context(cafile=str(cert))
    assert tls_get(proxy.port, context, "localhost") == 200


@pytest.mark.parametrize("env", [{"TLS_CERT": "/nonexistent.pem"}, {"TLS_KEY": "/nonexistent.pem"}])
def test_tls_cert_mode_needs_both_files(proxy_factory, env):
    proxy = proxy_factory(env).start(expect_failure=True)
    assert proxy.process.returncode != 0
    assert "set both TLS_CERT and TLS_KEY" in proxy.output()


# --- TLS with the per-install local CA ---------------------------------------


@pytest.mark.skipif(sys.version_info < (3, 13), reason="needs Python 3.13 VERIFY_X509_STRICT")
def test_local_ca_leaf_passes_strict_verification(proxy_factory, tmp_path):
    proxy = proxy_factory({"TLS_LOCAL_CA": "true", "PROXY_HOSTNAMES": "proxy.lan"}).start()
    ca = proxy.data / "tls" / "ca.pem"
    context = ssl.create_default_context(cafile=str(ca))
    assert context.verify_flags & ssl.VERIFY_X509_STRICT
    for name in ("localhost", "proxy.lan"):
        assert tls_get(proxy.port, context, name) == 200, name
    # IP addresses are deliberately not in the certificate (the CA excludes them).
    for name in ("127.0.0.1", "::1"):
        with pytest.raises(ssl.SSLCertVerificationError):
            tls_get(proxy.port, context, name)

    tls_dir = proxy.data / "tls"
    assert stat.S_IMODE(tls_dir.stat().st_mode) == 0o700
    for secret in ("ca.key", "server.key"):
        assert stat.S_IMODE((tls_dir / secret).stat().st_mode) == 0o600
    ca_text = subprocess.run(["openssl", "x509", "-in", str(ca), "-noout", "-text"],
                             capture_output=True, text=True, check=True).stdout
    assert "Name Constraints: critical" in ca_text
    assert "DNS:proxy.lan" in ca_text and "DNS:localhost" in ca_text
    assert "Excluded:" in ca_text and "IP:0.0.0.0/0.0.0.0" in ca_text
    leaf_text = subprocess.run(["openssl", "x509", "-in", str(tls_dir / "server.pem"), "-noout",
                                "-ext", "subjectAltName,extendedKeyUsage,authorityKeyIdentifier"],
                               capture_output=True, text=True, check=True).stdout
    assert "DNS:localhost, DNS:proxy.lan" in leaf_text and "IP Address" not in leaf_text
    assert "TLS Web Server Authentication" in leaf_text
    assert "CA:TRUE, pathlen:0" in ca_text
    assert "local CA certificate" in proxy.output()


def test_local_ca_is_kept_across_restarts(proxy_factory, tmp_path):
    first = proxy_factory({"TLS_LOCAL_CA": "true"}).start()
    ca_before = (first.data / "tls" / "ca.pem").read_bytes()
    leaf_before = (first.data / "tls" / "server.pem").read_bytes()
    first.stop()
    second = proxy_factory({"TLS_LOCAL_CA": "true"}).start()
    assert (second.data / "tls" / "ca.pem").read_bytes() == ca_before
    assert (second.data / "tls" / "server.pem").read_bytes() == leaf_before
    context = ssl.create_default_context(cafile=str(second.data / "tls" / "ca.pem"))
    assert tls_get(second.port, context, "localhost") == 200


def test_local_ca_ignores_ip_names_in_proxy_hostnames(proxy_factory):
    proxy = proxy_factory({"TLS_LOCAL_CA": "true", "PROXY_HOSTNAMES": "192.168.1.10"}).start()
    assert "192.168.1.10" in proxy.generated("hostnames")
    assert (proxy.data / "tls" / "ca-names").read_text().split() == ["localhost"]


def test_local_ca_leaf_is_reissued_when_names_shrink_or_it_no_longer_matches(
        proxy_factory, tmp_path):
    first = proxy_factory({"TLS_LOCAL_CA": "true", "PROXY_HOSTNAMES": "a.lan,b.lan"}).start()
    tls_dir = first.data / "tls"
    leaf_ab = (tls_dir / "server.pem").read_bytes()
    first.stop()
    second = proxy_factory({"TLS_LOCAL_CA": "true", "PROXY_HOSTNAMES": "a.lan"}).start()
    leaf_a = (tls_dir / "server.pem").read_bytes()
    assert leaf_a != leaf_ab
    san = subprocess.run(["openssl", "x509", "-in", str(tls_dir / "server.pem"), "-noout",
                          "-ext", "subjectAltName"], capture_output=True, text=True).stdout
    assert "DNS:a.lan" in san and "b.lan" not in san
    second.stop()
    # A leaf that no longer pairs with its key is replaced at the next start.
    other, _ = make_self_signed(tmp_path / "other")
    (tls_dir / "server.pem").write_bytes(other.read_bytes())
    third = proxy_factory({"TLS_LOCAL_CA": "true", "PROXY_HOSTNAMES": "a.lan"}).start()
    assert (tls_dir / "server.pem").read_bytes() != other.read_bytes()
    context = ssl.create_default_context(cafile=str(tls_dir / "ca.pem"))
    assert tls_get(third.port, context, "a.lan") == 200


@pytest.mark.parametrize("value", ["1", "yes", "TRUE"])
def test_local_ca_switch_takes_only_true_or_false(proxy_factory, value):
    proxy = proxy_factory({"TLS_LOCAL_CA": value}).start(expect_failure=True)
    assert proxy.process.returncode != 0
    assert "TLS_LOCAL_CA must be true or false" in proxy.output()


def test_local_ca_refuses_names_outside_its_constraints(proxy_factory, tmp_path):
    first = proxy_factory({"TLS_LOCAL_CA": "true"}).start()
    first.stop()
    second = proxy_factory({"TLS_LOCAL_CA": "true", "PROXY_HOSTNAMES": "new.lan"})
    second.start(expect_failure=True)
    assert second.process.returncode != 0
    assert "does not cover: new.lan" in second.output()


def test_name_constraints_stop_other_names(proxy_factory, tmp_path):
    """A leaf for a name outside the constraints does not verify, even signed by the CA."""
    proxy = proxy_factory({"TLS_LOCAL_CA": "true"}).start()
    tls_dir = proxy.data / "tls"
    work = tmp_path / "rogue"
    work.mkdir()
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "rogue.key", "-out", "rogue.csr", "-subj", "/CN=bank.example", cwd=work)
    (work / "ext.cnf").write_text(
        "[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:bank.example\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    openssl("x509", "-req", "-in", "rogue.csr", "-CA", str(tls_dir / "ca.pem"), "-CAkey",
            str(tls_dir / "ca.key"), "-set_serial", "7", "-days", "1", "-extfile", "ext.cnf",
            "-extensions", "v3", "-out", "rogue.pem", cwd=work)
    result = subprocess.run(["openssl", "verify", "-CAfile", str(tls_dir / "ca.pem"),
                             str(work / "rogue.pem")], capture_output=True, text=True)
    assert result.returncode != 0 and "subtree violation" in result.stdout + result.stderr


def test_tls_self_signed_is_an_alias_for_the_local_ca(proxy_factory):
    proxy = proxy_factory({"TLS_SELF_SIGNED": "true", "TLS_DOMAIN": "legacy.lan"}).start()
    output = proxy.output()
    assert "TLS_SELF_SIGNED is deprecated" in output
    assert "TLS_DOMAIN is deprecated" in output
    assert (proxy.data / "tls" / "ca.pem").exists()
    assert "legacy.lan" in proxy.generated("hostnames")
