import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from config import ScanConfig
from utils.http_client import (ConnectionFailed, HTTPClient, RequestLimitExceeded, RequestTimeout,
                               TLSFailure, InvalidResponse)
from utils.validators import (BlockedTargetError, DNSResolutionError, ValidationError,
                              parse_url, validate_target)

PUBLIC = lambda host, port: ["93.184.216.34"]  # noqa: E731
LOCAL = ScanConfig(allow_local=True)


@pytest.mark.parametrize("url", ["http://example.com", "https://example.com:8443/a?b=1",
                                 "https://[2606:4700:4700::1111]/", "http://münchen.de/ç"])
def test_valid_urls(url):
    assert validate_target(url, ScanConfig(), PUBLIC)


@pytest.mark.parametrize("url", ["", "example.com", "ftp://example.com", "file:///etc/passwd",
                                 "gopher://x", "javascript:alert(1)", "http://", "http://user:pw@example.com",
                                 "http://exa mple.com", "http://example.com:99999", "http://a\\@b.com",
                                 "http://[::1", "http://example.com:0", "http://a..com"])
def test_invalid_urls(url):
    with pytest.raises(ValidationError):
        parse_url(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1", "http://localhost", "http://10.0.0.1",
                                 "http://192.168.1.1", "http://172.16.0.1", "http://100.64.0.1", "http://[::1]",
                                 "http://[fd00::1]", "http://[::ffff:127.0.0.1]", "http://[64:ff9b::7f00:1]",
                                 "http://[2002:7f00:1::]"])
def test_local_blocked_without_permission(url):
    with pytest.raises(BlockedTargetError):
        validate_target(url, ScanConfig(), PUBLIC)


@pytest.mark.parametrize("url", ["http://127.0.0.1:5000", "http://localhost:5000", "http://10.0.0.1",
                                 "http://[::1]:8000"])
def test_allow_local(url):
    assert validate_target(url, LOCAL, lambda h, p: ["127.0.0.1"])


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest", "http://169.254.1.1", "http://[fe80::1]",
                                 "http://[fd00:ec2::254]", "http://100.100.100.200", "http://168.63.129.16",
                                 "http://metadata.google.internal", "http://127.0.0.1:6379", "http://0.0.0.0",
                                 "http://224.0.0.1", "http://240.0.0.1", "http://[::ffff:169.254.169.254]",
                                 "http://2130706433", "http://0x7f.0.0.1", "http://0177.0.0.1", "http://127.1",
                                 "http://１６９.２５４.１６９.２５４"])
def test_sensitive_blocked_even_with_allow_local(url):
    with pytest.raises(BlockedTargetError):
        validate_target(url, LOCAL, PUBLIC)


def test_mixed_dns_answers_rejected():
    with pytest.raises(BlockedTargetError):
        validate_target("http://evil.test", ScanConfig(), lambda h, p: ["93.184.216.34", "127.0.0.1"])


def test_dns_error():
    def fail(host, port):
        raise OSError("not found")
    with pytest.raises(DNSResolutionError):
        validate_target("http://nope.invalid", ScanConfig(), fail)


def test_connection_uses_pinned_address(server):
    server.route("/", 200)
    calls = []

    def resolver(host, port):
        calls.append(host)
        return ["127.0.0.1"]

    url = server.url.replace("127.0.0.1", "lab.invalid")  # nome que o SO não resolve
    assert HTTPClient(LOCAL, resolver).fetch(url).final.status == 200
    assert calls == ["lab.invalid"]


def test_rebinding_on_redirect_is_blocked(server):
    server.route("/", 302, [("Location", "/next")])
    answers = iter([["127.0.0.1"], ["169.254.169.254"]])
    result = HTTPClient(LOCAL, lambda h, p: next(answers)).fetch(server.url.replace("127.0.0.1", "lab.invalid"))
    assert result.redirect_stopped and "metadados" in result.errors[0]["message"]


def test_same_origin_redirect(server):
    server.route("/", 302, [("Location", "/final")])
    server.route("/final", 200)
    result = HTTPClient(LOCAL).fetch(server.url)
    assert [r.status for r in result.responses] == [302, 200]


@pytest.mark.parametrize("location", ["http://169.254.169.254/", "http://example.com/",
                                      "http://127.0.0.1:1/", "file:///etc/passwd"])
def test_unauthorized_redirect_blocked(server, location):
    server.route("/", 302, [("Location", location)])
    client = HTTPClient(LOCAL)
    result = client.fetch(server.url)
    assert result.redirect_stopped and client.requests_made == 1
    assert result.errors[0]["kind"] == "blocked_redirect"


def test_authorized_origin_is_still_validated(server):
    server.route("/", 302, [("Location", "http://169.254.169.254/")])
    config = ScanConfig(allow_local=True, allowed_redirect_origins=("http://169.254.169.254",))
    client = HTTPClient(config)
    assert client.fetch(server.url).redirect_stopped and client.requests_made == 1


@pytest.mark.parametrize("kind,config", [("redirect_loop", LOCAL),
                                         ("redirect_limit", ScanConfig(allow_local=True, max_redirects=0))])
def test_redirect_loop_and_limit(server, kind, config):
    server.route("/", 302, [("Location", "/b")])
    server.route("/b", 302, [("Location", "/")])
    assert HTTPClient(config).fetch(server.url).errors[0]["kind"] == kind


def test_request_limit(server):
    server.route("/", 200)
    client = HTTPClient(ScanConfig(allow_local=True, max_requests=1))
    client.fetch(server.url)
    with pytest.raises(RequestLimitExceeded):
        client.fetch(server.url)


def test_response_size_limit(server):
    server.route("/", body=b"x" * 5000)
    response = HTTPClient(ScanConfig(allow_local=True, max_response_bytes=1024)).fetch(server.url).final
    assert len(response.body) == 1024 and response.truncated


def test_timeout(server):
    server.route("/", delay=1.0)
    with pytest.raises(RequestTimeout):
        HTTPClient(ScanConfig(allow_local=True, connect_timeout=0.2)).fetch(server.url)


def test_total_deadline(server):
    server.route("/", delay=1.0)
    with pytest.raises(RequestTimeout):
        HTTPClient(ScanConfig(allow_local=True, total_timeout=0.2)).fetch(server.url)


def test_connection_refused():
    with pytest.raises(ConnectionFailed):
        HTTPClient(LOCAL).fetch("http://127.0.0.1:1")


def test_invalid_http_response():
    import socket
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = listener.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"garbage\r\n\r\n")

    threading.Thread(target=serve, daemon=True).start()
    with pytest.raises(InvalidResponse):
        HTTPClient(LOCAL).fetch(f"http://127.0.0.1:{listener.getsockname()[1]}")
    listener.close()


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl indisponível")
def test_invalid_tls_certificate(tmp_path):
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)

    class Quiet(ThreadingHTTPServer):
        def handle_error(self, *args):
            pass

    httpd = Quiet(("127.0.0.1", 0), BaseHTTPRequestHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with pytest.raises(TLSFailure):
            HTTPClient(LOCAL).fetch(f"https://127.0.0.1:{httpd.server_address[1]}")
    finally:
        httpd.shutdown()
        httpd.server_close()
