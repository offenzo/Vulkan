"""Redirecionamentos: validação por salto, escopo, SSRF, evidências e análise do destino."""
import threading
from urllib.parse import parse_qs, urlsplit

import pytest

from config import ScanConfig
from core.reflection_check import ReflectionModule
from core.models import Status
from core.runner import Runner
from tests.conftest import LocalServer
from utils.http_client import HTTPClient

HTML = [("Content-Type", "text/html")]
LOCAL = ScanConfig(allow_local=True)


def test_same_origin_absolute_redirect_preserves_original_response(server):
    server.route("/", 302, [("Location", server.url + "/final"), ("X-Origem", "primeira")])
    server.route("/final", 200, HTML, b"ok")
    result = HTTPClient(LOCAL).fetch(server.url)
    assert [r.status for r in result.responses] == [302, 200]
    assert result.responses[0].get_all("x-origem") == ["primeira"]  # evidência original preservada
    assert not result.redirect_stopped and not result.errors


def test_relative_redirect_is_resolved(server):
    server.route("/a/b", 302, [("Location", "../x")])
    server.route("/x", 200, HTML, b"ok")
    result = HTTPClient(LOCAL).fetch(server.url + "/a/b")
    assert result.final.url.path == "/x" and result.final.status == 200


def test_redirect_to_other_origin_does_not_widen_scope(server):
    server.route("/", 302, [("Location", "http://example.com/")])
    client = HTTPClient(LOCAL)
    result = client.fetch(server.url)
    assert result.redirect_stopped and client.requests_made == 1
    assert result.errors[0]["kind"] == "blocked_redirect"


def test_authorized_other_origin_is_followed():
    other = LocalServer()
    other.route("/", 200, HTML, b"destino")
    threading.Thread(target=other.httpd.serve_forever, daemon=True).start()
    origin = LocalServer()
    origin.route("/", 302, [("Location", other.url + "/")])
    threading.Thread(target=origin.httpd.serve_forever, daemon=True).start()
    try:
        config = ScanConfig(allow_local=True, allowed_redirect_origins=(other.url,))
        result = HTTPClient(config).fetch(origin.url)
        assert [r.status for r in result.responses] == [302, 200] and result.final.body == b"destino"
    finally:
        for srv in (origin, other):
            srv.httpd.shutdown()
            srv.httpd.server_close()


@pytest.mark.parametrize("location", ["http://169.254.169.254/latest", "http://127.0.0.1:6379/",
                                      "http://[::ffff:169.254.169.254]/"])
def test_each_hop_is_revalidated_even_when_origin_is_authorized(server, location):
    server.route("/", 302, [("Location", location)])
    origin = f"{urlsplit(location).scheme}://{urlsplit(location).netloc}"
    config = ScanConfig(allow_local=True, allowed_redirect_origins=(origin,))
    client = HTTPClient(config)
    result = client.fetch(server.url)
    assert result.redirect_stopped and client.requests_made == 1


def test_redirect_loop_and_hop_limit(server):
    server.route("/", 302, [("Location", "/b")])
    server.route("/b", 302, [("Location", "/c")])
    server.route("/c", 302, [("Location", "/")])
    assert HTTPClient(LOCAL).fetch(server.url).errors[0]["kind"] == "redirect_loop"
    for n in range(10):
        server.route(f"/h{n}", 302, [("Location", f"/h{n + 1}")])
    client = HTTPClient(ScanConfig(allow_local=True, max_redirects=3))
    result = client.fetch(server.url + "/h0")
    assert result.errors[0]["kind"] == "redirect_limit" and len(result.responses) == 4


def probe_redirect_app(destination):
    def app(path):
        parts = urlsplit(path)
        if path == "/?q=hello":
            return 200, HTML, b"<p>base</p>"
        if parts.path == "/":
            return 302, [("Location", "/r?" + parts.query if destination == "reflect" else "/login")], b""
        if parts.path == "/r":
            value = parse_qs(parts.query).get("q", [""])[0]
            return 200, HTML, f"<p>{value}</p>".encode()
        return 200, HTML, b"<p>entrar</p>"
    return app


def test_same_origin_redirect_after_probe_is_analyzed(server):
    server.app(probe_redirect_app("reflect"))
    report = Runner(LOCAL, modules=[ReflectionModule()]).run(server.url + "/?q=hello")
    [finding] = report.findings
    assert finding.status is Status.POTENTIAL
    chain = finding.evidence.details["redirect_chain"]
    assert [c["status"] for c in chain] == [302, 200]
    assert report.module_details["xss"]["parameters"][0]["redirect_chain"]


def test_redirect_to_page_without_probe_is_inconclusive(server):
    server.app(probe_redirect_app("login"))
    report = Runner(LOCAL, modules=[ReflectionModule()]).run(server.url + "/?q=hello")
    item = report.module_details["xss"]["parameters"][0]
    assert item["outcome"] == "inconclusive" and "redirecionado" in item["reason"] and not report.findings


def test_redirect_to_ssrf_target_after_probe_is_inconclusive(server):
    server.app(lambda path: (200, HTML, b"<p>x</p>") if path == "/?q=hello"
               else (302, [("Location", "http://169.254.169.254/")], b""))
    report = Runner(LOCAL, modules=[ReflectionModule()]).run(server.url + "/?q=hello")
    assert report.module_details["xss"]["parameters"][0]["outcome"] == "inconclusive" and not report.findings
