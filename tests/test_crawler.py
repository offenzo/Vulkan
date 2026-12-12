"""Crawler controlado: descoberta, ciclos, parâmetros, formulários, limites e integração.

Todos os testes usam servidores HTTP locais (--allow-local); nenhum acessa a internet.
"""
import json
import os

import pytest

import cli
from config import ScanConfig
from core.crawler import Crawler, CrawlerModule, analysis_key, classify_url, page_key
from core.headers_check import HeadersModule
from core.reflection_check import ReflectionModule
from core.reporter import render_terminal
from core.runner import AVAILABLE_MODULES, Runner
from utils.http_client import HTTPClient
from utils.url_utils import split_url
from utils.validators import parse_url

HTML = [("Content-Type", "text/html; charset=utf-8")]


def cfg(**kw):
    kw.setdefault("max_requests", 50)
    return ScanConfig(allow_local=True, **kw)


def site(server, pages):
    """pages: caminho (com ou sem query) -> html | (status, cabeçalhos, corpo)."""
    def app(path):
        item = pages.get(path, pages.get(path.split("?")[0]))
        if item is None:
            return 404, HTML, b"nao encontrado"
        if isinstance(item, str):
            return 200, HTML, item.encode()
        status, headers, body = item
        return status, headers, body if isinstance(body, bytes) else body.encode()
    server.app(app)


def crawl(server, start="/", config=None, **kw):
    config = config or cfg(**kw)
    client = HTTPClient(config)
    crawler = Crawler(client, config)
    return crawler.crawl(server.url + start), client, crawler


def page_paths(details):
    return [p["requested_url"].split("?")[0].split("127.0.0.1:")[1].split("/", 1)[1] for p in details["pages"]]


def a(*hrefs):
    return "<html><body>" + "".join(f'<a href="{h}">l</a>' for h in hrefs) + "</body></html>"


# ---------------------------------------------------------------- A: descoberta

def test_relative_and_absolute_links(server):
    site(server, {"/": a("/um", "dois", server.url + "/tres"), "/um": a(), "/dois": a(), "/tres": a()})
    details, _, _ = crawl(server)
    assert sorted(server.requested) == ["/", "/dois", "/tres", "/um"]
    assert details["summary"]["pages_visited"] == 4


def test_relative_path_resolution(server):
    site(server, {"/d/e/": a("../x", "./y", "z", "../../w"), "/d/x": a(), "/d/e/y": a(), "/d/e/z": a(), "/w": a()})
    crawl(server, "/d/e/")
    assert sorted(server.requested) == ["/d/e/", "/d/e/y", "/d/e/z", "/d/x", "/w"]


def test_fragment_removed_and_same_page_fragment_ignored(server):
    site(server, {"/": a("/p#topo", "#secao", "/p#outro"), "/p": a()})
    details, _, _ = crawl(server)
    assert server.requested.count("/p") == 1
    assert details["rejection_reasons"]["fragment_only"] == 1
    assert all("#" not in u for u in details["discovered_urls"])


def test_other_origins_never_requested(server):
    other = "http://127.0.0.2:%s" % server.url.rsplit(":", 1)[1]
    site(server, {"/": a(other + "/x", "http://example.com/", "https://127.0.0.1:%s/" % server.url.rsplit(":", 1)[1],
                          "http://127.0.0.1:1/", "//evil.example/p", "/ok"), "/ok": a()})
    details, client, _ = crawl(server)
    assert server.requested == ["/", "/ok"]
    reasons = details["rejection_reasons"]
    assert reasons["other_domain"] >= 2 and reasons["different_scheme"] == 1 and reasons["different_port"] == 1
    assert client.requests_made == 2


@pytest.mark.parametrize("raw,reason", [
    ("http://sub.example.com/", "subdomain"), ("http://www.example.com/", "subdomain"),
    ("http://other.org/", "other_domain"), ("https://example.com/", "different_scheme"),
    ("http://example.com:8080/", "different_port"), ("mailto:a@b.c", "ignored_scheme"),
    ("javascript:alert(1)", "ignored_scheme"), ("data:text/html,x", "ignored_scheme"),
    ("tel:+55119999", "ignored_scheme"), ("blob:http://example.com/x", "ignored_scheme"),
    ("ftp://example.com/", "ignored_scheme"), ("gopher://example.com/", "unsupported_scheme"),
    ("", "empty"), ("#x", "fragment_only"), ("http://exa mple.com/", "malformed"),
    ("/logo.png", "static_resource"), ("/app.js?v=1", "static_resource")])
def test_classification_reasons(raw, reason):
    start = parse_url("http://example.com/")
    target, why = classify_url(raw, "http://example.com/", start)
    assert target is None and why == reason


@pytest.mark.parametrize("raw", ["/a", "a", "http://EXAMPLE.com:80/a", "/a#frag", "  /a  ", "/b/../a", "//example.com/a"])
def test_equivalent_forms_normalize_to_same_url(raw):
    start = parse_url("http://example.com/")
    target, why = classify_url(raw, "http://example.com/", start)
    assert why is None and target.url == "http://example.com/a"


def test_extensionless_routes_are_not_static(server):
    site(server, {"/": a("/api/usuarios", "/rota.php"), "/api/usuarios": a(), "/rota.php": a()})
    crawl(server)
    assert "/api/usuarios" in server.requested and "/rota.php" in server.requested


def test_static_and_non_html_not_parsed(server):
    site(server, {"/": a("/img.png", "/dados", "/pagina"), "/dados": (200, [("Content-Type", "application/json")],
                                                                       '{"x": "<a href=\\"/secreto\\">"}'),
                  "/pagina": a()})
    details, _, _ = crawl(server)
    assert "/img.png" not in server.requested and "/secreto" not in server.requested
    assert details["summary"]["resources_ignored"] == 2


def test_area_and_iframe_links(server):
    site(server, {"/": '<map><area href="/mapa"></map><iframe src="/quadro"></iframe>', "/mapa": a(), "/quadro": a()})
    crawl(server)
    assert sorted(server.requested) == ["/", "/mapa", "/quadro"]


def test_base_href_out_of_scope_ignored(server):
    site(server, {"/": '<base href="http://example.com/"><a href="rel">x</a>', "/rel": a()})
    crawl(server)
    assert server.requested == ["/", "/rel"]


def test_redirect_to_other_origin_not_followed(server):
    site(server, {"/": a("/saida"), "/saida": (302, [("Location", "http://example.com/x")], "")})
    details, _, _ = crawl(server)
    assert any(e["kind"] == "blocked_redirect" for e in details["request_errors"])


def test_allowed_foreign_redirect_is_not_crawled(server):
    import threading
    from tests.conftest import LocalServer
    other = LocalServer()
    threading.Thread(target=other.httpd.serve_forever, daemon=True).start()
    try:
        other.route("/destino", headers=HTML, body=a("/nao-deve-ser-seguido").encode())
        site(server, {"/": a("/saida"), "/saida": (302, [("Location", other.url + "/destino")], "")})
        details, _, _ = crawl(server, config=cfg(allowed_redirect_origins=(other.url,)))
        page = next(p for p in details["pages"] if p["requested_url"].endswith("/saida"))
        assert page["kind"] == "redirect_out_of_scope" and page["links_found"] == 0
        assert other.requested == ["/destino"]  # apenas o salto de redirecionamento autorizado
    finally:
        other.httpd.shutdown()
        other.httpd.server_close()


def test_metadata_address_link_never_requested(server):
    site(server, {"/": a("http://169.254.169.254/latest/meta-data/")})
    details, client, _ = crawl(server)
    assert client.requests_made == 1 and details["rejection_reasons"]["other_domain"] == 1


# ------------------------------------------------------------------ B: ciclos

def test_cycle_a_b_a(server):
    site(server, {"/": a("/a"), "/a": a("/b", "/"), "/b": a("/a", "/", "/b")})
    details, _, _ = crawl(server)
    assert sorted(server.requested) == ["/", "/a", "/b"]
    assert details["not_followed"]["duplicate_page"] >= 3


def test_duplicate_links_in_page(server):
    site(server, {"/": a("/x", "/x", "/x#f", "http://127.0.0.1:%s/x" % server.url.rsplit(":", 1)[1]), "/x": a()})
    details, _, _ = crawl(server)
    assert server.requested.count("/x") == 1
    assert details["summary"]["links_found"] == 4 and details["summary"]["links_accepted"] == 1
    assert details["summary"]["duplicate_links"] == 3


def test_same_route_different_values_visited_once(server):
    site(server, {"/": a("/p?id=1", "/p?id=2", "/p?id=3"), "/p": a()})
    details, _, _ = crawl(server)
    assert len([r for r in server.requested if r.startswith("/p")]) == 1
    assert len(details["discovered_urls"]) == 4  # '/', e três combinações distintas de análise


def test_same_route_different_parameter_names_visited_separately(server):
    site(server, {"/": a("/p?id=1", "/p?nome=x", "/p?nome=y&id=1"), "/p": a()})
    crawl(server)
    assert len([r for r in server.requested if r.startswith("/p")]) == 3


def test_identity_keys_are_separate():
    one, two = split_url("http://h/p?a=1&b=2"), split_url("http://h/p?b=9&a=1")
    assert page_key(one) == page_key(two) and analysis_key(one) != analysis_key(two)
    assert analysis_key(split_url("http://h/p?a=1&a=2")) != analysis_key(split_url("http://h/p?a=1"))


# ------------------------------------------------------------ C: parâmetros GET

def test_parameter_extraction_and_consolidation(server):
    site(server, {"/": a("/busca?q=um&ordem=asc", "/busca?q=dois", "/outra?q=tres&q=quatro"),
                  "/busca": a(), "/outra": a()})
    details, _, _ = crawl(server)
    params = {p["name"]: p for p in details["get_parameters"]}
    assert set(params) == {"q", "ordem"}
    assert params["q"]["occurrences"] == 4 and set(params["q"]["values"]) == {"um", "dois", "tres", "quatro"}
    assert sorted(params["q"]["urls"]) == [server.url + "/busca", server.url + "/outra"]


def test_repeated_parameter_preserved(server):
    site(server, {"/": a("/p?a=1&a=2"), "/p": a()})
    details, _, _ = crawl(server)
    assert details["get_parameters"][0]["occurrences"] == 2 and details["get_parameters"][0]["values"] == ["1", "2"]
    assert any(u.count("a=") == 2 for u in details["discovered_urls"])


def test_sensitive_parameter_values_not_reported(server):
    site(server, {"/": a("/p?token=SEGREDO&q=ok"), "/p": a()})
    details, _, _ = crawl(server)
    assert "SEGREDO" not in json.dumps(details)


def test_get_form_fields_enter_parameter_inventory(server):
    site(server, {"/": '<form action="/busca" method="get"><input name="termo"><select name="cat">'
                       '<option value="1">a</option></select></form>'})
    details, _, _ = crawl(server)
    assert {p["name"] for p in details["get_parameters"]} == {"termo", "cat"}
    assert "/busca" not in server.requested


# ----------------------------------------------------------------- D: formulários

FORMS = """<html><body>
<form id="f1" name="busca" action="/busca" method="GET"><input type="text" name="q" value="x"></form>
<form id="f2" action="/login" method="post">
  <input name="user"><input type="password" name="pass" value="s3nha"><input type="hidden" name="csrf_token" value="abc123">
  <select name="papel"><option value="a">A</option><option value="b" selected>B</option></select>
  <textarea name="obs">texto</textarea><input type="submit" value="Entrar"></form>
<form id="f3"><input name="sem_action"></form>
<form id="f4" action="rel/enviar" method="PUT"><input name="x"></form>
<form id="f5" action="http://example.com/coleta" method="post"><input name="y"></form>
<form id="f6" action="javascript:void(0)"><input name="z"></form>
</body></html>"""


def test_forms_mapped_and_never_submitted(server):
    site(server, {"/": FORMS})
    details, client, _ = crawl(server)
    forms = {f["id"]: f for f in details["forms"]}
    assert server.requested == ["/"] and server.posted == [] and client.requests_made == 1
    assert all(f["submitted"] is False for f in forms.values())
    assert forms["f1"]["method"] == "get" and forms["f1"]["name"] == "busca"
    assert forms["f1"]["action"] == server.url + "/busca"
    f2 = forms["f2"]
    assert f2["method"] == "post" and f2["has_hidden_fields"] and f2["csrf_token_apparent"]
    fields = {f["name"]: f for f in f2["fields"]}
    assert fields["papel"]["type"] == "select" and fields["papel"]["value"] == "b"
    assert fields["obs"]["type"] == "textarea" and fields["obs"]["value"] == "texto"
    assert fields["pass"]["value"] == "<omitido>" and fields["csrf_token"]["value"] == "<omitido>"
    assert "s3nha" not in json.dumps(details) and "abc123" not in json.dumps(details)


def test_form_without_action_relative_action_and_invalid_method(server):
    site(server, {"/dir/pag": FORMS})
    details, _, _ = crawl(server, "/dir/pag")
    forms = {f["id"]: f for f in details["forms"]}
    assert forms["f3"]["action"] == server.url + "/dir/pag" and forms["f3"]["method"] == "get"
    assert forms["f4"]["action"] == server.url + "/dir/rel/enviar"
    assert forms["f4"]["method"] == "get" and forms["f4"]["method_valid"] is False and forms["f4"]["method_declared"] == "put"


def test_out_of_scope_action_recorded_without_request(server):
    site(server, {"/": FORMS})
    details, client, _ = crawl(server)
    forms = {f["id"]: f for f in details["forms"]}
    assert forms["f5"]["status"] == "rejected" and forms["f5"]["reason"] == "other_domain"
    assert forms["f6"]["status"] == "rejected"
    assert details["summary"]["forms_rejected"] == 2 and client.requests_made == 1


def test_duplicate_forms_across_pages_listed_once(server):
    shared = '<form action="/busca"><input name="q"></form>'
    site(server, {"/": a("/b") + shared, "/b": a("/") + shared})
    details, _, _ = crawl(server)
    assert len(details["forms"]) == 2  # a identidade inclui a página de origem


# ------------------------------------------------------------------- E: limites

def chain(server, n):
    site(server, {f"/p{i}" if i else "/": a(f"/p{i + 1}") for i in range(n)})


def test_depth_limit(server):
    chain(server, 6)
    details, _, _ = crawl(server, max_crawl_depth=2)
    assert server.requested == ["/", "/p1", "/p2"]
    assert any("profundidade" in x for x in details["limits_reached"])


def test_depth_zero_visits_only_start(server):
    chain(server, 3)
    crawl(server, max_crawl_depth=0)
    assert server.requested == ["/"]


def test_page_limit(server):
    site(server, {"/": a(*[f"/p{i}" for i in range(10)]), **{f"/p{i}": a() for i in range(10)}})
    details, _, _ = crawl(server, max_crawl_pages=3)
    assert len(server.requested) == 3 and details["summary"]["pages_visited"] == 3
    assert any("páginas" in x for x in details["limits_reached"])


def test_links_per_page_limit(server):
    site(server, {"/": a(*[f"/p{i}" for i in range(10)]), **{f"/p{i}": a() for i in range(10)}})
    details, _, _ = crawl(server, max_crawl_links_per_page=2)
    assert server.requested == ["/", "/p0", "/p1"]
    assert details["not_followed"]["links_over_page_limit"] == 8


def test_form_limit(server):
    forms = "".join(f'<form action="/f{i}"><input name="c{i}"></form>' for i in range(5))
    site(server, {"/": forms})
    details, _, _ = crawl(server, max_crawl_forms=2)
    assert len(details["forms"]) == 2 and details["summary"]["forms_skipped_by_limit"] == 3


def test_crawl_request_budget(server):
    site(server, {"/": a(*[f"/p{i}" for i in range(10)]), **{f"/p{i}": a() for i in range(10)}})
    details, client, _ = crawl(server, max_crawl_requests=4)
    assert client.requests_made == 4 and len(server.requested) == 4
    assert any("orçamento" in x for x in details["limits_reached"])


def test_crawl_budget_counts_redirect_hops(server):
    site(server, {"/": a("/r1", "/r2"), "/r1": (302, [("Location", "/f1")], ""), "/f1": a(),
                  "/r2": (302, [("Location", "/f2")], ""), "/f2": a()})
    _, client, _ = crawl(server, max_crawl_requests=4)
    assert client.requests_made <= 4


def test_global_budget_is_respected(server):
    site(server, {"/": a(*[f"/p{i}" for i in range(10)]), **{f"/p{i}": a() for i in range(10)}})
    details, client, _ = crawl(server, max_requests=3, max_crawl_requests=50)
    assert client.requests_made == 3


def test_reuses_first_fetch_without_repeating_request(server):
    site(server, {"/": a("/x"), "/x": a()})
    config = cfg()
    client = HTTPClient(config)
    first = client.fetch(server.url + "/")
    Crawler(client, config).crawl(server.url + "/", first_fetch=first)
    assert server.requested == ["/", "/x"]


def test_ceiling_is_restored(server):
    site(server, {"/": a()})
    _, client, _ = crawl(server)
    assert client.request_ceiling is None


def test_max_duration(server):
    chain(server, 6)
    config = cfg(max_crawl_duration=3)
    ticks = iter(range(0, 1000))
    crawler = Crawler(HTTPClient(config), config, clock=lambda: float(next(ticks)))
    details = crawler.crawl(server.url + "/")
    assert len(server.requested) < 6 and any("duração" in x for x in details["limits_reached"])


def test_request_delay_applied_between_requests(server):
    chain(server, 3)
    config = cfg(crawl_request_delay=0.5)
    sleeps = []
    Crawler(HTTPClient(config), config, sleep=sleeps.append).crawl(server.url + "/")
    assert sleeps and set(sleeps) == {0.5} and len(sleeps) == len(server.requested) - 1


@pytest.mark.parametrize("status", [429, 503])
def test_stops_on_rate_limit(server, status):
    site(server, {"/": a("/a", "/b"), "/a": (status, [("Retry-After", "120")], "devagar"), "/b": a()})
    details, _, _ = crawl(server)
    assert server.requested == ["/", "/a"]  # sem nova tentativa e sem visitar /b
    event = details["rate_limit_events"][0]
    assert event["status"] == status and event["retry_after"] == "120"
    assert any(str(status) in x for x in details["limits_reached"])


def test_request_error_does_not_stop_crawl(server):
    site(server, {"/": a("/falha", "/ok"), "/ok": a()})
    server.route("/falha", delay=0)
    details, _, _ = crawl(server)
    assert "/ok" in server.requested
    page = next(p for p in details["pages"] if p["requested_url"].endswith("/falha"))
    assert page["status"] == 404


def test_unreachable_external_port_is_never_requested(server):
    site(server, {"/": a("http://127.0.0.1:1/x")})
    details, _, _ = crawl(server)
    assert details["summary"]["pages_visited"] == 1  # porta sensível/externa: nunca requisitada


@pytest.mark.parametrize("field,value", [("max_crawl_depth", 9), ("max_crawl_pages", 0), ("max_crawl_links_per_page", 0),
                                          ("max_crawl_forms", -1), ("max_crawl_requests", 0),
                                          ("max_crawl_duration", 0), ("crawl_request_delay", -1),
                                          ("crawl_concurrency", 4)])
def test_config_validation(field, value):
    with pytest.raises(ValueError):
        ScanConfig(**{field: value})


def test_config_defaults_conservative_and_serializable():
    config = ScanConfig()
    assert (config.max_crawl_depth, config.max_crawl_pages, config.crawl_concurrency) == (2, 20, 1)
    assert config.max_crawl_requests <= config.max_requests
    json.dumps(config.to_dict())


# -------------------------------------------------------------- F: integração

def run_cli(server, tmp_path, *extra, start="/"):
    out = tmp_path / "relatorio.json"
    code = cli.main(["scan", server.url + start, "--allow-local", "--no-color", "--output", str(out), *extra])
    return code, json.loads(out.read_text())


def test_runner_crawl_only(server):
    site(server, {"/": a("/x?q=1") + FORMS, "/x": a()})
    report = Runner(cfg(), modules=[CrawlerModule()]).run(server.url + "/")
    assert report.executed_modules == ["crawl"] and not report.findings
    assert report.preliminary_score is None and "crawler" in report.most_vulnerable_target_reason.lower()
    assert report.scope["crawling"] is True
    assert report.module_details["crawl"]["summary"]["pages_visited"] == 2
    json.dumps(report.to_dict())


def test_cli_crawl_module_and_json(server, tmp_path):
    site(server, {"/": a("/x?q=1") + FORMS, "/x": a()})
    code, data = run_cli(server, tmp_path, "--module", "crawl")
    assert code == 0 and data["executed_modules"] == ["crawl"]
    crawl_data = data["module_details"]["crawl"]
    assert {"summary", "pages", "discovered_urls", "get_parameters", "forms", "rejected_links",
            "rejection_reasons", "request_errors", "limits_reached", "limitations"} <= set(crawl_data)
    assert crawl_data["summary"]["authorized_origin"] == server.url
    assert server.posted == []


def test_cli_crawl_flags_reach_config(server, tmp_path):
    chain(server, 6)
    code, data = run_cli(server, tmp_path, "--module", "crawl", "--crawl-depth", "1", "--crawl-pages", "5",
                         "--crawl-requests", "10", "--crawl-delay", "0", "--crawl-duration", "20")
    assert code == 0 and data["config"]["max_crawl_depth"] == 1
    assert server.requested == ["/", "/p1"]


def test_cli_rejects_invalid_crawl_limits(server, capsys):
    assert cli.main(["scan", server.url, "--allow-local", "--crawl-pages", "0"]) == cli.EXIT_USAGE
    assert cli.main(["scan", server.url, "--allow-local", "--crawl-concurrency", "3"]) == cli.EXIT_USAGE


def test_module_all_feeds_xss_and_headers(server, tmp_path):
    echo = "<html><body><p>%s</p></body></html>"

    def app(path):
        if path.startswith("/busca"):
            value = path.split("q=", 1)[1].split("&")[0] if "q=" in path else ""
            return 200, HTML, (echo % value.replace("%3C", "<").replace("%3E", ">")).encode()
        if path == "/":
            return 200, HTML, a("/busca?q=1", "/sobre").encode()
        return 200, HTML, a().encode()
    server.app(app)
    code, data = run_cli(server, tmp_path, "--module", "all")
    assert code == 0 and data["executed_modules"] == ["crawl", "headers", "xss", "dom"]
    endpoints = {p["endpoint"] for p in data["module_details"]["xss"]["parameters"]}
    assert server.url + "/busca" in endpoints
    assert data["module_details"]["crawl"]["summary"]["pages_analyzed"] == 3
    assert any(f["id"].startswith("XSS") for f in data["findings"])
    assert any(f["id"].startswith("HDR") for f in data["findings"])
    # nenhuma página do crawl foi buscada duas vezes sem necessidade: '/', '/busca?q=1', '/sobre' + probes do XSS
    assert server.requested.count("/sobre") == 1 and server.requested.count("/") == 1


def test_all_does_not_repeat_start_request(server, tmp_path):
    site(server, {"/": a("/x"), "/x": a()})
    run_cli(server, tmp_path, "--module", "crawl")
    assert server.requested == ["/", "/x"]


def test_crawl_failure_does_not_stop_other_modules(server, monkeypatch):
    site(server, {"/": a("/x"), "/x": a()})

    def boom(self, *args, **kwargs):
        raise RuntimeError("falha simulada")
    monkeypatch.setattr(Crawler, "crawl", boom)
    report = Runner(cfg(), modules=[CrawlerModule(), HeadersModule(), ReflectionModule()]).run(server.url + "/")
    assert "crawl" not in report.executed_modules and {"headers", "xss"} <= set(report.executed_modules)
    assert any(e["source"] == "crawl" and e["kind"] == "module_error" for e in report.errors)


def test_headers_compat_and_page_findings_consolidated(server):
    site(server, {"/": a("/x", "/y"), "/x": a(), "/y": a()})
    multi = Runner(cfg(), modules=[CrawlerModule(), HeadersModule()]).run(server.url + "/")
    single = Runner(cfg(), modules=[HeadersModule()]).run(server.url + "/")
    assert len(multi.findings) == len(single.findings)
    assert multi.module_details["headers"]["pages_analyzed"] == 3
    assert multi.module_details["headers"]["duplicates_consolidated"] > 0


def test_xss_compat_without_crawler(server):
    site(server, {"/": a("/x")})
    report = Runner(cfg(), modules=[ReflectionModule()]).run(server.url + "/?q=1")
    assert report.executed_modules == ["xss"] and "crawl" not in report.module_details


def test_available_modules_include_crawl():
    assert set(AVAILABLE_MODULES) == {"headers", "xss", "crawl", "dom"}


def test_terminal_report_shows_crawl(server):
    site(server, {"/": a("/x?q=1", "http://example.com/") + FORMS, "/x": a()})
    report = Runner(cfg(), modules=[CrawlerModule()]).run(server.url + "/")
    text = render_terminal(report)
    for needle in ("Crawler", "Páginas: descobertas=", "Parâmetros GET", "q:", "Formulários (nunca enviados)",
                   "outro domínio", "Origem autorizada"):
        assert needle in text, needle


def test_terminal_report_shows_limits_and_errors(server):
    site(server, {"/": a("/a"), "/a": (429, [("Retry-After", "5")], "")})
    report = Runner(cfg(), modules=[CrawlerModule()]).run(server.url + "/")
    text = render_terminal(report)
    assert "limitação do servidor: HTTP 429" in text and "limite atingido" in text


def test_json_written_before_terminal_and_survives_terminal_failure(server, tmp_path, monkeypatch):
    site(server, {"/": a("/x"), "/x": a()})

    def broken(*args, **kwargs):
        assert os.path.exists(tmp_path / "relatorio.json")  # JSON já gravado quando o terminal é montado
        raise OSError("falha ao escrever no terminal")
    monkeypatch.setattr(cli, "render_terminal", broken)
    code = cli.main(["scan", server.url, "--module", "crawl", "--allow-local", "--output", str(tmp_path / "relatorio.json")])
    assert json.loads((tmp_path / "relatorio.json").read_text())["executed_modules"] == ["crawl"]
    assert code == cli.EXIT_SCAN_FAILED  # a falha de exibição é reportada, mas o JSON foi preservado


def test_broken_pipe_still_handled(server, tmp_path, monkeypatch, capsys):
    site(server, {"/": a("/x"), "/x": a()})

    def pipe(*args, **kwargs):
        raise BrokenPipeError
    monkeypatch.setattr(cli, "render_terminal", pipe)
    monkeypatch.setattr(cli, "_discard_stdout", lambda: None)
    code = cli.main(["scan", server.url, "--module", "crawl", "--allow-local", "--output", str(tmp_path / "r.json")])
    assert code == cli.EXIT_OK and (tmp_path / "r.json").exists()
    assert "Traceback" not in capsys.readouterr().err


def test_ssrf_protection_still_applies_to_crawl_start():
    report = Runner(ScanConfig(), modules=[CrawlerModule()]).run("http://127.0.0.1:5000/")
    assert report.executed_modules == [] and report.errors[0]["kind"] == "blocked_target"


# ---------------------------------------------------------------- G: regressão

def test_previous_test_modules_still_present():
    from pathlib import Path
    here = Path(__file__).parent
    for name in ("test_headers", "test_operation", "test_redirects", "test_reflection", "test_runner",
                 "test_scorer", "test_sensitive_actions", "test_validators", "test_architecture"):
        assert (here / f"{name}.py").exists(), name
