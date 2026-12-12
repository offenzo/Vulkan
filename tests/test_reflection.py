"""Testes do módulo xss com servidor local controlado."""
import html
import itertools
import json
from urllib.parse import parse_qs, parse_qsl, urlsplit

import pytest

import cli
from config import ScanConfig
from core.html_context import extract_forms, js_state
from core.models import Severity, Status
from core.reflection_check import Probe, classify_encoding, find_reflections, sensitive_words, url_candidates
from core.reporter import render_terminal
from core.runner import Runner
from utils.url_utils import split_url

HTML = [("Content-Type", "text/html; charset=utf-8")]
LOCAL = ScanConfig(allow_local=True)


def echo(server, template, encode=lambda v: v, headers=HTML, status=200, name="q"):
    def app(path):
        value = parse_qs(urlsplit(path).query, keep_blank_values=True).get(name, [""])[0]
        return status, headers, template.replace("@", encode(value)).encode()
    server.app(app)


def scan(server, path="/?q=hello", config=LOCAL, modules=("xss",)):
    from core.runner import AVAILABLE_MODULES
    return Runner(config, modules=[AVAILABLE_MODULES[m]() for m in modules]).run(server.url + path)


def only(report):
    assert len(report.module_details["xss"]["parameters"]) == 1
    return report.module_details["xss"]["parameters"][0]


@pytest.mark.parametrize("template,context", [
    ("<p>@</p>", "html_body"),
    ('<input value="@">', "attr_double"),
    ("<input value='@'>", "attr_single"),
    ("<input value=@>", "attr_unquoted"),
    ('<a href="/p?x=@">a</a>', "url_attr"),
    ('<button onclick="go(\'@\')">a</button>', "event_attr"),
    ('<img src=x onerror="@">', "event_attr"),
    ('<script>var a = "@";</script>', "script"),
    ("<script>var a = '@';</script>", "script"),
    ("<script>var a = @;</script>", "script"),
    ("<!-- @ -->", "comment"),
    ("<textarea>@</textarea>", "rcdata"),
])
def test_unsafe_reflection(server, template, context):
    echo(server, template)
    report = scan(server)
    [finding] = report.findings
    assert finding.status is Status.POTENTIAL
    assert finding.evidence.details["context"].startswith(context)
    assert 1.0 <= finding.score < 7.0 and finding.severity is not Severity.CRITICAL
    assert finding.id == "XSS-001" and finding.parameter == "q"
    assert only(report)["outcome"] == "potential"
    assert len(server.requested) == 3  # base, probe e verificação


@pytest.mark.parametrize("template", [
    "<p>@</p>", '<input value="@">', "<input value='@'>", "<!-- @ -->", "<textarea>@</textarea>",
    '<a href="/p?x=@">a</a>', '<script>var a = "@";</script>',
])
def test_entity_encoded_is_not_vulnerable(server, template):
    echo(server, template, lambda v: html.escape(v, quote=True))
    [finding] = scan(server).findings
    assert finding.status is Status.NOT_VULNERABLE and finding.score == 0


def test_html_encoding_is_insufficient_in_event_handler(server):
    echo(server, '<b onclick="go(\'@\')">x</b>', lambda v: html.escape(v, quote=True))
    assert scan(server).findings[0].status is Status.POTENTIAL


@pytest.mark.parametrize("escape_backslash,status", [(True, Status.NOT_VULNERABLE), (False, Status.POTENTIAL)])
def test_javascript_escaping(server, escape_backslash, status):
    def encode(v):
        if escape_backslash:
            v = v.replace("\\", "\\\\")
        return v.replace('"', '\\"').replace("<", "\\u003c")
    echo(server, '<script>var a = "@";</script>', encode)
    assert scan(server).findings[0].status is status


def test_unquoted_attribute_needs_more_than_entities(server):
    echo(server, "<input value=@>", lambda v: html.escape(v, quote=True))
    assert scan(server).findings[0].status is Status.POTENTIAL  # espaço continua literal


def test_url_start_control_is_low_confidence(server):
    echo(server, '<a href="@">a</a>', lambda v: html.escape(v, quote=True))
    [finding] = scan(server).findings
    assert finding.confidence.value == "LOW" and finding.score <= 3.9


def test_not_reflected(server):
    echo(server, "<p>fixo</p>")
    report = scan(server)
    assert only(report)["outcome"] == "not_reflected" and not report.findings


@pytest.mark.parametrize("encode", [
    lambda v: v[:12], lambda v: v.upper(), lambda v: v.replace("<", ""),
])
def test_partial_altered_or_filtered_is_inconclusive(server, encode):
    echo(server, "<p>@</p>", encode)
    report = scan(server)
    assert only(report)["outcome"] == "inconclusive" and not report.findings
    assert report.preliminary_score is None


def test_dynamic_divergence_is_inconclusive(server):
    counter = itertools.count()

    def app(path):
        value = parse_qs(urlsplit(path).query).get("q", [""])[0]
        if next(counter) == 2:
            value = html.escape(value)
        return 200, HTML, f"<p>{value}</p>".encode()

    server.app(app)
    assert "divergente" in only(scan(server))["reason"]


@pytest.mark.parametrize("status", [403, 500])
def test_unexpected_status_is_inconclusive(server, status):
    def app(path):
        return (200 if path == "/?q=hello" else status), HTML, b"<p>x</p>"
    server.app(app)
    report = scan(server)
    assert only(report)["outcome"] == "inconclusive" and not report.findings


@pytest.mark.parametrize("location", ["/login", "http://example.com/"])
def test_probe_redirect_is_inconclusive(server, location):
    def app(path):
        if path in ("/?q=hello", "/login"):
            return 200, HTML, b"ok"
        return 302, [("Location", location)], b""
    server.app(app)
    assert only(scan(server))["outcome"] == "inconclusive"


def test_non_html_reflection_is_informational(server):
    echo(server, "@", headers=[("Content-Type", "application/json")])
    assert scan(server).findings[0].status is Status.INFORMATIONAL


def test_parameters_are_preserved(server):
    echo(server, "<p>ok</p>")
    report = scan(server, "/?a=1&q=x%20y&a=2&empty=&flag#frag")
    labels = [p["parameter"] for p in report.module_details["xss"]["parameters"]]
    assert labels == ["a#1", "q", "a#2", "empty", "flag"]
    original = ["a=1", "q=x%20y", "a=2", "empty=", "flag"]
    probes = server.requested[1:]
    assert len(probes) == 5 and len({p for p in probes}) == 5
    for index, path in enumerate(probes):
        segments = path.split("?", 1)[1].split("&")
        assert [s for i, s in enumerate(segments) if i != index] == \
               [s for i, s in enumerate(original) if i != index]
        assert "frag" not in path


def test_original_values_do_not_leak(server):
    echo(server, '<p>@</p><input value="PAGESECRET">')
    report = scan(server, "/?q=x&token=URLSECRET")
    dumped = json.dumps(report.to_dict()) + render_terminal(report)
    assert "URLSECRET" not in dumped and "PAGESECRET" not in dumped


def test_forms(server):
    page = b"""<form action="/search"><input name="term"><input type="hidden" name="lang" value="pt">
      <select name="s"><option value="1">a<option value="2" selected>b</select></form>
      <form method="post" action="/post"><input name="a"></form>
      <form action="http://example.com/x"><input name="b"></form>
      <form action="/account/delete"><input name="c"></form>
      <form action="/go"><input name="d"><button>Excluir</button></form>
      <form action="/y"><input name="e"><button formmethod="post">ok</button></form>"""
    server.app(lambda path: (200, HTML, page if path == "/" else b"<p>ok</p>"))
    report = scan(server, "/")
    data = report.module_details["xss"]
    assert [f["outcome"] for f in data["forms"]] == ["analyzed"] + ["not_tested"] * 4
    assert [p["parameter"] for p in data["parameters"]] == ["term", "lang", "s"]
    assert all(path.startswith("/search?") for path in server.requested[1:])
    first = dict(parse_qsl(server.requested[1].split("?")[1]))
    assert first["lang"] == "pt" and first["s"] == "2" and first["term"].startswith("vs")
    assert data["limits_reached"]  # sexto formulário excede o limite padrão de 5


def test_sensitive_url_not_probed(server):
    echo(server, "<p>@</p>")
    report = scan(server, "/item?action=delete&q=1")
    assert len(server.requested) == 1 and report.preliminary_score is None


@pytest.mark.parametrize("options,expected", [
    ({"max_parameters": 1}, "parâmetros"), ({"max_requests": 2}, "requisições"),
])
def test_limits(server, options, expected):
    echo(server, "<p>ok</p>")
    data = scan(server, "/?q=1&b=2&c=3", ScanConfig(allow_local=True, **options)).module_details["xss"]
    assert data["counts"]["not_tested"] == 2
    assert any(expected in x for x in data["limits_reached"])


def test_time_limit(server):
    from core.reflection_check import ReflectionModule
    echo(server, "<p>@</p>")
    module = ReflectionModule()
    ticks = itertools.count(0, 100)
    module.clock = lambda: next(ticks)
    report = Runner(LOCAL, modules=[module]).run(server.url + "/?q=1")
    assert len(server.requested) == 1 and only(report)["outcome"] == "not_tested"


def test_unverified_potential_is_low_confidence(server):
    echo(server, "<p>@</p>")
    [finding] = scan(server, config=ScanConfig(allow_local=True, max_probes_per_parameter=1)).findings
    assert finding.confidence.value == "LOW" and len(server.requested) == 2


def test_html_size_limit(server):
    echo(server, "x" * 3000 + "@")
    report = scan(server, config=ScanConfig(allow_local=True, max_html_bytes=1024))
    assert only(report)["outcome"] == "inconclusive"


def test_strict_csp_lowers_score(server):
    echo(server, "<p>@</p>")
    plain = scan(server).findings[0].score
    echo(server, "<p>@</p>", headers=HTML + [("Content-Security-Policy", "script-src 'self'")])
    assert scan(server).findings[0].score < plain


def test_one_finding_per_parameter(server):
    echo(server, '<p>@</p><input value="@"><script>var a="@"</script>')
    report = scan(server)
    assert len(report.findings) == 1 and report.findings[0].evidence.details["occurrences"] == 3
    assert report.most_vulnerable_target["independent_causes"] == 1


def test_earlier_raw_reflection_does_not_corrupt_later_context():
    probe = Probe.new()
    _, found = find_reflections(f'<input value="{probe.value}"><p>{probe.value}</p>', probe)
    assert [r.context.kind for r in found] == ["attr_double", "html_body"]


@pytest.mark.parametrize("segment,char,expected", [
    ("<", "<", "raw"), ("&lt;", "<", "html_entity"), ("&#x27;", "'", "html_entity"),
    ("%22", '"', "percent"), ('\\"', '"', "backslash"), ("\\u003C", "<", "js_escape"),
    ("", "<", "removed"), ("[x]", "<", "altered"),
])
def test_classify_encoding(segment, char, expected):
    assert classify_encoding(segment, char) == expected


@pytest.mark.parametrize("code,state", [
    ('a="', "string_double"), ("a='x\\'", "string_single"), ("// ", "line_comment"),
    ("/* x", "block_comment"), ("`a", "template"), ('r=/"/; b=', "code"),
])
def test_js_state(code, state):
    assert js_state(code) == state


def test_helpers():
    assert sensitive_words("/user/deleteAccount") == ["delete"]
    assert not sensitive_words("/search", "address")
    assert url_candidates(split_url("http://a.com/#x?q=1")) == []
    forms, base = extract_forms('<base href="/b/"><form><textarea name="t">v</textarea></form>')
    assert base == "/b/" and forms[0].fields[0].value == "v"


def test_modules_together_and_cli(server, tmp_path, capsys):
    echo(server, "<p>@</p>")
    report = scan(server, modules=("headers", "xss"))
    assert {f.id[:3] for f in report.findings} >= {"HDR", "XSS"}
    assert report.most_vulnerable_target["url"] == server.url + "/"
    assert report.most_vulnerable_target["independent_causes"] >= 2
    for module, expected in (("headers", ["headers"]), ("xss", ["xss"]), ("all", ["crawl", "headers", "xss", "dom"]),  # 'all' inclui o crawler desde a etapa do crawler
                             (None, ["crawl", "headers", "xss", "dom"])):
        out = tmp_path / "r.json"
        args = ["scan", server.url + "/?q=1", "--allow-local", "--no-color", "--output", str(out)]
        assert cli.main(args + (["--module", module] if module else [])) == 0
        assert json.loads(out.read_text())["executed_modules"] == expected
        text = capsys.readouterr().out
        assert ("Reflected XSS: cobertura" in text) == ("xss" in expected) and "\x1b" not in text
    assert cli.main(["scan", server.url, "--max-params", "0"]) == 2


def test_xss_failure_does_not_stop_headers(server, monkeypatch):
    from core.reflection_check import ReflectionModule

    def boom(self, fetch):
        raise RuntimeError("boom")

    monkeypatch.setattr(ReflectionModule, "analyze", boom)
    echo(server, "<p>@</p>")
    report = scan(server, modules=("xss", "headers"))
    assert report.executed_modules == ["headers"] and report.errors[0]["kind"] == "module_error"


@pytest.mark.parametrize("doc", ["<a \x0bx>y", "<a \xa0x=1>y", "<p q>z"])
def test_non_html_whitespace_does_not_crash(server, doc):
    echo(server, doc + "<p>@</p>")
    report = scan(server)
    assert not report.errors and report.findings[0].status is Status.POTENTIAL


def test_reflection_count_is_capped():
    probe = Probe.new()
    state, found = find_reflections(f"<p>{probe.value}</p>" * 100, probe)
    assert state == "partial" and len(found) == 25


def test_form_failure_keeps_url_parameters(server, monkeypatch):
    import core.reflection_check as r

    def boom(doc):
        raise RuntimeError("boom")

    monkeypatch.setattr(r, "extract_forms", boom)
    echo(server, "<p>@</p>")
    report = scan(server)
    assert len(report.findings) == 1 and report.errors[0]["source"] == "xss.forms"
