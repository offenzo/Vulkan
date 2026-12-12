"""Módulo dom (DOM XSS estático): tokenizador, fluxo, sanitização, coleta e integração.

Nenhum teste usa a internet; scripts vêm de strings ou de servidores HTTP locais.
"""
import json

import pytest

import cli
from config import ScanConfig
from core.dom_xss import DomXssModule, analyze_script
from core.js_parser import parse
from core.js_tokens import JSLexError, tokenize
from core.models import Confidence, Status
from core.reporter import render_terminal
from core.runner import AVAILABLE_MODULES, Runner

HTML = [("Content-Type", "text/html; charset=utf-8")]
JS = [("Content-Type", "application/javascript")]


def cfg(**kw):
    kw.setdefault("max_requests", 50)
    return ScanConfig(allow_local=True, **kw)


def flows(code, kind="potential"):
    return [f for f in analyze_script(code).flows if f["classification"] == kind]


def paths(code, kind="potential"):
    return [f["path"] for f in flows(code, kind)]


# --------------------------------------------------------------- tokenizador/parser

def test_tokenizer_strings_templates_regex_comments():
    tokens = tokenize('a = `x ${b + `y${c}`} z`; // nota\nr = /a[/]b/g.test("\\x41\\u0042"); d = a / 2 /* c */')
    kinds = [(t.kind, t.value) for t in tokens]
    assert ("re", "/a[/]b/g") in kinds and ("str", "AB") in kinds and ("p", "/") in kinds
    template = next(t for t in tokens if t.kind == "tpl")
    assert template.chunks == ["x ", " z"] and len(template.exprs) == 1


@pytest.mark.parametrize("code", ['"aberta', "`aberta", "/* aberto", "a = /regex"])
def test_tokenizer_errors(code):
    with pytest.raises(JSLexError):
        tokenize(code)


def test_tokenizer_token_limit():
    with pytest.raises(JSLexError):
        tokenize("a;" * 100, max_tokens=10)


def test_parser_recovers_after_bad_statement():
    program, errors = parse(tokenize("var a = ;\nvar b = 1;\nel.innerHTML = location.hash;"))
    assert errors and len(program) >= 2


def test_line_and_column_preserved():
    result = analyze_script("\n\n  el.innerHTML = location.hash;", base_line=10)
    flow = result.flows[0]
    assert flow["sink"]["line"] == 12 and flow["source"]["line"] == 12 and flow["sink"]["column"] == 3


# ----------------------------------------------------------------- sources

@pytest.mark.parametrize("source,category", [
    ("location.search", "url"), ("location.hash", "url"), ("location.href", "url"),
    ("window.location.hash", "url"), ("document.location.search", "url"), ("document.URL", "url"),
    ("document.documentURI", "url"), ("document.referrer", "referrer"), ("window.name", "window_name"),
    ("document.cookie", "cookie")])
def test_sources_identified(source, category):
    result = analyze_script(f"el.innerHTML = {source};")
    assert result.sources and result.sources[0]["category"] == category
    assert result.flows and result.flows[0]["classification"] == "potential"


def test_postmessage_event_data_is_source():
    code = 'window.addEventListener("message", function (e) { document.body.innerHTML = e.data; });'
    result = analyze_script(code)
    assert result.flows[0]["source"]["name"] == "event.data" and result.flows[0]["source"]["category"] == "postmessage"
    assert result.flows[0]["confidence"] == "HIGH"


def test_message_listener_alone_is_not_a_finding():
    assert not analyze_script('window.addEventListener("message", e => { console.log(e.origin); });').flows


def test_postmessage_other_event_properties_are_not_sources():
    assert not flows('window.addEventListener("message", e => { el.innerHTML = e.origin; });')


def test_postmessage_origin_check_lowers_confidence():
    code = ('window.onmessage = function (e) { if (e.origin === "https://a.example") { el.innerHTML = e.data; } };')
    result = analyze_script(code)
    assert result.flows[0]["confidence"] == "MEDIUM"
    assert any("origin" in n for n in result.flows[0]["notes"])


def test_ordinary_location_properties_are_not_sources():
    assert not analyze_script("el.innerHTML = location.hostname + location.origin + location.protocol;").flows


def test_plain_name_variable_is_not_window_name():
    assert not flows("function f(name) { el.innerHTML = name; } f('x');")
    assert flows("el.innerHTML = window.name;")


# ------------------------------------------------------------------- sinks

@pytest.mark.parametrize("code,sink", [
    ("el.innerHTML = X;", "innerHTML"), ("el.outerHTML = X;", "outerHTML"), ("document.write(X);", "document.write"),
    ("document.writeln(X);", "document.writeln"), ("el.insertAdjacentHTML('beforeend', X);", "insertAdjacentHTML"),
    ("eval(X);", "eval"), ("new Function(X);", "new Function"), ("Function(X)();", "Function"),
    ("setTimeout(X, 5);", "setTimeout(string)"), ("setInterval(X, 5);", "setInterval(string)"),
    ("window.eval(X);", "eval"), ("el.setAttribute('onclick', X);", "setAttribute(onclick)"),
    ("el.onclick = X;", "onclick"), ("$(X);", "$(…)"), ("$('#a').html(X);", "jQuery.html"),
    ("range.createContextualFragment(X);", "createContextualFragment"), ("f.srcdoc = X;", "srcdoc")])
def test_each_sink_with_source(code, sink):
    found = flows(code.replace("X", "location.hash"))
    assert found and found[0]["sink"]["name"] == sink


@pytest.mark.parametrize("code", [
    "el.innerHTML = 'fixo';", "document.write('<b>x</b>');", "eval('1+1');", "el.insertAdjacentHTML('beforeend', '<i>');",
    "var s = 'a' + 'b'; el.innerHTML = s;", "el.innerHTML = `ola ${1 + 2}`;"])
def test_constant_values_do_not_flow(code):
    result = analyze_script(code)
    assert not result.flows and result.sinks


def test_location_navigation_sinks():
    assert flows("location = location.hash.slice(1);")[0]["sink"]["kind"] == "nav"
    assert flows("location.href = location.hash.slice(1);")
    assert flows("location.assign(location.hash.slice(1));")
    assert flows("location.replace(location.search);")
    assert flows("window.open(location.hash.slice(1));")


def test_script_src_sink_requires_script_element():
    code = "var s = document.createElement('script'); s.src = location.hash.slice(1); document.body.appendChild(s);"
    found = flows(code)
    assert found and found[0]["sink"]["kind"] == "script_src"
    generic = analyze_script("var i = document.createElement('iframe'); i.src = location.hash;")
    assert generic.flows and generic.flows[0]["classification"] == "navigation"


def test_href_src_assignments_are_not_dom_xss():
    for code in ("a.href = location.hash;", "img.src = location.search;", "form.action = location.href;"):
        assert not flows(code) and analyze_script(code).flows[0]["classification"] == "navigation"


# ------------------------------------------------------------ fluxos positivos

def test_direct_flow():
    assert paths("el.innerHTML = location.search;") == [["location.search", "innerHTML"]]


def test_flow_through_variable_matches_spec_example():
    code = "const parametro = location.search;\nconst conteudo = parametro;\nelement.innerHTML = conteudo;"
    assert paths(code) == [["location.search", "parametro", "conteudo", "innerHTML"]]


@pytest.mark.parametrize("decl", ["let", "var", "const"])
def test_declaration_kinds(decl):
    assert flows(f"{decl} a = location.hash; el.innerHTML = a;")


def test_reassignment_and_multiple_intermediates():
    code = "var a = location.hash; var b; b = a; var c = b; c = c; el.innerHTML = c;"
    assert paths(code)[0][:2] == ["location.hash", "a"] and paths(code)[0][-1] == "innerHTML"


def test_reassignment_with_constant_kills_taint():
    assert not flows("var a = location.hash; a = 'seguro'; el.innerHTML = a;")


def test_concatenation_and_compound_assignment():
    assert flows("var r = 'Busca: ' + location.search; el.innerHTML = r;")
    assert flows("var r = 'x'; r += location.hash; el.innerHTML = r;")
    assert flows("el.innerHTML = '<b>' + location.hash + '</b>';")


def test_template_string_direct_and_stored():
    assert flows("el.innerHTML = `Resultado: ${location.hash}`;")
    assert flows("const t = `<p>${location.hash}</p>`; el.innerHTML = t;")
    assert flows("el.innerHTML = `a ${`b ${location.hash}`}`;")


def test_template_without_source_is_not_vulnerable():
    assert not flows("const n = 3; el.innerHTML = `Total: ${n}`;")


def test_string_methods_propagate():
    assert flows("el.innerHTML = location.hash.slice(1).toLowerCase().trim();")
    assert flows("var parts = location.search.substring(1).split('='); el.innerHTML = parts[1];")


def test_url_search_params_flow():
    assert flows("const q = new URLSearchParams(location.search).get('q'); el.innerHTML = q;")
    assert flows("const u = new URL(location.href); el.innerHTML = u.searchParams.get('q');")


def test_decode_functions_keep_taint():
    assert flows("el.innerHTML = decodeURIComponent(location.hash.slice(1));")


def test_destructuring_location():
    assert paths("const { hash } = window.location; document.write(hash);")[0][0] == "location.hash"
    assert not flows("const { hostname } = location; el.innerHTML = hostname;")


def test_function_parameter_flow_and_return():
    code = "function show(v) { el.innerHTML = v; }\nshow(location.hash);"
    assert flows(code)
    code = "function wrap(v) { return '<i>' + v + '</i>'; }\nel.innerHTML = wrap(location.search);"
    assert flows(code)
    assert flows("const show = (v) => { el.innerHTML = v; }; show(location.hash);")


def test_function_called_with_constant_is_safe():
    assert not flows("function show(v) { el.innerHTML = v; }\nshow('texto fixo');")


def test_flow_inside_function_without_parameters():
    assert flows("function init() { el.innerHTML = location.hash; }\ninit();")


def test_branches_union_taint():
    assert flows("var a = 'x'; if (c) { a = location.hash; } el.innerHTML = a;")
    assert flows("var a = location.hash; for (var i = 0; i < 2; i++) { el.innerHTML = a; }")
    assert flows("for (const p of location.search.split('&')) { el.innerHTML = p; }")


def test_conditional_and_logical_expressions():
    assert flows("el.innerHTML = cond ? location.hash : 'x';")
    assert flows("el.innerHTML = location.hash || 'padrão';")


def test_callbacks_on_tainted_arrays():
    assert flows("location.search.split('&').forEach(function (p) { el.innerHTML = p; });")


# ------------------------------------------------------------ fluxos negativos

def test_source_without_sink():
    result = analyze_script("var a = location.hash; console.log(a);")
    assert result.sources and not result.flows


def test_sink_without_source():
    assert not analyze_script("var a = compute(); el.innerHTML = a;").flows or not flows("var a = 1; el.innerHTML = a;")


def test_source_and_sink_without_relation():
    code = "var a = location.hash; var b = 'fixo'; console.log(a); el.innerHTML = b;"
    result = analyze_script(code)
    assert result.sources and result.sinks and not result.flows


@pytest.mark.parametrize("code", [
    "el.textContent = location.hash;", "el.innerText = location.search;",
    "el.appendChild(document.createTextNode(location.hash));", "el.nodeValue = location.hash;"])
def test_safe_text_apis_have_no_findings(code):
    result = analyze_script(code)
    assert not flows(code) and result.safe_uses and not result.flows


def test_timer_with_function_callback_is_not_a_sink():
    for code in ("setTimeout(function () { go(location.hash); }, 10);", "setTimeout(() => go(), 10);",
                 "function f() {} setTimeout(f, 10); setInterval(f, 5);"):
        assert not flows(code)
    assert flows("setTimeout(location.hash, 10);")


def test_common_navigation_has_no_finding():
    for code in ("location.href = '/busca?q=' + location.search;", "location.href = '/home';",
                 "location.assign('https://example.com/' + location.hash);", "location.replace('/login');"):
        assert not flows(code)
    result = analyze_script("location.href = '/busca?q=' + location.search;")
    assert result.flows[0]["classification"] == "navigation"


def test_navigation_without_constant_prefix_is_low_confidence():
    found = flows("location.href = location.hash.slice(1);")
    assert found[0]["confidence"] == "LOW"


def test_unrelated_event_data_is_not_a_source():
    assert not flows("function h(e) { el.innerHTML = e.data; } h({ data: 'x' });")


def test_numeric_conversion_removes_taint():
    assert not flows("el.innerHTML = parseInt(location.hash.slice(1), 10);")
    assert not flows("el.innerHTML = Number(location.search);")
    assert not flows("el.innerHTML = location.hash.length;")


# --------------------------------------------------------------- sanitização

def test_known_library_sanitizer_recognized():
    result = analyze_script("el.innerHTML = DOMPurify.sanitize(location.hash);")
    assert not flows("el.innerHTML = DOMPurify.sanitize(location.hash);")
    assert result.flows[0]["classification"] == "sanitized"
    assert result.sanitizations[0]["function"] == "DOMPurify.sanitize" and result.sanitizations[0]["sink"] == "innerHTML"
    assert result.sanitizations[0]["outcome"] == "adequada" and result.sanitizations[0]["variable"]


def test_sanitizer_applied_before_sink_via_variable():
    assert not flows("var clean = DOMPurify.sanitize(location.hash); el.innerHTML = clean;")


def test_sanitizer_applied_to_a_different_variable_does_not_help():
    code = "var a = location.hash; var b = DOMPurify.sanitize(a); el.innerHTML = a;"
    assert flows(code)


def test_unknown_sanitizer_name_is_not_trusted():
    code = "el.innerHTML = sanitize(location.hash);"
    found = flows(code)
    assert found and found[0]["confidence"] == "LOW"
    assert any("não analisada" in n for n in found[0]["notes"])


def test_local_function_named_sanitize_without_behavior():
    code = "function sanitize(s) { return s; }\nel.innerHTML = sanitize(location.hash);"
    found = flows(code)
    assert found and found[0]["confidence"] == "HIGH"


@pytest.mark.parametrize("name", ["escape", "encode", "clean", "escapeHtml"])
def test_names_alone_never_prove_safety(name):
    assert flows(f"function {name}(s) {{ return s.trim(); }}\nel.innerHTML = {name}(location.hash);")


def test_manual_html_escaping_is_recognized_by_behavior():
    code = ("function esc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')"
            ".replace(/\"/g, '&quot;').replace(/'/g, '&#39;'); }\nel.innerHTML = esc(location.hash);")
    result = analyze_script(code)
    assert not flows(code) and result.flows[0]["classification"] == "sanitized"


def test_escaping_with_entity_map_recognized():
    code = ("var m = {'<': '&lt;', '>': '&gt;', '&': '&amp;', '\"': '&quot;', \"'\": '&#39;'};\n"
            "el.innerHTML = location.hash.replace(/[<>&\"']/g, function (c) { return m[c]; });")
    assert not flows(code)


def test_partial_escaping_is_inadequate():
    found = flows("el.innerHTML = location.hash.replace(/</g, '&lt;');")
    assert found and found[0]["confidence"] == "MEDIUM" and "inadequada" in found[0]["sanitization_adequacy"]
    code = ("el.innerHTML = location.hash.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');")
    found = flows(code)  # sem escapar aspas: serve a texto, não a atributos
    assert found and found[0]["confidence"] == "LOW"


def test_non_global_replace_is_not_a_sanitizer():
    assert flows("el.innerHTML = location.hash.replace('<', '&lt;').replace('>', '&gt;');")


def test_html_escaping_inadequate_for_javascript_context():
    code = "eval(location.hash.replace(/[<>&\"']/g, '')); eval(DOMPurify.sanitize(location.hash));"
    found = flows(code)
    assert any(f["sanitization_adequacy"] == "inadequada ao contexto JavaScript" for f in found)
    assert flows("eval(DOMPurify.sanitize(location.hash));")


def test_url_encoding_is_inadequate_for_html_via_encodeURI_but_fine_for_component():
    assert flows("el.innerHTML = encodeURI(location.hash);")
    assert not flows("el.innerHTML = encodeURIComponent(location.hash);")
    assert not flows("location.href = encodeURIComponent(location.hash);")


def test_decoding_after_sanitizing_restores_risk():
    assert flows("el.innerHTML = decodeURIComponent(encodeURIComponent(location.hash));")


def test_locally_shadowed_library_name_is_not_a_sanitizer():
    assert flows("var DOMPurify = { sanitize: function (x) { return x; } };\nel.innerHTML = DOMPurify.sanitize(location.hash);")


# ---------------------------------------------------------------- limitações

def test_unparseable_script_reports_error_without_raising():
    result = analyze_script("el.innerHTML = ;; ((( location.hash")
    assert result.parse_errors


def test_unknown_calls_are_recorded_as_limitation():
    result = analyze_script("el.innerHTML = other(location.hash);")
    assert any("não analisadas" in x for x in result.limitations)


def test_minified_code_noted():
    code = "var a=location.hash;" + "var x=1;" * 400 + "el.innerHTML=a;"
    result = analyze_script(code)
    assert any("minificado" in x for x in result.limitations) and result.flows


def test_analysis_time_limit_is_controlled():
    result = analyze_script("var a = location.hash;" + "a = a + 'x';" * 2000, deadline=0.0, clock=lambda: 1.0)
    assert any("tempo" in x for x in result.limitations)


def test_token_limit_marks_failure():
    result = analyze_script("a = 1;" * 100, max_tokens=10)
    assert result.failed and result.parse_errors


# --------------------------------------------------------------- coleta (HTTP)

def site(server, pages):
    def app(path):
        item = pages.get(path.split("?")[0])
        if item is None:
            return 404, HTML, b"nao"
        if isinstance(item, str):
            return 200, HTML, item.encode()
        status, headers, body = item
        return status, headers, body if isinstance(body, bytes) else body.encode()
    server.app(app)


def run_dom(server, start="/", **kw):
    config = cfg(**kw)
    report = Runner(config, modules=[DomXssModule()]).run(server.url + start)
    return report, report.module_details.get("dom", {})


def page(*scripts, extra=""):
    return "<html><body>" + "".join(scripts) + extra + "</body></html>"


def test_inline_script_extracted_with_location(server):
    site(server, {"/": page('<script>\nvar x = location.hash;\nel.innerHTML = x;\n</script>')})
    report, dom = run_dom(server)
    assert dom["summary"]["inline_scripts_analyzed"] == 1 and len(report.findings) == 1
    finding = report.findings[0]
    assert finding.id.startswith("DOM") and finding.category == "DOM_XSS" and finding.status is Status.POTENTIAL
    assert dom["flows"][0]["sink"]["line"] == 3


def test_inline_script_with_attributes_empty_and_json_blocks(server):
    site(server, {"/": page('<script type="text/javascript" defer>el.innerHTML = location.hash;</script>',
                            "<script></script>", '<script type="application/json">{"a": "location.hash"}</script>',
                            '<script type="text/template">el.innerHTML = location.hash</script>')})
    report, dom = run_dom(server)
    assert dom["summary"]["inline_scripts_analyzed"] == 1 and dom["summary"]["scripts_ignored"] == 3
    reasons = " ".join(s["reason"] or "" for s in dom["scripts"])
    assert "vazio" in reasons and "não é JavaScript" in reasons


def test_external_script_same_origin_collected_and_relative_resolution(server):
    site(server, {"/dir/p": page('<script src="../js/app.js"></script>', '<script src="lib.js?v=1"></script>'),
                  "/js/app.js": (200, JS, "el.innerHTML = location.hash;"),
                  "/dir/lib.js": (200, JS, "var ok = 1;")})
    report, dom = run_dom(server, "/dir/p")
    assert sorted(r for r in server.requested if r.endswith(".js") or ".js?" in r) == ["/dir/lib.js?v=1", "/js/app.js"]
    assert dom["summary"]["external_scripts_analyzed"] == 2 and len(report.findings) == 1
    assert report.findings[0].url.endswith("/dir/p") and "/js/app.js" in report.findings[0].target


def test_external_scripts_from_other_origins_not_requested(server):
    port = server.url.rsplit(":", 1)[1]
    site(server, {"/": page('<script src="http://example.com/x.js"></script>',
                            f'<script src="http://localhost:{port}/y.js"></script>',
                            '<script src="//cdn.example.org/z.js"></script>',
                            '<script src="javascript:alert(1)"></script>', '<script src="data:text/javascript,1"></script>',
                            f'<script src="https://127.0.0.1:{port}/s.js"></script>', '<script src="ftp://x/a.js"></script>')})
    _, dom = run_dom(server)
    assert server.requested == ["/"]
    assert dom["summary"]["scripts_ignored"] == 7 and dom["summary"]["external_requests"] == 0
    assert all("não requisitado" in s["reason"] for s in dom["scripts"])


def test_duplicate_scripts_analyzed_once(server):
    inline = '<script>el.innerHTML = location.hash;</script>'
    site(server, {"/": page('<script src="/a.js"></script>', '<script src="/a.js"></script>', inline, inline,
                            '<a href="/b">b</a>'), "/a.js": (200, JS, "var z = 1;")})
    _, dom = run_dom(server)
    assert server.requested.count("/a.js") == 1
    assert dom["summary"]["external_scripts_analyzed"] == 1 and dom["summary"]["inline_scripts_analyzed"] == 1


def test_html_served_as_script_is_not_analyzed(server):
    site(server, {"/": page('<script src="/a.js"></script>', '<script src="/b.js"></script>',
                            '<script src="/c.js"></script>', '<script src="/d.js"></script>'),
                  "/a.js": (200, HTML, "<html>el.innerHTML = location.hash</html>"),
                  "/b.js": (200, JS, "<html>erro</html>"),
                  "/c.js": (200, [("Content-Type", "application/json")], '{"a":1}'),
                  "/d.js": (404, JS, "el.innerHTML = location.hash;")})
    report, dom = run_dom(server)
    assert dom["summary"]["external_scripts_analyzed"] == 0 and dom["summary"]["scripts_ignored"] == 4 and not report.findings


def test_script_without_js_extension_but_js_content_type(server):
    site(server, {"/": page('<script src="/bundle"></script>'), "/bundle": (200, JS, "el.innerHTML = location.hash;")})
    report, _ = run_dom(server)
    assert len(report.findings) == 1


def test_script_size_limit(server):
    site(server, {"/": page('<script src="/big.js"></script>', "<script>" + "var a = 1;" * 300 + "</script>"),
                  "/big.js": (200, JS, "var a = 1;" * 300)})
    _, dom = run_dom(server, max_dom_script_size=1024)
    assert dom["summary"]["scripts_ignored"] == 2 and dom["summary"]["inline_scripts_analyzed"] == 0


def test_total_size_limit(server):
    body = "var a = 1;" * 80
    site(server, {"/": page(*[f"<script>{body}{i}</script>" for i in range(5)])})
    report, dom = run_dom(server, max_dom_total_size=2048)
    assert dom["summary"]["inline_scripts_analyzed"] < 5 and any("bytes" in x for x in dom["limits_reached"])
    assert report.executed_modules == ["dom"]


def test_script_count_limit(server):
    site(server, {"/": page(*[f'<script src="/s{i}.js"></script>' for i in range(6)]),
                  **{f"/s{i}.js": (200, JS, f"var a{i} = 1;") for i in range(6)}})
    _, dom = run_dom(server, max_dom_scripts=3)
    assert dom["summary"]["external_scripts_analyzed"] == 3 and len(server.requested) == 4
    assert any("3 scripts" in x for x in dom["limits_reached"])


def test_global_request_budget_respected(server):
    site(server, {"/": page(*[f'<script src="/s{i}.js"></script>' for i in range(6)]),
                  **{f"/s{i}.js": (200, JS, f"var a{i} = 1;") for i in range(6)}})
    report, dom = run_dom(server, max_requests=3)
    assert report.requests_made == 3 and any("orçamento" in x for x in dom["limits_reached"])


def test_findings_limit(server):
    scripts = [f"<script>el.innerHTML = location.hash + '{i}';</script>" for i in range(6)]
    site(server, {"/": page(*scripts)})
    report, dom = run_dom(server, max_dom_findings=2)
    assert len(report.findings) == 2 and any("findings" in x for x in dom["limits_reached"])


def test_failure_in_one_script_does_not_stop_others(server):
    site(server, {"/": page('<script>var a = "aberta;</script>', '<script>el.innerHTML = location.hash;</script>',
                            '<script src="/ok.js"></script>'), "/ok.js": (200, JS, "document.write(location.search);")})
    report, dom = run_dom(server)
    assert len(report.findings) == 2
    assert dom["summary"]["scripts_with_parse_errors"] == 1
    assert any(e["kind"] == "parse_error" for e in report.errors)


def test_external_fetch_error_recorded(server):
    site(server, {"/": page('<script src="/missing.js"></script>', '<script>el.innerHTML = location.hash;</script>')})
    report, dom = run_dom(server)
    assert len(report.findings) == 1 and dom["summary"]["scripts_ignored"] == 1  # HTTP 404 ignorado


def test_non_html_page_is_not_collected(server):
    site(server, {"/": (200, [("Content-Type", "application/json")], '{"a": "<script>el.innerHTML=location.hash</script>"}')})
    report, dom = run_dom(server)
    assert not report.findings and dom["ignored_pages"]


def test_script_inside_base_href_out_of_scope_ignored(server):
    site(server, {"/": '<base href="http://example.com/"><script src="x.js"></script>', "/x.js": (200, JS, "var a;")})
    run_dom(server)
    assert "/x.js" in server.requested  # <base> fora do escopo é descartado


# -------------------------------------------------------- findings/scorer

def test_finding_fields_and_scoring(server):
    site(server, {"/": page('<script>el.innerHTML = location.hash;</script>')})
    report, dom = run_dom(server)
    finding = report.findings[0]
    assert finding.confidence is Confidence.HIGH and finding.status is Status.POTENTIAL
    assert finding.score >= 6.0 and finding.severity.value in ("MEDIUM", "HIGH", "CRITICAL")
    assert finding.parameter == "location.hash" and finding.recommendation and finding.references
    details = finding.evidence.details
    assert details["flow_path"] == ["location.hash", "innerHTML"] and details["source"]["category"] == "url"
    assert details["sink"]["snippet"] and details["limitations"]
    assert report.preliminary_score == finding.score or report.preliminary_score >= finding.score
    assert report.most_vulnerable_target["finding_ids"] == [finding.id]
    json.dumps(report.to_dict())


def test_low_confidence_is_capped_by_scorer(server):
    site(server, {"/": page("<script>el.innerHTML = sanitize(location.hash);</script>")})
    report, _ = run_dom(server)
    assert report.findings[0].confidence is Confidence.LOW and report.findings[0].score <= 3.9


def test_nothing_is_ever_confirmed(server):
    site(server, {"/": page("<script>el.innerHTML = location.hash; eval(location.search);</script>")})
    report, _ = run_dom(server)
    assert report.findings and all(f.status is not Status.CONFIRMED for f in report.findings)


def test_safe_page_has_no_findings_and_notes_limits(server):
    site(server, {"/": page("<script>el.textContent = location.hash;</script>")})
    report, dom = run_dom(server)
    assert not report.findings and dom["safe_sink_uses"]
    assert any("ausência de achados" in x for x in report.limitations)


# ------------------------------------------------------------ integração

def run_cli(server, tmp_path, *extra, start="/"):
    out = tmp_path / "r.json"
    code = cli.main(["scan", server.url + start, "--allow-local", "--no-color", "--output", str(out), *extra])
    return code, json.loads(out.read_text())


LAB = {"/": page('<script>var q = location.search; el.innerHTML = q;</script>', '<a href="/p2">p2</a>'),
       "/p2": page('<script src="/p2.js"></script>'),
       "/p2.js": (200, JS, "document.write(location.hash);")}


def test_cli_dom_module_only_runs_dom(server, tmp_path):
    site(server, LAB)
    code, data = run_cli(server, tmp_path, "--module", "dom")
    assert code == 0 and data["executed_modules"] == ["dom"]
    assert [f["id"][:3] for f in data["findings"]] == ["DOM"]
    assert set(server.requested) == {"/"}  # sem crawler: somente a página inicial (autônomo)
    assert {"summary", "scripts", "sources", "sinks", "flows", "sanitizations", "limitations"} <= set(data["module_details"]["dom"])


def test_cli_all_uses_crawler_pages(server, tmp_path):
    site(server, LAB)
    code, data = run_cli(server, tmp_path, "--module", "all")
    assert code == 0 and "dom" in data["executed_modules"] and "crawl" in data["executed_modules"]
    dom = data["module_details"]["dom"]
    assert dom["summary"]["pages_examined"] == 2 and len(data["findings"]) >= 2
    assert sum(1 for f in data["findings"] if f["id"].startswith("DOM")) == 2
    assert server.requested.count("/p2.js") == 1 and server.requested.count("/p2") == 1


def test_dom_flags_reach_config(server, tmp_path):
    site(server, LAB)
    code, data = run_cli(server, tmp_path, "--module", "dom", "--dom-scripts", "5", "--dom-findings", "7",
                         "--dom-time", "9", "--dom-script-size", "4096", "--dom-total-size", "9000",
                         "--dom-ast-nodes", "5000")
    assert data["config"]["max_dom_scripts"] == 5 and data["config"]["max_dom_findings"] == 7
    assert data["config"]["max_dom_ast_nodes"] == 5000


def test_cli_rejects_invalid_dom_limits(server):
    assert cli.main(["scan", server.url, "--allow-local", "--dom-scripts", "0"]) == cli.EXIT_USAGE
    assert cli.main(["scan", server.url, "--allow-local", "--dom-time", "0"]) == cli.EXIT_USAGE


@pytest.mark.parametrize("field,value", [("max_dom_scripts", 0), ("max_dom_script_size", 10), ("max_dom_total_size", 10),
                                          ("max_dom_analysis_time", 0), ("max_dom_findings", 0), ("max_dom_ast_nodes", 5)])
def test_config_validation(field, value):
    with pytest.raises(ValueError):
        ScanConfig(**{field: value})


def test_available_modules_and_default_runner():
    assert "dom" in AVAILABLE_MODULES
    assert [m.name for m in Runner(ScanConfig()).modules] == ["headers", "xss"]


def test_dom_failure_does_not_stop_other_modules(server, monkeypatch):
    site(server, LAB)

    def boom(self, fetch):
        raise RuntimeError("falha simulada")
    monkeypatch.setattr(DomXssModule, "analyze", boom)
    report = Runner(cfg(), modules=[AVAILABLE_MODULES["headers"](), DomXssModule()]).run(server.url + "/")
    assert report.executed_modules == ["headers"]
    assert any(e["source"] == "dom" and e["kind"] == "module_error" for e in report.errors)


def test_terminal_report_shows_dom_sections(server):
    site(server, {"/": page("<script>var a = location.hash; el.innerHTML = a; el2.textContent = a;</script>",
                            "<script>el.innerHTML = DOMPurify.sanitize(location.search);</script>",
                            '<script src="http://example.com/x.js"></script>')})
    report = Runner(cfg(), modules=[DomXssModule()]).run(server.url + "/")
    text = render_terminal(report)
    for needle in ("DOM XSS: análise estática", "scripts inline analisados=2", "ignorados=1", "source location.hash",
                   "sink innerHTML", "fluxo POTENCIAL", "location.hash → a → innerHTML", "sanitização DOMPurify.sanitize",
                   "API segura textContent", "DOM-001", "fluxo: location.hash"):
        assert needle in text, needle


def test_json_written_before_terminal_and_broken_pipe(server, tmp_path, monkeypatch, capsys):
    site(server, LAB)

    def pipe(*args, **kwargs):
        assert (tmp_path / "r.json").exists()
        raise BrokenPipeError
    monkeypatch.setattr(cli, "render_terminal", pipe)
    monkeypatch.setattr(cli, "_discard_stdout", lambda: None)
    code = cli.main(["scan", server.url, "--module", "dom", "--allow-local", "--output", str(tmp_path / "r.json")])
    assert code == cli.EXIT_OK and "Traceback" not in capsys.readouterr().err
    assert json.loads((tmp_path / "r.json").read_text())["executed_modules"] == ["dom"]


def test_compatibility_with_previous_modules(server, tmp_path):
    site(server, {"/": page("<script>el.innerHTML = location.hash;</script>", "<p>x</p>")})
    code, data = run_cli(server, tmp_path, "--module", "headers", "--module", "dom")
    assert data["executed_modules"] == ["headers", "dom"]
    assert {f["id"][:3] for f in data["findings"]} >= {"HDR", "DOM"}


def test_blocked_target_without_allow_local():
    report = Runner(ScanConfig(), modules=[DomXssModule()]).run("http://127.0.0.1:5000/")
    assert report.executed_modules == [] and report.errors[0]["kind"] == "blocked_target"


def test_previous_test_modules_still_present():
    from pathlib import Path
    here = Path(__file__).parent
    for name in ("test_headers", "test_operation", "test_redirects", "test_reflection", "test_runner", "test_scorer",
                 "test_sensitive_actions", "test_validators", "test_architecture", "test_crawler"):
        assert (here / f"{name}.py").exists(), name
