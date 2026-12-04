import pytest

from core import headers_check as h
from core.models import Confidence, Severity, Status
from tests.conftest import make_response
from utils.http_client import FetchResult

GOOD_CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"


def run(headers=(), **kw):
    return h.HeadersModule().analyze(FetchResult([make_response(headers, **kw)])).findings


def by_cause(findings, cause):
    return [f for f in findings if f.root_cause == cause]


def csp(value):
    return h.check_csp(make_response([("Content-Security-Policy", value)]))


def test_missing_headers():
    found = run()
    for cause in ("csp-absent", "nosniff", "clickjacking", "referrer-policy", "hsts"):
        assert by_cause(found, cause), cause
    assert by_cause(found, "csp-absent")[0].severity is Severity.MEDIUM


def test_correct_configuration():
    found = run([("Content-Security-Policy", GOOD_CSP), ("X-Content-Type-Options", "nosniff"),
                 ("Referrer-Policy", "strict-origin-when-cross-origin"),
                 ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")])
    assert not [f for f in found if f.status in (Status.CONFIRMED, Status.POTENTIAL)]


@pytest.mark.parametrize("value,cause", [
    ("script-src 'unsafe-inline'", "csp-unsafe-inline"),
    ("script-src 'unsafe-eval'", "csp-unsafe-eval"),
    ("default-src *", "csp-broad-script"),
    ("default-src *", "csp-broad-default"),
    ("script-src https:", "csp-broad-script"),
    ("img-src 'self'", "csp-no-script-restriction"),
    ("script-src self", "csp-syntax"),
    ("script-src 'self'", "csp-base-uri"),
    ("script-src 'self'", "csp-incomplete"),
])
def test_csp_weaknesses(value, cause):
    found = by_cause(csp(value), cause)
    assert found and found[0].severity is not Severity.CRITICAL


@pytest.mark.parametrize("extra", ["'nonce-abc'", "'sha256-abc='", "'strict-dynamic'"])
def test_unsafe_inline_neutralized(extra):
    found = by_cause(csp(f"script-src 'unsafe-inline' {extra}"), "csp-unsafe-inline")
    assert found[0].status is Status.INFORMATIONAL


def test_second_policy_restricts():
    found = h.check_csp(make_response([("Content-Security-Policy", "script-src 'unsafe-inline'"),
                                       ("Content-Security-Policy", "script-src 'self'")]))
    assert by_cause(found, "csp-unsafe-inline")[0].status is Status.INFORMATIONAL


def test_report_only_and_meta():
    assert by_cause(h.check_csp(make_response([("Content-Security-Policy-Report-Only", GOOD_CSP)])), "csp-absent")
    body = f'<html><head><meta http-equiv="Content-Security-Policy" content="{GOOD_CSP}"></head></html>'.encode()
    assert not by_cause(h.check_csp(make_response(body=body)), "csp-absent")
    # frame-ancestors em <meta> não protege
    assert h.check_clickjacking(make_response(body=body))[0].status is Status.POTENTIAL


@pytest.mark.parametrize("value", ["frame-ancestors 'none'", "frame-ancestors 'self'"])
def test_frame_ancestors_prevents_false_positive(value):
    result = h.check_clickjacking(make_response([("Content-Security-Policy", value)]))
    assert result[0].status is Status.NOT_VULNERABLE and result[0].score == 0


@pytest.mark.parametrize("headers,status", [
    ([("X-Frame-Options", "DENY")], Status.NOT_VULNERABLE),
    ([("X-Frame-Options", "sameorigin")], Status.NOT_VULNERABLE),
    ([("X-Frame-Options", "ALLOW-FROM https://a.com")], Status.POTENTIAL),
    ([("X-Frame-Options", "DENY"), ("Content-Security-Policy", "frame-ancestors *")], Status.POTENTIAL),
])
def test_x_frame_options(headers, status):
    assert h.check_clickjacking(make_response(headers))[0].status is status


def test_nosniff_incorrect():
    assert h.check_nosniff(make_response([("X-Content-Type-Options", "sniff")]))[0].status is Status.CONFIRMED


def test_referrer():
    assert h.check_referrer(make_response([("Referrer-Policy", "unsafe-url")]))[0].status is Status.CONFIRMED
    assert h.check_referrer(make_response())[0].status is Status.INFORMATIONAL
    fallback = make_response([("Referrer-Policy", "unsafe-url, strict-origin")])
    assert h.check_referrer(fallback)[0].status is Status.NOT_VULNERABLE


def test_hsts_context():
    assert h.check_hsts(make_response(url="http://example.com/"))[0].status is Status.INFORMATIONAL
    assert h.check_hsts(make_response(url="https://127.0.0.1/"))[0].status is Status.INFORMATIONAL
    short = h.check_hsts(make_response([("Strict-Transport-Security", "max-age=60")]))
    assert short[0].status is Status.POTENTIAL
    assert all(f.status is Status.INFORMATIONAL for f in short[1:])
    bad = h.check_hsts(make_response([("Strict-Transport-Security", "includeSubDomains")]))
    assert bad[0].title == "HSTS inválido"


@pytest.mark.parametrize("headers", [[], [("X-XSS-Protection", "1; mode=block")]])
def test_xss_protection_is_legacy_note(headers):
    f = h.check_xss_protection(make_response(headers))[0]
    assert f.status is Status.INFORMATIONAL and f.score == 0


def test_redirect_and_non_html_skip_document_checks():
    assert not by_cause(run(status=302), "csp-absent")
    assert not by_cause(run([("Content-Type", "application/json")]), "csp-absent")


def test_error_page_is_not_confirmed():
    assert not [f for f in run(status=500) if f.status is Status.CONFIRMED]


def cookie(header, url="https://example.com/"):
    return h.analyze_cookie(make_response(url=url), h.parse_cookie(header))


@pytest.mark.parametrize("attr", ["HttpOnly", "Secure", "SameSite"])
def test_session_cookie_missing_attribute(attr):
    flags = [x for x in ("HttpOnly", "Secure", "SameSite=Lax") if not x.startswith(attr)]
    found = cookie("sessionid=abc; " + "; ".join(flags))
    assert [f.root_cause for f in found] == [f"cookie:sessionid:{attr}"]
    assert found[0].status is Status.POTENTIAL and found[0].confidence is Confidence.MEDIUM


def test_cookie_purposes():
    assert h.classify_cookie("PHPSESSID") == "session"
    assert h.classify_cookie("auth_token") == "auth"
    assert h.classify_cookie("csrftoken") == "csrf"
    assert h.classify_cookie("theme") == "preference"
    assert h.classify_cookie("residence") == "unknown"
    assert h.classify_cookie("author") == "unknown"
    assert all(f.status is Status.INFORMATIONAL for f in cookie("theme=dark"))
    assert all(f.confidence is Confidence.LOW and f.status is not Status.CONFIRMED for f in cookie("xyz=1"))


def test_secure_over_http_is_not_confirmed():
    found = cookie("sessionid=a; HttpOnly; SameSite=Lax", "http://example.com/")
    assert [f.status for f in found] == [Status.INFORMATIONAL]


def test_samesite_none_without_secure():
    found = cookie("a=1; HttpOnly; SameSite=None")
    assert [f.status for f in found] == [Status.CONFIRMED]


def test_cookie_value_never_leaks():
    found = cookie("sessionid=TOPSECRET123")
    assert "TOPSECRET123" not in str([f.to_dict() for f in found])


def test_deleted_cookie_ignored():
    assert not [f for f in run([("Set-Cookie", "sessionid=; Max-Age=0")]) if f.category == h.CAT_COOKIES]


def test_context_raises_score():
    plain = h.check_clickjacking(make_response())[0]
    login = h.check_clickjacking(make_response(body=b'<form><input name=p type="password"></form>'))[0]
    session = h.check_clickjacking(make_response([("Set-Cookie", "sessionid=a")]))[0]
    assert plain.score < login.score == session.score
