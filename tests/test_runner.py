import json
import os

import pytest

import cli
from config import ScanConfig
from core.headers_check import HeadersModule
from core.models import ModuleResult
from core.reporter import export_json, render_terminal
from core.runner import Runner
from utils.validators import ValidationError

LOCAL = ScanConfig(allow_local=True)


class Broken:
    name = "broken"

    def analyze(self, fetch):
        raise RuntimeError("boom")


class Empty:
    name = "empty"

    def analyze(self, fetch):
        return ModuleResult()


def test_integration(server):
    server.route("/", headers=[("Content-Type", "text/html"), ("Set-Cookie", "sessionid=SECRET"),
                               ("Set-Cookie", "theme=dark")])
    report = Runner(LOCAL).run(server.url + "/")
    assert report.http_status == 200 and report.executed_modules == ["headers", "xss"]
    assert report.preliminary_score >= 4
    assert report.most_vulnerable_target["target"] == "/"
    ids = [f.id for f in report.findings]
    assert len(ids) == len(set(ids)) and all(ids)
    assert {f.parameter for f in report.findings if f.parameter} == {"sessionid", "theme"}
    assert "SECRET" not in json.dumps(report.to_dict())


def test_module_failure_does_not_stop(server):
    server.route("/")
    report = Runner(LOCAL, modules=[Broken(), HeadersModule()]).run(server.url)
    assert report.executed_modules == ["headers"] and report.findings
    assert report.errors[0]["kind"] == "module_error"


def test_single_check_failure_isolated(server, monkeypatch):
    import core.headers_check as h

    def check_csp(resp):
        raise RuntimeError("boom")

    monkeypatch.setattr(h, "check_csp", check_csp)
    server.route("/")
    report = Runner(LOCAL).run(server.url)
    assert report.findings and report.errors[0]["kind"] == "check_error"


def test_no_findings(server):
    server.route("/")
    report = Runner(LOCAL, modules=[Empty()]).run(server.url)
    assert report.preliminary_score == 0 and report.most_vulnerable_target is None
    assert "Nenhum achado" in render_terminal(report)


@pytest.mark.parametrize("url,kind", [("http://127.0.0.1:1", "blocked_target")])
def test_failed_scan_has_no_score(url, kind):
    report = Runner(ScanConfig()).run(url)
    assert report.preliminary_score is None and report.errors[0]["kind"] == kind


def test_invalid_url():
    with pytest.raises(ValidationError):
        Runner(LOCAL).run("ftp://x")


def test_query_values_redacted(server):
    server.route("/?token=SECRET")
    report = Runner(LOCAL).run(server.url + "/?token=SECRET")
    assert "SECRET" not in json.dumps(report.to_dict())


def test_terminal_injection_and_color(server):
    server.route("/", headers=[("Referrer-Policy", "\x1b[2Jevil")])
    report = Runner(LOCAL).run(server.url)
    assert "\x1b" not in render_terminal(report, color=False)
    assert "\x1b[2J" not in render_terminal(report, color=True)


def test_json_export(server, tmp_path):
    server.route("/")
    path = tmp_path / "r.json"
    export_json(Runner(LOCAL).run(server.url), str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in ("started_at", "target_url", "config", "executed_modules", "http_status", "summary",
                "preliminary_score", "scope", "findings", "recommendations", "most_vulnerable_target", "errors"):
        assert key in data
    assert os.listdir(tmp_path) == ["r.json"]


def test_cli(server, tmp_path, capsys):
    server.route("/")
    out = tmp_path / "r.json"
    assert cli.main(["scan", server.url, "--allow-local", "--module", "headers", "--output", str(out)]) == 0
    assert out.exists() and "Pontuação" in capsys.readouterr().out
    assert cli.main(["scan", server.url]) == 1
    assert cli.main(["scan", "ftp://x"]) == 2
    assert cli.main(["scan", server.url, "--timeout", "0"]) == 2
    assert cli.main(["scan", server.url, "--allow-local", "--output", str(tmp_path / "no" / "r.json")]) == 3
