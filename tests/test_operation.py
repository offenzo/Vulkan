"""Operação: saída no terminal, pipe fechado, gravação atômica do JSON, ritmo e sobrecarga."""
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

import cli
import core.reporter as reporter
from config import ScanConfig
from core.models import ScanReport
from core.reflection_check import ReflectionModule
from core.reporter import export_json
from core.runner import Runner
from utils.http_client import HTTPClient

ROOT = Path(__file__).resolve().parent.parent
HTML = [("Content-Type", "text/html")]
LOCAL = ScanConfig(allow_local=True)


def minimal_report():
    return ScanReport(target_url="http://x.test/", started_at="t", config={}, requested_modules=[])


class ClosedPipe:
    """stdout cujo leitor já fechou o pipe."""
    encoding = "utf-8"

    def isatty(self):
        return False

    def write(self, text):
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self):
        raise BrokenPipeError(32, "Broken pipe")

    def fileno(self):
        raise io.UnsupportedOperation("fileno")


def test_json_is_written_before_terminal_output(server, tmp_path, monkeypatch):
    server.route("/", headers=HTML, body=b"<p>x</p>")
    out, seen = tmp_path / "r.json", {}
    original = cli.render_terminal

    def spy(report, color=False):
        seen["exists"] = out.exists()
        seen["target"] = json.loads(out.read_text(encoding="utf-8"))["target_url"]
        return original(report, color)

    monkeypatch.setattr(cli, "render_terminal", spy)
    assert cli.main(["scan", server.url, "--allow-local", "--output", str(out)]) == 0
    assert seen["exists"] and seen["target"].startswith("http://127.0.0.1")


def test_closed_pipe_keeps_json_and_exit_code(server, tmp_path, monkeypatch, capsys):
    server.route("/", headers=HTML, body=b"<p>x</p>")
    out = tmp_path / "r.json"
    monkeypatch.setattr(sys, "stdout", ClosedPipe())
    code = cli.main(["scan", server.url, "--allow-local", "--output", str(out)])
    assert code == 0
    assert json.loads(out.read_text(encoding="utf-8"))["executed_modules"]
    assert "Traceback" not in capsys.readouterr().err


def test_real_pipe_closed_early(server, tmp_path):
    """Reproduz `cli.py scan URL --output f | head`: o leitor sai antes de qualquer escrita."""
    server.route("/", headers=HTML, body=b"<p>x</p>", delay=0.5)
    out = tmp_path / "r.json"
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "cli.py"), "scan", server.url, "--allow-local", "--output", str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=ROOT,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    proc.stdout.close()  # nenhum leitor: a escrita falhará com EPIPE
    error = proc.stderr.read()
    assert proc.wait(timeout=60) == 0
    assert "Traceback" not in error and "BrokenPipe" not in error
    assert json.loads(out.read_text(encoding="utf-8"))["http_status"] == 200


def test_export_success_is_valid_private_and_leaves_no_temp(tmp_path):
    path = tmp_path / "r.json"
    export_json(minimal_report(), str(path))
    assert json.loads(path.read_text(encoding="utf-8"))["target_url"] == "http://x.test/"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == ["r.json"]


def test_export_failure_keeps_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "r.json"
    path.write_text('{"anterior": true}', encoding="utf-8")

    def broken(src, dst):
        raise OSError("falha simulada")

    monkeypatch.setattr(reporter.os, "replace", broken)
    with pytest.raises(OSError):
        export_json(minimal_report(), str(path))
    assert json.loads(path.read_text(encoding="utf-8")) == {"anterior": True}
    assert os.listdir(tmp_path) == ["r.json"]  # arquivo temporário removido


def test_export_to_missing_directory_is_reported(server, tmp_path, capsys):
    server.route("/", headers=HTML, body=b"<p>x</p>")
    assert cli.main(["scan", server.url, "--allow-local", "--output", str(tmp_path / "no" / "r.json")]) == 3
    captured = capsys.readouterr()
    assert "não foi possível gravar" in captured.err and "Pontuação" in captured.out


def test_request_interval_is_respected(server):
    server.route("/", headers=HTML, body=b"ok")
    client = HTTPClient(ScanConfig(allow_local=True, request_interval=0.3))
    start = time.monotonic()
    client.fetch(server.url)
    client.fetch(server.url)
    assert time.monotonic() - start >= 0.29


@pytest.mark.parametrize("status", [429, 503])
def test_overload_stops_probing(server, status):
    base = "/?q=1&b=2&c=3"
    server.app(lambda path: (200 if path == base else status, HTML, b"<p>x</p>"))
    report = Runner(LOCAL, modules=[ReflectionModule()]).run(server.url + base)
    data = report.module_details["xss"]
    assert data["counts"]["inconclusive"] == 1 and data["counts"]["not_tested"] == 2
    assert any("sobrecarga" in x for x in data["limits_reached"])
    assert len(server.requested) == 2 and not report.findings  # base + um único probe


def test_config_validation_for_new_options():
    for options in ({"request_interval": -1}, {"allowed_routes": ("abc",)}, {"blocked_routes": ("/a b",)}):
        with pytest.raises(ValueError):
            ScanConfig(**options)
    assert ScanConfig(blocked_routes=("/admin/*",)).to_dict()["blocked_routes"] == ["/admin/*"]
