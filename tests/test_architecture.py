"""Regressão arquitetural: ciclos de importação, módulos da raiz e utilitários."""
import ast
import pathlib
import subprocess
import sys

import cli
from config import ScanConfig
from utils.helpers import clean_text, decode_body

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGES = ("core", "utils")


def _graph():
    graph = {}
    for package in PACKAGES:
        for path in (ROOT / package).glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            deps = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
                    and n.module and n.module.split(".")[0] in PACKAGES}
            graph[f"{package}.{path.stem}"] = deps
    return graph


def test_no_circular_imports():
    graph, state = _graph(), {}

    def visit(node, trail):
        assert state.get(node) != 1, f"ciclo: {' -> '.join(trail + [node])}"
        if state.get(node) == 2:
            return
        state[node] = 1
        for dep in graph.get(node, ()):
            visit(dep, trail + [node])
        state[node] = 2

    for module in graph:
        visit(module, [])


def test_utils_do_not_depend_on_core():
    assert not [m for m, deps in _graph().items()
                if m.startswith("utils.") and any(d.startswith("core.") for d in deps)]


def test_root_only_has_entrypoint_and_config():
    assert {p.name for p in ROOT.glob("*.py")} == {"cli.py", "config.py"}


def test_helpers():
    assert clean_text("a\x1b[2Jb") == "a?[2Jb"
    assert decode_body("ação".encode("latin-1"), "text/html; charset=latin-1", 100) == "ação"
    assert decode_body(b"ok", "text/html; charset=inexistente", 100) == "ok"
    assert decode_body(b"abcdef", "", 3) == "abc"


def test_reporter_keeps_public_clean():
    from core.reporter import clean
    assert clean("x\x07") == "x?"


def test_broken_pipe_exits_quietly(server):
    server.route("/", headers=[("Content-Type", "text/html")], body=b"<p>x</p>")
    code = ("import sys,os;sys.path.insert(0,%r);import cli;"
            "os.close(1);sys.exit(cli.main(['scan',%r,'--allow-local','--module','headers']))"
            % (str(ROOT), server.url))
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert "Traceback" not in result.stderr and "BrokenPipe" not in result.stderr


def test_old_and_new_imports_are_the_same_objects():
    import core.reflection_check as old
    import core.sensitive_actions as new
    assert old.sensitive_words is new.sensitive_words
    assert old.RoutePolicy is new.RoutePolicy
    from core.reporter import clean  # nome antigo preservado
    from core.html_context import Form, extract_forms  # noqa: F401
    assert clean("x") == "x"


def test_cli_defaults_come_from_scan_config():
    args = cli.build_parser().parse_args(["scan", "http://x.test"])
    defaults = ScanConfig()
    for option, attribute in (("timeout", "connect_timeout"), ("total_timeout", "total_timeout"),
                              ("max_redirects", "max_redirects"), ("max_requests", "max_requests"),
                              ("max_params", "max_parameters"), ("probes_per_param", "max_probes_per_parameter"),
                              ("max_forms", "max_forms"), ("max_fields", "max_fields_per_form"),
                              ("max_html_bytes", "max_html_bytes"), ("max_scan_time", "max_scan_seconds"),
                              ("max_bytes", "max_response_bytes"), ("request_interval", "request_interval")):
        assert getattr(args, option) == getattr(defaults, attribute), option


def test_config_is_json_serializable():
    import json
    config = ScanConfig(allowed_routes=("/a",), blocked_routes=("/b/*",), allowed_redirect_origins=("http://x.test",))
    assert json.loads(json.dumps(config.to_dict()))["allowed_routes"] == ["/a"]
