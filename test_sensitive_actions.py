"""Identificação de ações sensíveis por múltiplos sinais."""
import pytest

import cli
from config import ScanConfig
from core.html_context import extract_forms
from core.reflection_check import ReflectionModule, form_sensitivity, sensitive_words, url_sensitivity
from core.runner import Runner
from core.sensitive_actions import (THRESHOLD, RoutePolicy, assess_element, assess_form, assess_url)
from utils.url_utils import split_url

HTML = [("Content-Type", "text/html")]
ACTION = split_url("http://a.com/f")


def form(html):
    return extract_forms(html)[0][0]


def assess(html, action="http://a.com/f", policy=None):
    return assess_form(form(html), split_url(action), policy)


def test_form_parser_collects_structural_signals():
    f = form('<form id="meuForm" data-confirm="certeza?" aria-label="Apagar"><input name="q">'
             '<button title="Remover" type="submit">Excluir</button><input type="reset" value="Limpar">'
             '<input type="submit" value="Enviar"></form>')
    assert f.texts == ["Excluir", "Enviar"]  # botão reset não envia nada
    assert f.labels == ["Apagar", "Remover"] and f.confirm and "meuForm" in f.ident


@pytest.mark.parametrize("html,action", [
    ("<form><input name=c><button>Excluir conta</button></form>", "http://a.com/f"),
    ("<form><input name=q></form>", "http://a.com/account/delete"),
    ("<form><input type=password name=p></form>", "http://a.com/f"),
    ("<form><input type=hidden name=csrf_token value=x><button>Atualizar</button></form>", "http://a.com/f"),
    ('<form data-confirm="Tem certeza?"><input name=id><button>Salvar</button></form>', "http://a.com/f"),
    ('<form><button formmethod="post">ok</button></form>', "http://a.com/f"),
    ("<form><input type=hidden name=action value=delete><input name=q></form>", "http://a.com/f"),
    ('<form onsubmit="return confirm(1)"><input name=id><input type=submit value="Enviar"></form>', "http://a.com/f"),
])
def test_sensitive_forms_are_blocked(html, action):
    result = assess(html, action)
    assert result.blocked and result.score >= THRESHOLD and result.reason


@pytest.mark.parametrize("html,action", [
    ("<form><input name=q><button>Buscar</button></form>", "http://a.com/search"),
    ("<form><select name=category></select><button>Filtrar</button></form>", "http://a.com/f"),
    ('<form><input name=q><button type="reset">Reset filters</button><button>Search</button></form>', "http://a.com/f"),
    ("<form><input name=q><button>Atualizar</button></form>", "http://a.com/f"),
    ("<form><input name=q><input name=update><button>Atualizar</button></form>", "http://a.com/f"),
])
def test_common_forms_are_not_blocked(html, action):
    assert not assess(html, action).blocked


def test_single_weak_attribute_is_not_conclusive_but_combination_is():
    weak = assess('<form><input name=x><button aria-label="Delete item">OK</button></form>')
    assert 0 < weak.score < THRESHOLD and not weak.blocked
    combined = assess('<form><input name=x><button aria-label="Delete item" data-confirm="?">OK</button></form>')
    assert combined.blocked and len(combined.signals) >= 2


def test_route_lists():
    html = "<form><input name=q></form>"
    assert assess(html, "http://a.com/admin/panel", RoutePolicy(blocked=("/admin/*",))).blocked
    assert assess(html, "http://a.com/admin", RoutePolicy(blocked=("/admin/*",))).blocked
    forced = assess(html, "http://a.com/admin/x", RoutePolicy(blocked=("/admin/*",)))
    assert "lista de bloqueio" in forced.reason and forced.forced
    # rota permitida anula sinais semânticos, mas não os estruturais
    delete = "http://a.com/api/delete-tips"
    assert assess(html, delete).blocked and not assess(html, delete, RoutePolicy(allowed=("/api/delete-tips",))).blocked
    structural = "<form><input type=password name=p></form>"
    assert assess(structural, delete, RoutePolicy(allowed=("/api/delete-tips",))).blocked
    both = RoutePolicy(allowed=("/x",), blocked=("/x",))
    assert assess(html, "http://a.com/x", both).blocked  # bloqueio tem prioridade


@pytest.mark.parametrize("url,blocked", [
    ("http://a.com/logout?next=/", True), ("http://a.com/item?action=delete&q=1", True),
    ("http://a.com/page?csrf_token=x&update=1", True), ("http://a.com/produtos?categoria=livros", False),
    ("http://a.com/item?action=view", False), ("http://a.com/blog/edit-tips?q=1", False),
    ("http://a.com/search?q=delete", False),  # o valor de busca não é uma ação
])
def test_url_assessment(url, blocked):
    assert assess_url(split_url(url)).blocked is blocked


@pytest.mark.parametrize("kwargs,blocked", [
    ({"text": "Excluir"}, True), ({"text": "Ver detalhes"}, False),
    ({"aria_label": "Delete", "data_confirm": True}, True), ({"title": "Remover"}, False),
    ({"text": "Comprar agora", "target": split_url("http://a.com/produtos")}, True),
    ({"text": "Próxima página", "target": split_url("http://a.com/lista?page=2")}, False),
])
def test_element_assessment(kwargs, blocked):
    assert assess_element(**kwargs).blocked is blocked


def test_compatibility_wrappers():
    assert sensitive_words("/user/deleteAccount") == ["delete"]
    assert not sensitive_words("/search", "address")
    assert url_sensitivity(split_url("http://a.com/x/delete")) and not url_sensitivity(split_url("http://a.com/x"))
    parsed = form("<form><input name=q><button>Apagar</button></form>")
    assert form_sensitivity(parsed, ACTION) and not form_sensitivity(form("<form><input name=q></form>"), ACTION)


def test_policy_reaches_the_scanner(server):
    server.app(lambda path: (200, HTML, b"<p>ok</p>"))
    blocked = ScanConfig(allow_local=True, blocked_routes=("/blocked*",))
    report = Runner(blocked, modules=[ReflectionModule()]).run(server.url + "/blocked?q=1")
    item = report.module_details["xss"]["parameters"][0]
    assert item["outcome"] == "not_tested" and "lista de bloqueio" in item["reason"]
    assert server.requested == ["/blocked?q=1"]
    server.requested.clear()
    allowed = ScanConfig(allow_local=True, allowed_routes=("/delete",))
    Runner(allowed, modules=[ReflectionModule()]).run(server.url + "/delete?q=1")
    assert len(server.requested) > 1  # sem a lista, /delete não receberia probes


def test_cli_route_flags(server, capsys):
    server.app(lambda path: (200, HTML, b"<p>ok</p>"))
    assert cli.main(["scan", server.url + "/blocked?q=1", "--allow-local", "--module", "xss",
                     "--block-route", "/blocked*"]) == 0
    assert server.requested == ["/blocked?q=1"]
    assert cli.main(["scan", server.url, "--allow-local", "--allow-route", "sem-barra"]) == 2
