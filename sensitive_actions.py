"""Avaliação por múltiplos sinais de rotas e formulários com possível alteração de estado.

Nenhum sinal isolado "prova" que algo é perigoso ou seguro: cada evidência recebe um peso e
o conjunto decide. O resultado só controla se um GET de teste é enviado (modo conservador:
na dúvida, não envia). Nada aqui envia requisições.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Iterable
from urllib.parse import parse_qsl, unquote_plus

from core.html_context import Form
from utils.url_utils import URLParts

THRESHOLD = 3  # pontuação a partir da qual o envio de probes é recusado
STRONG_WORDS = frozenset("""delete del remove destroy drop logout logoff signout unsubscribe cancel reset
revoke purge transfer withdraw pay payment buy purchase checkout deactivate disable excluir apagar
remover deletar sair pagar comprar cancelar transferir desativar encerrar""".split())
SOFT_WORDS = frozenset("""update edit create add insert save send confirm approve reject activate enable
publish vote subscribe register signup salvar enviar confirmar atualizar cadastrar editar criar
adicionar ativar publicar votar""".split())
ACTION_KEYS = frozenset({"action", "acao", "cmd", "do", "op", "act", "task", "method", "_method"})
_CSRF = re.compile(r"csrf|xsrf|authenticity", re.IGNORECASE)


def tokens(*texts: str) -> set[str]:
    """Palavras em minúsculas (separa camelCase e qualquer separador não alfabético)."""
    found: set[str] = set()
    for text in texts:
        spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
        found.update(w for w in re.split(r"[^a-zA-ZÀ-ÿ]+", spaced.lower()) if w)
    return found


def strong_words(*texts: str) -> list[str]:
    return sorted(tokens(*texts) & STRONG_WORDS)


def soft_words(*texts: str) -> list[str]:
    return sorted(tokens(*texts) & SOFT_WORDS)


def sensitive_words(*texts: str) -> list[str]:
    """Todas as palavras sensíveis (fortes e fracas) encontradas nos textos."""
    return sorted(tokens(*texts) & (STRONG_WORDS | SOFT_WORDS))


@dataclass(frozen=True)
class Signal:
    source: str
    weight: int
    detail: str
    structural: bool = False  # sinais estruturais não são anulados por lista de rotas permitidas


@dataclass(frozen=True)
class Assessment:
    score: int
    signals: tuple[Signal, ...]
    blocked: bool
    forced: bool = False  # decisão por lista explícita de bloqueio

    @property
    def reason(self) -> str | None:
        if not self.blocked:
            return None
        if self.forced:
            return self.signals[0].detail
        detail = "; ".join(f"{s.detail} (+{s.weight})" for s in self.signals)
        return f"sinais de alteração de estado, pontuação {self.score} >= {THRESHOLD}: {detail}"


@dataclass(frozen=True)
class RoutePolicy:
    """Listas explícitas de rotas (padrões glob sobre o caminho, ex.: /admin/*)."""

    allowed: tuple[str, ...] = ()
    blocked: tuple[str, ...] = ()

    @staticmethod
    def _match(patterns: Iterable[str], path: str) -> bool:
        return any(fnmatchcase(path, p) or (p.endswith("/*") and path == p[:-2]) for p in patterns)

    def is_blocked(self, path: str) -> bool:
        return self._match(self.blocked, path)

    def is_allowed(self, path: str) -> bool:
        return self._match(self.allowed, path)


def _words(source: str, texts: Iterable[str], strong: int, soft: int) -> list[Signal]:
    texts = list(texts)
    out = []
    if (found := strong_words(*texts)):
        out.append(Signal(source, strong, f"{source}: {', '.join(found)}"))
    if (found := soft_words(*texts)):
        out.append(Signal(source, soft, f"{source}: {', '.join(found)}"))
    return out


def _decide(signals: list[Signal], allowed: bool) -> Assessment:
    if allowed:  # rota permitida anula só os sinais semânticos; os estruturais permanecem
        signals = [s for s in signals if s.structural]
    score = sum(s.weight for s in signals)
    return Assessment(score, tuple(signals), score >= THRESHOLD)


def _forced(path: str) -> Assessment:
    signal = Signal("lista", 10, f"rota {path} está na lista de bloqueio explícita", True)
    return Assessment(10, (signal,), True, True)


def _url_signals(url: URLParts) -> list[Signal]:
    pairs = parse_qsl(url.query, keep_blank_values=True)
    signals = _words("rota", [unquote_plus(url.path)], 3, 1)
    signals += _words("nome de parâmetro", [k for k, _ in pairs], 2, 1)
    signals += _words("valor de parâmetro de ação", [v for k, v in pairs if k.lower() in ACTION_KEYS], 3, 1)
    if any(_CSRF.search(k) for k, _ in pairs):
        signals.append(Signal("csrf", 2, "token anti-CSRF na URL", True))
    return signals


def assess_url(url: URLParts, policy: RoutePolicy | None = None) -> Assessment:
    """Avalia uma URL (rota e parâmetros)."""
    policy = policy or RoutePolicy()
    path = unquote_plus(url.path)
    if policy.is_blocked(path):
        return _forced(path)
    return _decide(_url_signals(url), policy.is_allowed(path))


def assess_form(form: Form, action: URLParts, policy: RoutePolicy | None = None) -> Assessment:
    """Avalia um formulário GET: destino, textos de botões, rótulos, campos e estrutura."""
    policy = policy or RoutePolicy()
    path = unquote_plus(action.path)
    if policy.is_blocked(path):
        return _forced(path)
    signals = _url_signals(action)
    if form.overrides:
        signals.append(Signal("botão", 3, "botão redefine método ou destino do formulário", True))
    if any(f.type in ("password", "file") for f in form.fields):
        signals.append(Signal("campo", 3, "campo de senha ou arquivo", True))
    if any(_CSRF.search(f.name) for f in form.fields):
        signals.append(Signal("csrf", 2, "campo de token anti-CSRF", True))
    if form.confirm:
        signals.append(Signal("confirmação", 2, "pedido de confirmação (data-confirm/confirm())", True))
    signals += _words("texto do botão", form.texts, 3, 1)
    signals += _words("aria-label/title", form.labels, 2, 1)
    signals += _words("identificação do formulário", [form.ident], 2, 1)
    signals += _words("nome de campo", [f.name for f in form.fields], 2, 1)
    signals += _words("valor de campo de ação",
                      [f.value for f in form.fields if f.type == "hidden" or f.name.lower() in ACTION_KEYS], 3, 1)
    return _decide(signals, policy.is_allowed(path))


def assess_element(text: str = "", aria_label: str = "", title: str = "", data_confirm: bool = False,
                   target: URLParts | None = None, policy: RoutePolicy | None = None) -> Assessment:
    """Avalia um link ou botão isolado (texto visível, aria-label, title, data-confirm e destino)."""
    policy = policy or RoutePolicy()
    if target is not None and policy.is_blocked(unquote_plus(target.path)):
        return _forced(unquote_plus(target.path))
    signals = _url_signals(target) if target is not None else []
    signals += _words("texto visível", [text], 3, 1)
    signals += _words("aria-label/title", [aria_label, title], 2, 1)
    if data_confirm:
        signals.append(Signal("confirmação", 2, "data-confirm", True))
    allowed = target is not None and policy.is_allowed(unquote_plus(target.path))
    return _decide(signals, allowed)
