"""Módulo 'xss': reflexão de parâmetros GET e análise contextual de output encoding.

Somente requisições GET com probes inofensivos. Nenhum JavaScript é executado, por isso
nenhum achado deste módulo é marcado como CONFIRMED.
"""
from __future__ import annotations

import html
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import quote, quote_plus, unquote_plus, urlencode, urljoin

from config import ScanConfig
from core.headers_check import blocks_inline_script, exposure_for
from core.html_context import Context, Form, extract_forms, locate
from core.models import Confidence as C, Evidence, Finding, ModuleResult, Status as S
from core.scorer import calculate_score, reflection_factors, severity_for
from utils.http_client import FetchResult, HTTPClient, HTTPClientError, HTTPResponse, RequestLimitExceeded
from utils.logger import get_logger
from utils.url_utils import URLParts, same_origin
from utils.validators import ValidationError, parse_url

log = get_logger("xss")

CATEGORY = "REFLECTED_XSS"
MAX_REFLECTIONS = 25  # por resposta; evita custo excessivo em páginas repetitivas
SPECIALS = ('"', "'", "<", ">", "&", "\\", " ")
CHAR_NAMES = {'"': "aspas duplas", "'": "aspas simples", "<": "<", ">": ">", "&": "&",
              "\\": "barra invertida", " ": "espaço"}
REFERENCES = [
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
    "07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
]
NO_EXECUTION = "Nenhum JavaScript foi executado: a explorabilidade exige verificação manual autorizada."
_SENSITIVE = frozenset("""delete del remove destroy drop logout logoff signout unsubscribe cancel reset
update edit create add insert save submit-order pay payment buy purchase checkout transfer withdraw send
confirm approve reject activate deactivate disable enable revoke purge publish vote subscribe register
signup excluir apagar remover deletar sair salvar pagar comprar enviar cancelar confirmar transferir
atualizar cadastrar editar criar adicionar desativar ativar publicar votar""".split())
_ACTION_KEYS = frozenset({"action", "acao", "cmd", "do", "op", "act", "task", "method", "_method"})
_PROBEABLE = frozenset({"text", "search", "hidden", "email", "url", "tel", "number", "textarea", "select"})
_RECOMMENDATIONS = {
    "html_body": "Aplicar codificação de entidades HTML (<, >, &, aspas) na saída.",
    "attr_double": "Codificar a saída para atributo HTML e manter o valor entre aspas.",
    "attr_single": "Codificar a saída para atributo HTML (inclusive aspas simples).",
    "attr_unquoted": "Colocar o atributo entre aspas e codificar a saída para atributo HTML.",
    "url_attr": "Validar o esquema contra uma lista permitida, codificar a URL e depois o atributo.",
    "event_attr": "Não inserir dados em atributos on*; usar data-* e addEventListener.",
    "script": "Não inserir dados em código; serializar como JSON seguro (escapando <) ou usar data-*.",
    "script_data": "Serializar com escape de < (\\u003c) dentro de blocos de dados.",
    "comment": "Não refletir dados do usuário em comentários HTML.",
    "rcdata": "Codificar entidades HTML antes de inserir em textarea/title.",
}


def sensitive_words(*texts: str) -> list[str]:
    """Palavras que sugerem alteração de estado (separa camelCase, _ - / etc.)."""
    found = set()
    for text in texts:
        spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
        found.update(w for w in re.split(r"[^a-zA-ZÀ-ÿ]+", spaced.lower()) if w in _SENSITIVE)
    return sorted(found)


# ------------------------------------------------------------------ probes

@dataclass(frozen=True)
class Probe:
    token: str

    @classmethod
    def new(cls) -> "Probe":
        return cls(secrets.token_hex(4))

    @property
    def start(self) -> str:
        return f"vs{self.token}s"

    @property
    def end(self) -> str:
        return f"vs{self.token}e"

    @property
    def value(self) -> str:
        body = "".join(f"j{i}j{c}" for i, c in enumerate(SPECIALS))
        return f"{self.start}{body}j{len(SPECIALS)}j{self.end}"


def classify_encoding(segment: str, char: str) -> str:
    """Como `char` voltou: raw, backslash, html_entity, percent, js_escape, removed ou altered."""
    if segment == char:
        return "raw"
    if not segment:
        return "removed"
    if segment == "\\" + char:
        return "backslash"
    code = ord(char)
    if segment.lower() == f"%{code:02x}" or (char == " " and segment == "+"):
        return "percent"
    if segment.startswith("&"):
        once = html.unescape(segment)
        if once == char or (char == " " and once == "\xa0") or html.unescape(once) == char:
            return "html_entity"
    if re.fullmatch(rf"\\(x{code:02x}|u{code:04x}|u\{{0*{code:x}\}})", segment, re.IGNORECASE):
        return "js_escape"
    return "altered"


@dataclass
class Reflection:
    encoding: dict[str, str]
    snippet: str
    context: Context = field(default_factory=lambda: Context("inconclusive"))


def find_reflections(body: str, probe: Probe) -> tuple[str, list[Reflection]]:
    """Etapa 1 e 2: retorna (situação, reflexões).

    Situações: full, partial, altered (marcador modificado) ou none.
    """
    reflections: list[Reflection] = []
    pieces: list[str] = []
    positions: list[int] = []
    partial = False
    cursor = length = 0
    while True:
        start = body.find(probe.start, cursor)
        if start < 0:
            break
        if len(reflections) >= MAX_REFLECTIONS:
            partial = True  # o excedente não é analisado: nunca conta como "codificado"
            break
        pos = start + len(probe.start)
        encoding: dict[str, str] = {}
        complete = body.startswith("j0j", pos)
        pos += 3
        for index, char in enumerate(SPECIALS):
            if not complete:
                break
            marker = f"j{index + 1}j"
            found = body.find(marker, pos, pos + 40 + len(marker))
            if found < 0:
                complete = False
                break
            encoding[char] = classify_encoding(body[pos:found], char)
            pos = found + len(marker)
        if complete and body.startswith(probe.end, pos):
            end = pos + len(probe.end)
            pieces.append(body[cursor:start])
            length += start - cursor
            positions.append(length)
            pieces.append(probe.start)
            length += len(probe.start)
            reflections.append(Reflection(encoding, body[start:end][:200]))
            cursor = end
        else:
            partial = True
            end = start + len(probe.start)
            pieces.append(body[cursor:end])
            length += end - cursor
            cursor = end
    pieces.append(body[cursor:])
    if reflections:
        # Cada reflexão é reduzida ao marcador inicial para preservar a estrutura do modelo.
        for item, context in zip(reflections, locate("".join(pieces), positions)):
            item.context = context
        return ("partial" if partial else "full"), reflections
    if partial or probe.end in body:
        return "partial", []
    if probe.token in body.lower():
        return "altered", []
    return "none", []


# ------------------------------------------------------------------- risco

@dataclass(frozen=True)
class Verdict:
    outcome: str  # potential, informational, encoded ou inconclusive
    reason: str
    confidence: C = C.MEDIUM
    risk: str = ""  # chave de impacto no scorer
    breaking: tuple[str, ...] = ()


def _html_check(enc: dict[str, str], chars: tuple[str, ...], risk: str, label: str,
                confidence: C = C.MEDIUM) -> Verdict:
    """Para contextos HTML: um caractere de quebra literal (mesmo com \\) é perigoso."""
    raw = tuple(c for c in chars if enc[c] in ("raw", "backslash"))
    names = ", ".join(CHAR_NAMES[c] for c in raw or chars)
    if raw:
        return Verdict("potential", f"{label}: {names} refletido(s) sem codificação eficaz.",
                       confidence, risk, raw)
    if any(enc[c] in ("removed", "altered") for c in chars):
        return Verdict("inconclusive", f"{label}: {names} removido(s) ou alterado(s) (possível filtro).")
    return Verdict("encoded", f"{label}: {names} neutralizado(s).")


def _js_check(ctx: Context, enc: dict[str, str], in_attribute: bool) -> Verdict:
    state = ctx.js_state
    # Em atributos on*, o HTML decodifica entidades antes de o JavaScript ser interpretado.
    literal = ("raw", "html_entity") if in_attribute else ("raw",)
    where = "atributo de evento" if in_attribute else "bloco <script>"
    risk = "event_attr" if in_attribute else "script"
    if not in_attribute and enc["<"] in ("raw", "backslash"):
        return Verdict("potential", "bloco <script>: '<' literal permite encerrar o elemento.",
                       C.MEDIUM, risk, ("<",))
    if state in ("string_double", "string_single"):
        delimiter = '"' if state == "string_double" else "'"
        if enc[delimiter] in literal:
            return Verdict("potential", f"{where}: delimitador da string JavaScript chega sem escape eficaz.",
                           C.MEDIUM, risk, (delimiter,))
        if enc[delimiter] in ("backslash", "js_escape") and enc["\\"] in literal:
            return Verdict("potential", f"{where}: aspas escapadas, mas a barra invertida não; "
                                        "o escape pode ser anulado.", C.MEDIUM, risk, ("\\",))
        if enc[delimiter] in ("removed", "altered"):
            return Verdict("inconclusive", f"{where}: delimitador removido ou alterado.")
        return Verdict("encoded", f"{where}: delimitador da string neutralizado.")
    if state == "code":
        return Verdict("potential", f"{where}: valor inserido diretamente em posição de código.",
                       C.LOW, risk)
    return Verdict("informational", f"{where}: reflexão em {state}; os probes não permitem concluir.",
                   C.LOW)


def evaluate(reflection: Reflection) -> Verdict:
    """Etapa 3: converte contexto e codificação em um veredito. Nunca confirma execução."""
    ctx, enc = reflection.context, reflection.encoding
    kind = ctx.kind
    if kind == "html_body":
        return _html_check(enc, ("<",), kind, "corpo HTML")
    if kind == "rcdata":
        return _html_check(enc, ("<",), kind, f"<{ctx.tag}>")
    if kind == "comment":
        return _html_check(enc, (">",), kind, "comentário HTML", C.LOW)
    if kind == "script_data":
        return _html_check(enc, ("<",), kind, "bloco de dados <script>")
    if kind == "script":
        return _js_check(ctx, enc, False)
    if kind in ("attr_double", "attr_single", "attr_unquoted", "url_attr", "event_attr"):
        chars = (ctx.quote,) if ctx.quote else (" ", ">")
        label = "atributo " + {'"': "com aspas duplas", "'": "com aspas simples", "": "sem aspas"}[ctx.quote]
        breakout = _html_check(enc, chars, kind, label)
        if breakout.outcome != "encoded":
            return breakout
        if kind == "event_attr":
            return _js_check(ctx, enc, True)
        if kind == "url_attr" and not ctx.prefix.strip():
            return Verdict("potential", "atributo de URL: o parâmetro controla o início da URL; "
                                        "a validação de esquema não foi testada.", C.LOW, "url_scheme")
        return breakout
    return Verdict("inconclusive", f"Contexto não classificável ({ctx.label()}).")


def combine(reflections: list[Reflection]) -> tuple[Reflection, Verdict]:
    """Escolhe a reflexão mais relevante: potential > inconclusive > informational > encoded."""
    rank = {"potential": 3, "inconclusive": 2, "informational": 1, "encoded": 0}
    judged = [(r, evaluate(r)) for r in reflections]
    return max(judged, key=lambda x: (rank[x[1].outcome], x[1].confidence is C.MEDIUM))


# -------------------------------------------------------------- candidatos

@dataclass
class Candidate:
    name: str
    label: str
    source: str  # url ou form
    endpoint: URLParts
    build: Callable[[str], str]  # valor do probe -> URL completa


def url_candidates(url: URLParts) -> list[Candidate]:
    """Um candidato por ocorrência; os demais segmentos da query são preservados byte a byte."""
    segments = url.query.split("&") if url.query else []
    names = [unquote_plus(s.partition("=")[0]) for s in segments]
    seen: dict[str, int] = {}
    result = []
    for index, name in enumerate(names):
        if not name:
            continue
        seen[name] = seen.get(name, 0) + 1
        label = name if names.count(name) == 1 else f"{name}#{seen[name]}"

        def build(value: str, index: int = index) -> str:
            parts = list(segments)
            parts[index] = f"{parts[index].partition('=')[0]}={quote(value, safe='')}"
            return f"{url.origin}{url.path}?{'&'.join(parts)}"

        result.append(Candidate(name, label, "url", url, build))
    return result


def url_sensitivity(url: URLParts) -> str | None:
    pairs = [s.partition("=") for s in url.query.split("&") if s]
    texts = [unquote_plus(url.path)] + [unquote_plus(k) for k, _, _ in pairs]
    texts += [unquote_plus(v) for k, _, v in pairs if unquote_plus(k).lower() in _ACTION_KEYS]
    words = sensitive_words(*texts)
    return f"URL sugere ação com alteração de estado ({', '.join(words)})" if words else None


def form_sensitivity(form: Form, action: URLParts) -> str | None:
    if form.overrides:
        return "botão redefine método ou destino do formulário (inconclusivo)"
    if any(f.type in ("password", "file") for f in form.fields):
        return "formulário com campo de senha ou arquivo"
    if any(re.search(r"csrf|xsrf|authenticity", f.name, re.IGNORECASE) for f in form.fields):
        return "formulário com token anti-CSRF (indício de alteração de estado)"
    texts = [unquote_plus(action.path), unquote_plus(action.query), form.descriptor]
    texts += [f.name for f in form.fields]
    texts += [f.value for f in form.fields if f.type == "hidden" or f.name.lower() in _ACTION_KEYS]
    words = sensitive_words(*texts)
    return f"formulário sugere alteração de estado ({', '.join(words)})" if words else None


class ReflectionModule:
    """Módulo 'xss'. O runner chama bind() para fornecer o cliente HTTP compartilhado."""

    name = "xss"

    def __init__(self) -> None:
        self.client: HTTPClient | None = None
        self.config: ScanConfig | None = None
        self.clock: Callable[[], float] = time.monotonic

    def bind(self, client: HTTPClient, config: ScanConfig) -> None:
        self.client, self.config = client, config

    def analyze(self, fetch: FetchResult) -> ModuleResult:
        if self.client is None or self.config is None:
            raise RuntimeError("Módulo xss sem cliente HTTP (bind não chamado)")
        return _Session(self.client, self.config, fetch, self.clock).run()


class _Session:
    def __init__(self, client: HTTPClient, config: ScanConfig, fetch: FetchResult,
                 clock: Callable[[], float]) -> None:
        self.client, self.config, self.fetch, self.clock = client, config, fetch, clock
        self.deadline = clock() + config.max_scan_seconds
        self.result = ModuleResult()
        self.parameters: list[dict[str, Any]] = []
        self.forms: list[dict[str, Any]] = []
        self.limits: list[str] = []
        self.tested = 0
        self.stopped: str | None = None

    def _limit(self, message: str) -> None:
        if message not in self.limits:
            self.limits.append(message)

    def _record(self, candidate: Candidate, outcome: str, reason: str, **extra: Any) -> None:
        self.parameters.append({
            "parameter": candidate.label, "source": candidate.source,
            "endpoint": candidate.endpoint.origin + candidate.endpoint.path,
            "outcome": outcome, "reason": reason, **extra})

    def run(self) -> ModuleResult:
        candidates = self._url_stage()
        try:
            candidates += self._form_stage()
        except Exception as exc:  # HTML problemático não impede testar a URL
            log.exception("Falha ao analisar formulários")
            self._limit("formulários não analisados por falha interna")
            self.result.errors.append({"source": "xss.forms", "kind": "check_error",
                                       "message": f"{type(exc).__name__}: {exc}"})
        seen: set[tuple[str, str, str]] = set()
        for candidate in candidates:
            key = (candidate.endpoint.origin, candidate.endpoint.path, candidate.label)
            if key in seen:
                self._record(candidate, "not_tested", "parâmetro já avaliado neste endpoint")
                continue
            seen.add(key)
            if self.stopped is None and self.tested >= self.config.max_parameters:
                self._limit(f"limite de {self.config.max_parameters} parâmetros atingido")
                self._record(candidate, "not_tested", "limite de parâmetros atingido")
                continue
            if self.stopped:
                self._record(candidate, "not_tested", self.stopped)
                continue
            try:
                self._test(candidate)
            except Exception as exc:  # um parâmetro com falha não interrompe os demais
                log.exception("Falha ao testar parâmetro")
                self._record(candidate, "inconclusive", f"falha interna: {type(exc).__name__}")
                self.result.errors.append({"source": "xss", "kind": "check_error",
                                           "message": f"{type(exc).__name__}: {exc}"})
        return self._finish()

    def _url_stage(self) -> list[Candidate]:
        initial = self.fetch.responses[0].url
        candidates = url_candidates(initial)
        blocked = url_sensitivity(initial)
        if blocked:
            for candidate in candidates:
                self._record(candidate, "not_tested", blocked)
            return []
        return candidates

    def _form_stage(self) -> list[Candidate]:
        page = self.fetch.final
        assert page is not None
        content_type = ", ".join(page.get_all("content-type")).lower()
        if "html" not in content_type or not 200 <= page.status < 300:
            self._limit("formulários não analisados: a página inicial não é HTML com status 2xx")
            return []
        if page.truncated or len(page.body) > self.config.max_html_bytes:
            self._limit("HTML inicial incompleto ou acima do limite: pode haver formulários não vistos")
        forms, base = extract_forms(_decode(page, self.config.max_html_bytes))
        if len(forms) > self.config.max_forms:
            self._limit(f"limite de {self.config.max_forms} formulários: "
                        f"{len(forms) - self.config.max_forms} não analisado(s)")
        allowed = [self.fetch.responses[0].url, page.url]
        allowed += [parse_url(o) for o in self.config.allowed_redirect_origins]
        candidates: list[Candidate] = []
        for number, form in enumerate(forms[:self.config.max_forms], 1):
            entry: dict[str, Any] = {"form": number, "method": form.method, "action": None}
            self.forms.append(entry)
            if form.method != "get":
                entry.update(outcome="not_tested", reason=f"método {form.method.upper()} nunca é enviado")
                continue
            try:
                # Action vazia envia à própria página (não a <base>).
                target = urljoin(urljoin(page.url.url, base or ""), form.action.strip()) \
                    if form.action.strip() else page.url.url
                action = parse_url(target)
            except (ValueError, ValidationError) as exc:
                entry.update(outcome="not_tested", reason=f"action inválida: {exc}")
                continue
            entry["action"] = action.origin + action.path
            if not any(same_origin(action, origin) for origin in allowed):
                entry.update(outcome="not_tested", reason="action fora do escopo autorizado")
                continue
            blocked = form_sensitivity(form, action)
            if blocked:
                entry.update(outcome="not_tested", reason=blocked)
                continue
            fields = form.fields[:self.config.max_fields_per_form]
            if len(form.fields) > len(fields):
                self._limit(f"formulário {number}: apenas {len(fields)} campos considerados "
                            "(os excedentes não foram enviados nem testados)")
            added = 0
            for index, item in enumerate(fields):
                if item.type not in _PROBEABLE:
                    continue

                def build(value: str, index: int = index, fields: list = fields,
                          action: URLParts = action) -> str:
                    pairs = [(f.name, value if i == index else f.value) for i, f in enumerate(fields)]
                    return f"{action.origin}{action.path}?{urlencode(pairs, quote_via=quote_plus)}"

                same_name = [i for i, f in enumerate(fields) if f.name == item.name]
                label = item.name if len(same_name) == 1 else f"{item.name}#{same_name.index(index) + 1}"
                candidates.append(Candidate(item.name, label, "form", action, build))
                added += 1
            entry.update(outcome="analyzed" if added else "not_tested",
                         reason=f"{added} campo(s) elegível(is)")
        return candidates

    def _send(self, candidate: Candidate) -> tuple[Probe, str, list[Reflection], HTTPResponse | None, str]:
        """Envia um probe. Retorna (probe, situação, reflexões, resposta, motivo)."""
        probe = Probe.new()
        if self.clock() >= self.deadline:
            self.stopped = "limite de tempo do módulo atingido"
        if self.stopped:
            self._limit(self.stopped)
            return probe, "not_sent", [], None, self.stopped
        try:
            url = candidate.build(probe.value)
            fetched = self.client.fetch(url)
        except RequestLimitExceeded as exc:
            self.stopped = str(exc)
            self._limit(str(exc))
            return probe, "not_sent", [], None, str(exc)
        except ValidationError as exc:
            return probe, "not_sent", [], None, f"probe não enviado: {exc}"
        except HTTPClientError as exc:
            self.result.errors.append({"source": "xss", "kind": exc.kind, "message": str(exc)})
            return probe, "inconclusive", [], None, f"erro de comunicação ({exc.kind})"
        response = fetched.final
        assert response is not None
        requested = parse_url(url)
        if fetched.redirect_stopped:
            return probe, "inconclusive", [], response, "redirecionamento bloqueado ou interrompido"
        if response.url.path != requested.path or not same_origin(response.url, requested):
            return probe, "inconclusive", [], response, "redirecionamento para fora do endpoint testado"
        if not 200 <= response.status < 300:
            return probe, "inconclusive", [], response, \
                f"status HTTP {response.status} (possível WAF, filtro ou erro)"
        state, reflections = find_reflections(_decode(response, self.config.max_html_bytes), probe)
        if response.truncated:
            return probe, "inconclusive", [], response, "resposta incompleta ou truncada"
        if len(response.body) > self.config.max_html_bytes:
            self._limit("respostas acima do limite de HTML analisado foram cortadas")
            if state == "none":
                return probe, "inconclusive", [], response, "reflexão não vista na parte analisada do HTML"
        return probe, state, reflections, response, ""

    def _test(self, candidate: Candidate) -> None:
        probe, state, reflections, response, reason = self._send(candidate)
        if state == "not_sent":
            self._record(candidate, "not_tested", reason)
            return
        self.tested += 1
        info: dict[str, Any] = {"probe_id": probe.token,
                                "http_status": response.status if response else None}
        if state == "inconclusive":
            self._record(candidate, "inconclusive", reason, **info)
            return
        assert response is not None
        if state == "none":
            self._record(candidate, "not_reflected",
                         "marcador não refletido nesta resposta (não prova segurança)", **info)
            return
        if state == "altered" or not reflections:
            self._record(candidate, "inconclusive", f"reflexão {state}: marcador incompleto ou alterado",
                         reflection=state, **info)
            return
        info["reflection"] = state
        info["occurrences"] = [{"context": r.context.label(),
                                "encoding": {CHAR_NAMES[c]: e for c, e in r.encoding.items()}}
                               for r in reflections[:5]]
        content_type = ", ".join(response.get_all("content-type")).lower()
        if "html" not in content_type:
            if not content_type:
                self._record(candidate, "inconclusive", "reflexão em resposta sem Content-Type", **info)
                return
            reflection = reflections[0]
            reflection.context = Context("inconclusive")
            verdict = Verdict("informational", "reflexão em resposta não HTML "
                              f"({content_type.split(';')[0]}); não analisada como documento.", C.MEDIUM)
        else:
            reflection, verdict = combine(reflections)
        reproduced = False
        if verdict.outcome == "potential":
            if self.config.max_probes_per_parameter > 1:
                _, state2, again, _, why = self._send(candidate)
                if state2 == "not_sent":
                    self._limit("há reflexões potenciais sem segundo probe de verificação")
                elif not again or _signature(again) != _signature(reflections):
                    self._record(candidate, "inconclusive",
                                 "comportamento divergente no segundo probe" + (f": {why}" if why else ""),
                                 **info)
                    return
                else:
                    reproduced = True
            if not reproduced:
                verdict = Verdict("potential", verdict.reason, C.LOW, verdict.risk, verdict.breaking)
        if verdict.outcome == "inconclusive":
            self._record(candidate, "inconclusive", verdict.reason, **info)
            return
        if state == "partial" and verdict.outcome == "encoded":
            self._record(candidate, "inconclusive", "há reflexões parciais ou não analisadas além das codificadas", **info)
            return
        self._record(candidate, verdict.outcome, verdict.reason, **info)
        self.result.findings.append(
            self._finding(candidate, probe, response, reflection, verdict, reproduced, len(reflections)))

    def _finding(self, candidate: Candidate, probe: Probe, response: HTTPResponse,
                 reflection: Reflection, verdict: Verdict, reproduced: bool, count: int) -> Finding:
        status = {"potential": S.POTENTIAL, "informational": S.INFORMATIONAL,
                  "encoded": S.NOT_VULNERABLE}[verdict.outcome]
        kind = reflection.context.kind
        factors = reflection_factors(verdict.risk, status, exposure_for(response),
                                     blocks_inline_script(response))
        score = calculate_score(factors, verdict.confidence, status)
        title = {S.POTENTIAL: "Possível XSS refletido", S.INFORMATIONAL: "Entrada refletida",
                 S.NOT_VULNERABLE: "Reflexão codificada"}[status]
        limitations = [NO_EXECUTION, "Resultado válido apenas para os caracteres e contextos testados."]
        if verdict.outcome == "potential" and not reproduced:
            limitations.append("Comportamento não reproduzido por um segundo probe.")
        details = {
            "parameter": candidate.label, "source": candidate.source, "probe_id": probe.token,
            "sent_value": probe.value, "reflected_snippet": reflection.snippet,
            "context": reflection.context.label(),
            "encoding": {CHAR_NAMES[c]: e for c, e in reflection.encoding.items()},
            "breaking_characters": [CHAR_NAMES[c] for c in verdict.breaking],
            "http_status": response.status, "occurrences": count, "reproduced": reproduced,
            "reason": verdict.reason, "confidence": verdict.confidence.value, "limitations": limitations}
        endpoint = candidate.endpoint
        return Finding(
            category=CATEGORY, title=f"{title}: parâmetro '{candidate.label}'",
            description=f"{verdict.reason} {NO_EXECUTION}", url=response.url.safe_url,
            target=endpoint.path, parameter=candidate.label, severity=severity_for(score), score=score,
            confidence=verdict.confidence, status=status,
            evidence=Evidence(verdict.reason, reflection.snippet, details),
            recommendation=_RECOMMENDATIONS.get(kind, "Codificar a saída conforme o contexto em que é inserida."),
            root_cause=f"xss:{endpoint.origin}{endpoint.path}:{candidate.label}",
            references=list(REFERENCES))

    def _finish(self) -> ModuleResult:
        outcomes = ("potential", "informational", "encoded", "not_reflected", "inconclusive", "not_tested")
        counts = {o: sum(p["outcome"] == o for p in self.parameters) for o in outcomes}
        conclusive = counts["potential"] + counts["informational"] + counts["encoded"] + counts["not_reflected"]
        self.result.details = {
            "evaluated": conclusive > 0, "parameters_sent": self.tested, "counts": counts,
            "parameters": self.parameters, "forms": self.forms, "limits_reached": self.limits}
        notes = ["XSS: apenas reflexão em respostas a GET; sem DOM XSS, XSS armazenado ou POST.", NO_EXECUTION]
        if not self.parameters:
            notes.append("XSS: nenhum parâmetro GET elegível encontrado; nada foi testado.")
        if counts["inconclusive"] or counts["not_tested"]:
            notes.append(f"XSS: {counts['inconclusive']} parâmetro(s) inconclusivo(s) e "
                         f"{counts['not_tested']} não testado(s); isso não indica segurança.")
        self.result.limitations = notes + [f"XSS: {x}" for x in self.limits]
        return self.result


def _signature(reflections: list[Reflection]) -> set[tuple]:
    return {(r.context.kind, r.context.attribute, r.context.js_state, tuple(sorted(r.encoding.items())))
            for r in reflections}


def _decode(response: HTTPResponse, limit: int) -> str:
    content_type = ", ".join(response.get_all("content-type"))
    match = re.search(r"charset\s*=\s*\"?([\w.:-]+)", content_type, re.IGNORECASE)
    try:
        return response.body[:limit].decode(match.group(1) if match else "utf-8", errors="replace")
    except (LookupError, ValueError):
        return response.body[:limit].decode("utf-8", errors="replace")
