"""Crawler controlado: descobre páginas, parâmetros GET e formulários da MESMA origem.

Somente requisições GET a páginas; formulários são apenas mapeados e NUNCA enviados (nem GET).
O crawler descobre e organiza recursos; não detecta vulnerabilidades.
"""
from __future__ import annotations

import re
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import parse_qsl, urljoin

from config import ScanConfig
from core.html_context import extract_forms
from core.models import ModuleResult
from utils.helpers import clean_text, decode_body
from utils.http_client import FetchResult, HTTPClient, HTTPClientError, RequestLimitExceeded
from utils.logger import get_logger
from utils.url_utils import URLParts, same_origin
from utils.validators import BlockedTargetError, ValidationError, parse_url

log = get_logger("crawler")

CATEGORY = "CRAWL"
RATE_LIMIT_STATUSES = (429, 503)
STATIC_EXTENSIONS = frozenset({
    "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif",
    "woff", "woff2", "ttf", "otf", "eot", "pdf", "zip", "gz", "tgz", "tar", "rar", "7z", "bz2",
    "mp3", "mp4", "avi", "mov", "webm", "ogg", "wav", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "exe", "dmg", "iso", "bin", "apk", "csv", "xml", "json", "txt", "rss", "atom"})
IGNORED_SCHEMES = frozenset({"mailto", "javascript", "data", "tel", "blob", "sms", "ftp", "file",
                             "about", "callto", "magnet", "ws", "wss"})
HTML_TYPES = ("text/html", "application/xhtml+xml")
CSRF_NAME = re.compile(r"csrf|xsrf|authenticity|nonce|(^|[_\-.\[])token($|[_\-.\]])", re.IGNORECASE)
SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
SENSITIVE_PARAM = re.compile(r"token|secret|passw|pwd|auth|session|sess|sid$|jwt|apikey|api_key|key$|signature|code$|csrf|xsrf",
                             re.IGNORECASE)
MAX_REJECTED_RECORDS = 200  # o restante é apenas contado
MAX_FIELDS_RECORDED = 100
MAX_VALUE_CHARS = 100
MAX_VALUES_PER_PARAMETER = 5
MAX_ERRORS_RECORDED = 100


# ------------------------------------------------------------------ extração


class _LinkParser(HTMLParser):
    """Coleta alvos de navegação: <a href>, <area href>, <iframe src>, <frame src> e <base href>."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self.base: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {k: v or "" for k, v in attrs}
        if tag == "base" and self.base is None and data.get("href", "").strip():
            self.base = data["href"].strip()
        elif tag in ("a", "area") and "href" in data:
            self.links.append((tag, data["href"]))
        elif tag in ("iframe", "frame") and data.get("src", "").strip():
            self.links.append((tag, data["src"]))


def extract_links(doc: str) -> tuple[list[tuple[str, str]], str | None]:
    """Retorna ([(tag, valor bruto)], href de <base>)."""
    parser = _LinkParser()
    parser.feed(doc)
    parser.close()
    return parser.links, parser.base


# ------------------------------------------------------------- classificação


def classify_url(raw: str, base_url: str, start: URLParts, *, check_static: bool = True
                 ) -> tuple[URLParts | None, str | None]:
    """Resolve `raw` contra `base_url` e decide se pertence ao escopo.

    Retorna (URL normalizada, None) ou (None, motivo da rejeição). Reutiliza `parse_url`
    (validação) e `same_origin` (escopo); fragmentos são descartados pela normalização.
    """
    text = raw.strip()
    if not text:
        return None, "empty"
    if text.startswith("#"):
        return None, "fragment_only"
    match = SCHEME.match(text)
    if match:
        scheme = match.group(1).lower()
        if scheme in IGNORED_SCHEMES:
            return None, "ignored_scheme"
        if scheme not in ("http", "https"):
            return None, "unsupported_scheme"
    try:
        joined = urljoin(base_url, text)
        parts = parse_url(joined)
    except BlockedTargetError:
        return None, "blocked_by_validator"
    except (ValidationError, ValueError):
        return None, "malformed"
    if not same_origin(parts, start):
        if parts.host != start.host:
            same_family = parts.host.endswith("." + start.host) or start.host.endswith("." + parts.host)
            return None, "subdomain" if same_family else "other_domain"
        if parts.scheme != start.scheme:
            return None, "different_scheme"
        return None, "different_port"
    if check_static:
        last = parts.path.rsplit("/", 1)[-1]
        if "." in last and last.rsplit(".", 1)[-1].lower() in STATIC_EXTENSIONS:
            return None, "static_resource"
    return parts, None


def query_pairs(parts: URLParts) -> list[tuple[str, str]]:
    return parse_qsl(parts.query, keep_blank_values=True)


def page_key(parts: URLParts) -> tuple[str, tuple[str, ...]]:
    """Identidade de PÁGINA (visita e ciclos): rota + conjunto de NOMES de parâmetros."""
    return parts.path, tuple(sorted({name for name, _ in query_pairs(parts)}))


def analysis_key(parts: URLParts) -> tuple[str, tuple[tuple[str, str], ...]]:
    """Identidade de ANÁLISE: rota + pares nome/valor (repetições preservadas)."""
    return parts.path, tuple(sorted(query_pairs(parts)))


def _short(value: str) -> str:
    value = clean_text(value)
    return value if len(value) <= MAX_VALUE_CHARS else value[:MAX_VALUE_CHARS] + "…"


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


# --------------------------------------------------------------- resultados


@dataclass
class CrawledPage:
    """Página obtida; `fetch` é mantido em memória para os módulos de análise (não vai ao JSON)."""
    url: str
    depth: int
    fetch: FetchResult | None = None


@dataclass
class _State:
    pages: list[dict[str, Any]] = field(default_factory=list)
    analysis_urls: dict[tuple, str] = field(default_factory=dict)
    params: dict[str, dict[str, Any]] = field(default_factory=dict)
    forms: list[dict[str, Any]] = field(default_factory=list)
    form_keys: set[tuple] = field(default_factory=set)
    rejected: list[dict[str, str]] = field(default_factory=list)
    reasons: Counter = field(default_factory=Counter)
    not_followed: Counter = field(default_factory=Counter)
    errors: list[dict[str, str]] = field(default_factory=list)
    rate_events: list[dict[str, Any]] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    discovered: int = 0
    links_rejected: int = 0
    stop: bool = False
    links_found: int = 0
    links_accepted: int = 0
    duplicate_links: int = 0
    resources_ignored: int = 0
    forms_rejected: int = 0
    forms_skipped: int = 0

    def limit(self, message: str) -> None:
        if message not in self.limits:
            self.limits.append(message)

    def error(self, url: str, kind: str, message: str) -> None:
        if len(self.errors) < MAX_ERRORS_RECORDED:
            self.errors.append({"url": url, "kind": kind, "message": clean_text(message)})


class Crawler:
    def __init__(self, client: HTTPClient, config: ScanConfig,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.client, self.config, self.clock, self.sleep = client, config, clock, sleep
        self.pages: list[CrawledPage] = []
        self.details: dict[str, Any] = {}

    # ---------------------------------------------------------------- crawl

    def crawl(self, start_url: str, first_fetch: FetchResult | None = None) -> dict[str, Any]:
        """Percorre a mesma origem a partir de `start_url`. `first_fetch` reaproveita a requisição
        inicial já feita (nenhuma requisição repetida). Limites encerram a descoberta sem exceção."""
        config, client = self.config, self.client
        start = parse_url(start_url)
        started_at, t0 = _now(), self.clock()
        deadline = t0 + config.max_crawl_duration
        state = _State()
        self.pages = []
        used_before = len(first_fetch.responses) if first_fetch else 0
        allowed = min(config.max_crawl_requests - used_before, config.max_requests - client.requests_made)
        base_requests = client.requests_made
        previous_ceiling = client.request_ceiling
        client.request_ceiling = base_requests + max(allowed, 0)
        queue: deque[tuple[URLParts, int]] = deque([(start, 0)])
        enqueued = {page_key(start)}
        visited: set[tuple] = set()
        state.analysis_urls[analysis_key(start)] = start.safe_url
        self._register_params(state, start, "start")
        first = True
        try:
            while queue:
                parts, depth = queue.popleft()
                if len(visited) >= config.max_crawl_pages:
                    state.limit(f"limite de {config.max_crawl_pages} páginas visitadas atingido")
                    break
                if self.clock() >= deadline:
                    state.limit(f"duração máxima de {config.max_crawl_duration:g}s atingida")
                    break
                key = page_key(parts)
                if key in visited:
                    state.not_followed["duplicate_page"] += 1
                    continue
                reused = first and first_fetch is not None
                if not reused and client.requests_made >= (client.request_ceiling or 0):
                    state.limit("orçamento de requisições do crawler esgotado "
                                f"(máximo {config.max_crawl_requests}, restante do orçamento global considerado)")
                    break
                # Revalidação antes de cada requisição: escopo e sintaxe (o cliente revalida o destino/SSRF).
                again, reason = classify_url(parts.url, start.url, start, check_static=False)
                if again is None:
                    state.reasons[reason or "revalidation_failed"] += 1
                    state.not_followed["revalidation_failed"] += 1
                    continue
                if not first and config.crawl_request_delay > 0:
                    self.sleep(config.crawl_request_delay)
                first = False
                visited.add(key)
                fetch = first_fetch if reused else self._request(state, parts)
                if fetch is None:
                    if state.stop:
                        break
                    continue
                if self._handle_page(state, start, parts, depth, fetch, queue, enqueued, visited):
                    break
        finally:
            client.request_ceiling = previous_ceiling
        finished_at = _now()
        duration = round(self.clock() - t0, 3)
        state.discovered = len(enqueued)
        queued_left = len(queue)
        if queued_left:
            state.not_followed["queued_not_visited"] += queued_left
        self.details = self._build(state, start, started_at, finished_at, duration,
                                   client.requests_made - base_requests + used_before)
        return self.details

    def _request(self, state: _State, parts: URLParts) -> FetchResult | None:
        try:
            return self.client.fetch(parts.url)
        except RequestLimitExceeded:
            state.stop = True
            state.limit("orçamento de requisições do crawler esgotado "
                        f"(máximo {self.config.max_crawl_requests}, restante do orçamento global considerado)")
            return None
        except (HTTPClientError, ValidationError) as exc:
            state.error(parts.safe_url, getattr(exc, "kind", "blocked_target"), str(exc))
            return None
        except Exception as exc:  # falha inesperada em uma página não interrompe o crawl
            log.exception("Falha inesperada ao buscar %s", parts.safe_url)
            state.error(parts.safe_url, "unexpected_error", f"{type(exc).__name__}: {exc}")
            return None

    # --------------------------------------------------------------- página

    def _handle_page(self, state: _State, start: URLParts, parts: URLParts, depth: int,
                     fetch: FetchResult, queue: deque, enqueued: set, visited: set) -> bool:
        """Processa uma página. Retorna True quando o crawl deve parar."""
        config = self.config
        final = fetch.final
        record: dict[str, Any] = {
            "requested_url": parts.safe_url, "final_url": None, "status": None, "depth": depth,
            "content_type": None, "kind": "page", "links_found": 0, "links_accepted": 0,
            "links_rejected": 0, "forms_found": 0, "redirect_chain": []}
        state.pages.append(record)
        for item in fetch.errors:
            state.error(parts.safe_url, item.get("kind", "http"), item.get("message", ""))
        if final is None:
            record["kind"] = "no_response"
            return False
        record.update(final_url=final.url.safe_url, status=final.status,
                      redirect_chain=[{"url": r.url.safe_url, "status": r.status} for r in fetch.responses])
        content_type = ", ".join(final.get_all("content-type")).lower()
        record["content_type"] = content_type or None
        for response in fetch.responses:
            if response.status in RATE_LIMIT_STATUSES:
                event = {"url": response.url.safe_url, "status": response.status,
                         "retry_after": ", ".join(response.get_all("retry-after")) or None}
                state.rate_events.append(event)
                state.limit(f"servidor respondeu HTTP {response.status} (Retry-After: "
                            f"{event['retry_after'] or 'ausente'}); crawl interrompido sem novas tentativas")
                record["kind"] = "rate_limited"
                return True
        if not same_origin(final.url, start):
            record["kind"] = "redirect_out_of_scope"
            state.reasons["redirect_out_of_scope"] += 1
            state.error(parts.safe_url, "redirect_out_of_scope",
                        f"redirecionamento autorizado levou a outra origem ({final.url.origin}); página não analisada")
            return False
        final_key = page_key(final.url)
        if final_key != page_key(parts):
            if final_key in visited:
                record["kind"] = "duplicate_after_redirect"
                state.not_followed["duplicate_page"] += 1
                return False
            visited.add(final_key)
            enqueued.add(final_key)
        if final.status >= 400:
            record["kind"] = "http_error"
            return False
        if final.status in (301, 302, 303, 307, 308):
            record["kind"] = "redirect_unresolved"
            return False
        is_html = any(t in content_type for t in HTML_TYPES) if content_type else b"<" in final.body[:1024]
        if not is_html:
            record["kind"] = "non_html_resource"
            state.resources_ignored += 1
            return False
        self.pages.append(CrawledPage(final.url.safe_url, depth, fetch))
        doc = decode_body(final.body, content_type, config.max_html_bytes)
        try:
            links, base_href = extract_links(doc)
            forms, form_base = extract_forms(doc)
        except Exception as exc:  # HTML problemático não interrompe o crawl
            log.exception("Falha ao analisar HTML de %s", final.url.safe_url)
            state.error(final.url.safe_url, "parse_error", f"{type(exc).__name__}: {exc}")
            return False
        base_url = self._base(final.url, base_href or form_base, start)
        self._process_links(state, start, final.url, base_url, depth, links, record, queue, enqueued)
        self._process_forms(state, start, final.url, base_url, forms, record)
        return False

    @staticmethod
    def _base(page: URLParts, href: str | None, start: URLParts) -> str:
        """<base href> só vale se resolver para dentro da mesma origem; caso contrário é ignorado."""
        if href:
            target, _ = classify_url(href, page.url, start, check_static=False)
            if target is not None:
                return target.url
        return page.url

    def _reject(self, state: _State, raw: str, page: URLParts, reason: str, record: dict, kind: str) -> None:
        state.reasons[reason] += 1
        state.links_rejected += 1
        record["links_rejected"] += 1
        if len(state.rejected) < MAX_REJECTED_RECORDS:
            state.rejected.append({"url": _short(raw), "source_page": page.path, "reason": reason, "kind": kind})

    def _process_links(self, state: _State, start: URLParts, page: URLParts, base_url: str, depth: int,
                       links: list[tuple[str, str]], record: dict, queue: deque, enqueued: set) -> None:
        config = self.config
        record["links_found"] = len(links)
        state.links_found += len(links)
        page_seen: set[tuple] = set()
        for index, (tag, raw) in enumerate(links):
            if index >= config.max_crawl_links_per_page:
                over = len(links) - index
                state.not_followed["links_over_page_limit"] += over
                state.limit(f"limite de {config.max_crawl_links_per_page} links por página atingido")
                break
            target, reason = classify_url(raw, base_url, start)
            if target is None:
                self._reject(state, raw, page, reason or "rejected", record, tag)
                if reason == "static_resource":
                    state.resources_ignored += 1
                continue
            key = analysis_key(target)
            if key in page_seen:
                state.duplicate_links += 1
                continue
            page_seen.add(key)
            record["links_accepted"] += 1
            state.links_accepted += 1
            if key not in state.analysis_urls:
                state.analysis_urls[key] = target.safe_url
            else:
                state.duplicate_links += 1
            self._register_params(state, target, "link")
            pkey = page_key(target)
            if pkey in enqueued:
                state.not_followed["duplicate_page"] += 1
            elif depth >= config.max_crawl_depth:
                state.not_followed["depth_limit"] += 1
                state.limit(f"profundidade máxima {config.max_crawl_depth} atingida")
            elif len(enqueued) >= config.max_crawl_pages:
                state.not_followed["page_limit"] += 1
                state.limit(f"limite de {config.max_crawl_pages} páginas atingido")
            else:
                enqueued.add(pkey)
                queue.append((target, depth + 1))

    @staticmethod
    def _register_params(state: _State, target: URLParts, source: str) -> None:
        for name, value in query_pairs(target):
            entry = state.params.setdefault(name, {"urls": [], "values": [], "occurrences": 0, "sources": []})
            entry["occurrences"] += 1
            endpoint = target.origin + target.path
            if endpoint not in entry["urls"]:
                entry["urls"].append(endpoint)
            shown = "<omitido>" if SENSITIVE_PARAM.search(name) else _short(value)
            if shown not in entry["values"] and len(entry["values"]) < MAX_VALUES_PER_PARAMETER:
                entry["values"].append(shown)
            if source not in entry["sources"]:
                entry["sources"].append(source)

    # ------------------------------------------------------------ formulários

    def _process_forms(self, state: _State, start: URLParts, page: URLParts, base_url: str,
                       forms: list, record: dict) -> None:
        config = self.config
        record["forms_found"] = len(forms)
        for form in forms:
            valid = form.method in ("get", "post")
            method = form.method if valid else "get"
            target, reason = classify_url(form.action or page.url, base_url, start, check_static=False)
            fields = []
            for item in form.fields[:MAX_FIELDS_RECORDED]:
                secret = (item.type == "password" or bool(SENSITIVE_PARAM.search(item.name))
                          or (item.type == "hidden" and bool(CSRF_NAME.search(item.name))))
                fields.append({"name": item.name, "type": item.type,
                               "value": "<omitido>" if secret else _short(item.value)})
            hidden = [f["name"] for f in fields if f["type"] == "hidden"]
            entry = {
                "source_page": page.path, "method": method, "method_declared": form.method or None,
                "method_valid": valid, "action": target.safe_url if target else _short(form.action),
                "action_in_scope": target is not None, "id": form.form_id or None, "name": form.form_name or None,
                "fields": fields, "fields_truncated": len(form.fields) > MAX_FIELDS_RECORDED,
                "has_hidden_fields": bool(hidden),
                "csrf_token_apparent": any(CSRF_NAME.search(n) for n in hidden),
                "status": "mapped" if target else "rejected", "reason": reason,
                "submitted": False}  # nunca enviamos formulários
            key = (page.path, method, target.path if target else entry["action"],
                   tuple(f["name"] for f in fields))
            if key in state.form_keys:
                continue
            if len(state.form_keys) >= config.max_crawl_forms:
                state.forms_skipped += 1
                state.limit(f"limite de {config.max_crawl_forms} formulários atingido")
                continue
            state.form_keys.add(key)
            state.forms.append(entry)
            if target is None:
                state.forms_rejected += 1
                state.reasons[f"form_{reason}"] += 1
            elif method == "get":
                for item in form.fields:
                    names = state.params.setdefault(item.name, {"urls": [], "values": [], "occurrences": 0,
                                                                  "sources": []})
                    endpoint = target.origin + target.path
                    if endpoint not in names["urls"]:
                        names["urls"].append(endpoint)
                    if "form" not in names["sources"]:
                        names["sources"].append("form")

    # ---------------------------------------------------------------- saída

    def _build(self, state: _State, start: URLParts, started_at: str, finished_at: str,
               duration: float, requests: int) -> dict[str, Any]:
        visited = [p for p in state.pages if p["kind"] != "no_response"]
        summary = {
            "start_url": start.safe_url, "authorized_origin": start.origin,
            "started_at": started_at, "finished_at": finished_at, "duration_seconds": duration,
            "pages_discovered": state.discovered,
            "pages_visited": len(visited), "pages_analyzed": 0,
            "links_found": state.links_found, "links_accepted": state.links_accepted,
            "links_rejected": state.links_rejected,
            "duplicate_links": state.duplicate_links,
            "get_parameters_found": len(state.params), "analysis_urls": len(state.analysis_urls),
            "forms_mapped": sum(f["status"] == "mapped" for f in state.forms),
            "forms_rejected": state.forms_rejected, "forms_skipped_by_limit": state.forms_skipped,
            "resources_ignored": state.resources_ignored, "errors": len(state.errors),
            "requests_made": requests, "limits_reached": list(state.limits)}
        return {
            "evaluated": True, "summary": summary, "pages": state.pages,
            "discovered_urls": list(state.analysis_urls.values()),
            "get_parameters": [{"name": n, **v} for n, v in sorted(state.params.items())],
            "forms": state.forms, "rejected_links": state.rejected,
            "rejection_reasons": dict(sorted(state.reasons.items())),
            "not_followed": dict(sorted(state.not_followed.items())),
            "request_errors": state.errors, "rate_limit_events": state.rate_events,
            "limits_reached": list(state.limits),
            "limitations": [
                "Crawler: somente GET e somente a mesma origem (esquema, host e porta); formulários são "
                "mapeados e nunca enviados.",
                "Crawler: links gerados por JavaScript não são descobertos; páginas com a mesma rota e o "
                "mesmo conjunto de nomes de parâmetros são visitadas uma única vez.",
                "Crawler: valores observados de parâmetros podem conter dados sensíveis; proteja o relatório."]}


class CrawlerModule:
    """Módulo 'crawl': usa o cliente e o orçamento compartilhados do Runner."""

    name = "crawl"

    def __init__(self) -> None:
        self.client: HTTPClient | None = None
        self.config: ScanConfig | None = None
        self.crawler: Crawler | None = None

    def bind(self, client: HTTPClient, config: ScanConfig) -> None:
        self.client, self.config = client, config

    @property
    def pages(self) -> list[CrawledPage]:
        return self.crawler.pages if self.crawler else []

    def analyze(self, fetch: FetchResult) -> ModuleResult:
        result = ModuleResult()
        if self.client is None or self.config is None or fetch.final is None:
            result.limitations.append("Crawler não executado: cliente não associado ou sem resposta inicial.")
            return result
        self.crawler = Crawler(self.client, self.config)
        details = self.crawler.crawl(fetch.responses[0].url.url, first_fetch=fetch)
        result.details = details
        result.errors = [{"source": "crawl", "kind": e["kind"], "message": f"{e['url']}: {e['message']}"}
                         for e in details["request_errors"]]
        result.limitations = list(details["limitations"]) + [f"Crawler: {x}" for x in details["limits_reached"]]
        return result
