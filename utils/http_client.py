"""Cliente HTTP restrito: somente GET, IP fixado, limites e redirecionamento manual."""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

from config import USER_AGENT, ScanConfig
from utils.logger import get_logger
from utils.url_utils import URLParts, same_origin
from utils.validators import Resolver, ValidationError, parse_url, validate_target

log = get_logger("http")
REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


class HTTPClientError(Exception):
    """Erro de comunicação. `kind` identifica a categoria no relatório."""

    kind = "http_error"


class ConnectionFailed(HTTPClientError):
    kind = "connection_error"


class RequestTimeout(HTTPClientError):
    kind = "timeout"


class TLSFailure(HTTPClientError):
    kind = "tls_error"


class InvalidResponse(HTTPClientError):
    kind = "invalid_response"


class RequestLimitExceeded(HTTPClientError):
    kind = "request_limit"


@dataclass
class HTTPResponse:
    url: URLParts
    status: int
    headers: list[tuple[str, str]]
    body: bytes = b""
    truncated: bool = False

    def get_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v.strip() for k, v in self.headers if k.lower() == name]


@dataclass
class FetchResult:
    responses: list[HTTPResponse] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    redirect_stopped: bool = False

    @property
    def final(self) -> HTTPResponse | None:
        return self.responses[-1] if self.responses else None


class _PinnedConnection(http.client.HTTPConnection):
    """Conecta ao IP validado; Host e SNI continuam usando o nome original."""

    def __init__(self, url: URLParts, address: str, timeout: float,
                 context: ssl.SSLContext | None) -> None:
        super().__init__(url.host, url.port, timeout=timeout)
        self._address, self._context = address, context

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        if self._context:
            try:
                sock = self._context.wrap_socket(sock, server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
        self.sock = sock


class HTTPClient:
    """Sessão de varredura com orçamento de requisições. Não usa proxies do ambiente."""

    def __init__(self, config: ScanConfig, resolver: Resolver | None = None,
                 ssl_context: ssl.SSLContext | None = None) -> None:
        self.config = config
        self.resolver = resolver
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.requests_made = 0
        self.request_ceiling: int | None = None  # teto temporário de requisições (usado pelo crawler)
        self._last_request: float | None = None

    def _pace(self) -> None:
        """Respeita o intervalo mínimo configurado entre requisições."""
        interval = self.config.request_interval
        if interval > 0 and self._last_request is not None:
            wait = interval - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
        self._last_request = time.monotonic()

    def _request(self, url: URLParts, address: str) -> HTTPResponse:
        if self.requests_made >= self.config.max_requests:
            raise RequestLimitExceeded(f"Limite de {self.config.max_requests} requisições atingido")
        if self.request_ceiling is not None and self.requests_made >= self.request_ceiling:
            raise RequestLimitExceeded("Orçamento de requisições do crawler esgotado")
        self.requests_made += 1
        self._pace()
        context = self.ssl_context if url.scheme == "https" else None
        conn = _PinnedConnection(url, address, self.config.connect_timeout, context)
        expired = threading.Event()
        timer: threading.Timer | None = None
        try:
            conn.connect()
            sock = conn.sock

            def abort() -> None:
                expired.set()
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError as exc:
                    log.debug("Socket já encerrado: %s", exc)

            timer = threading.Timer(self.config.total_timeout, abort)
            timer.daemon = True
            timer.start()
            conn.request("GET", url.request_target, headers={
                "Host": url.netloc, "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Accept-Encoding": "identity", "Connection": "close"})
            raw = conn.getresponse()
            headers = raw.getheaders()
            status = raw.status
            body, truncated = b"", False
            if status not in REDIRECT_CODES:
                try:
                    body = raw.read(self.config.max_response_bytes + 1)
                except http.client.IncompleteRead as exc:
                    body, truncated = exc.partial, True
                if len(body) > self.config.max_response_bytes:
                    body, truncated = body[:self.config.max_response_bytes], True
            if expired.is_set():
                raise RequestTimeout("Prazo total da requisição esgotado")
            return HTTPResponse(url, status, headers, body, truncated)
        except RequestTimeout:
            raise
        except ssl.SSLCertVerificationError as exc:
            raise TLSFailure(f"Certificado TLS inválido: {exc.verify_message}") from exc
        except (OSError, http.client.HTTPException) as exc:
            if expired.is_set() or isinstance(exc, TimeoutError):
                raise RequestTimeout(f"Tempo esgotado ao acessar {url.origin}") from exc
            if isinstance(exc, ssl.SSLError):
                raise TLSFailure(f"Falha TLS: {exc}") from exc
            if isinstance(exc, PermissionError):
                raise ConnectionFailed(f"Permissão negada pelo sistema: {exc}") from exc
            if isinstance(exc, OSError):
                raise ConnectionFailed(f"Erro de conexão com {url.origin}: {exc}") from exc
            raise InvalidResponse(f"Resposta HTTP inválida: {type(exc).__name__}") from exc
        finally:
            if timer:
                timer.cancel()
            conn.close()

    def _get_once(self, url: str) -> HTTPResponse:
        parts, addresses = validate_target(url, self.config, self.resolver)
        last: HTTPClientError | None = None
        for address in addresses[:3]:
            log.info("GET %s via %s", parts.safe_url, address)
            try:
                return self._request(parts, address)
            except ConnectionFailed as exc:  # tenta o próximo IP já validado
                last = exc
        assert last is not None
        raise last

    def _redirect_allowed(self, source: URLParts, destination: URLParts) -> bool:
        if same_origin(source, destination):
            return True
        return any(same_origin(parse_url(o), destination)
                   for o in self.config.allowed_redirect_origins)

    def fetch(self, url: str) -> FetchResult:
        """Busca a URL seguindo redirecionamentos validados um a um.

        Erros na primeira requisição são propagados; nos saltos seguintes são
        registrados e as respostas já obtidas são preservadas.
        """
        result = FetchResult()
        current = url
        visited: set[str] = set()
        redirects = 0
        while True:
            try:
                response = self._get_once(current)
            except (HTTPClientError, ValidationError) as exc:
                if not result.responses:
                    raise
                self._stop(result, getattr(exc, "kind", "blocked_redirect"), str(exc))
                return result
            result.responses.append(response)
            visited.add(response.url.url)
            location = response.get_all("location")
            if response.status not in REDIRECT_CODES:
                return result
            if not location:
                self._stop(result, "invalid_response", "Redirecionamento sem cabeçalho Location")
                return result
            try:
                destination = parse_url(urljoin(response.url.url, location[0]))
            except (ValueError, ValidationError) as exc:
                self._stop(result, "blocked_redirect", f"Redirecionamento inválido: {exc}")
                return result
            if not self._redirect_allowed(response.url, destination):
                self._stop(result, "blocked_redirect",
                           f"Redirecionamento para outra origem não autorizada: {destination.origin} "
                           "(autorize com --allow-redirect-origin se estiver no escopo)")
                return result
            if destination.url in visited:
                self._stop(result, "redirect_loop", f"Loop de redirecionamento em {destination.safe_url}")
                return result
            if redirects >= self.config.max_redirects:
                self._stop(result, "redirect_limit",
                           f"Limite de {self.config.max_redirects} redirecionamentos atingido")
                return result
            redirects += 1
            current = destination.url

    @staticmethod
    def _stop(result: FetchResult, kind: str, message: str) -> None:
        log.warning("%s: %s", kind, message)
        result.redirect_stopped = True
        result.errors.append({"source": "http", "kind": kind, "message": message})
