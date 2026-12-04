"""Normalização e comparação de URLs."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class URLParts:
    scheme: str
    host: str  # sem colchetes, minúsculo, ASCII (IDNA)
    port: int
    path: str
    query: str

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == DEFAULT_PORTS[self.scheme] else f"{host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    @property
    def request_target(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")

    @property
    def url(self) -> str:
        return self.origin + self.request_target

    @property
    def safe_url(self) -> str:
        """URL para relatórios e logs: valores de parâmetros são ocultados."""
        if not self.query:
            return self.url
        pairs = parse_qsl(self.query, keep_blank_values=True)
        query = "&".join(f"{quote(k, safe='')}=<redacted>" for k, _ in pairs)
        return f"{self.origin}{self.path}?{query}"

    @property
    def is_ip_literal(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True


def encode_component(value: str) -> str:
    """Codifica caracteres não ASCII preservando escapes e delimitadores."""
    return quote(value, safe="/%:@!$&'()*+,;=-._~?")


def same_origin(a: URLParts, b: URLParts) -> bool:
    return (a.scheme, a.host, a.port) == (b.scheme, b.host, b.port)


def split_url(url: str) -> URLParts:
    """Divide uma URL já validada (use validators.parse_url para entrada externa)."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    return URLParts(
        scheme=scheme,
        host=(parts.hostname or "").rstrip("."),
        port=parts.port if parts.port is not None else DEFAULT_PORTS[scheme],
        path=encode_component(parts.path or "/"),
        query=encode_component(parts.query),
    )
