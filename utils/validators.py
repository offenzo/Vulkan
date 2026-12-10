"""Validação de URLs, restrições de escopo e proteção contra SSRF."""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
from dataclasses import replace
from typing import Callable
from urllib.parse import urlsplit

from config import METADATA_ADDRESSES, METADATA_HOSTNAMES, SENSITIVE_PORTS, ScanConfig
from utils.url_utils import URLParts, split_url

Resolver = Callable[[str, int], list[str]]


class ValidationError(Exception):
    """URL inválida ou malformada."""


class BlockedTargetError(ValidationError):
    """Destino proibido pela política de segurança."""


class DNSResolutionError(ValidationError):
    """Falha ou demora na resolução de nomes."""


_LOCAL_V4 = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))
_LOCAL_V6 = tuple(ipaddress.ip_network(n) for n in ("::1/128", "fc00::/7"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")
_METADATA = frozenset(ipaddress.ip_address(a) for a in METADATA_ADDRESSES)
_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")
_HOST_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def check_address(address: str, allow_local: bool) -> None:
    """Levanta BlockedTargetError se o IP não puder ser acessado."""
    if "%" in address:
        raise BlockedTargetError(f"Endereço com zona/escopo não permitido: {address}")
    ip = ipaddress.ip_address(address)
    if ip in _METADATA:
        raise BlockedTargetError(f"Endpoint de metadados de nuvem bloqueado: {ip}")
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour
        if ip in _NAT64:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.teredo:
            raise BlockedTargetError(f"Endereço Teredo bloqueado: {ip}")
        if embedded:
            check_address(str(embedded), allow_local)
            return
    if ip.is_link_local:
        raise BlockedTargetError(f"Endereço link-local bloqueado: {ip}")
    if ip.is_multicast or ip.is_unspecified:
        raise BlockedTargetError(f"Endereço multicast/não especificado bloqueado: {ip}")
    networks = _LOCAL_V4 if ip.version == 4 else _LOCAL_V6
    if any(ip in net for net in networks):
        if not allow_local:
            raise BlockedTargetError(
                f"Destino local/privado bloqueado: {ip} (use --allow-local em laboratório autorizado)")
        return
    if ip.is_reserved or not ip.is_global or (ip.version == 6 and ip not in _GLOBAL_V6):
        raise BlockedTargetError(f"Endereço reservado ou não roteável bloqueado: {ip}")


def _normalize_host(host: str) -> str:
    if ":" in host:  # literal IPv6
        if "%" in host:
            raise ValidationError("Zonas IPv6 (%) não são permitidas")
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError as exc:
            raise ValidationError(f"Endereço IPv6 inválido: {host!r}") from exc
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValidationError(f"Nome de host inválido: {host!r}") from exc
    labels = ascii_host.split(".")
    if not ascii_host or len(ascii_host) > 253 or not all(_HOST_LABEL.match(x) for x in labels):
        raise ValidationError(f"Nome de host inválido: {host!r}")
    if _NUMERIC_LABEL.match(labels[-1]):
        # Só o formato IPv4 canônico é aceito (rejeita decimal, hex, octal, abreviado).
        try:
            ipaddress.IPv4Address(ascii_host)
        except ValueError as exc:
            raise BlockedTargetError(f"Representação incomum de IP rejeitada: {host!r}") from exc
    return ascii_host


def parse_url(url: str) -> URLParts:
    """Valida a sintaxe de uma URL HTTP(S) e a normaliza (sem acesso à rede)."""
    if not url or len(url) > 2048:
        raise ValidationError("URL vazia ou longa demais (máximo 2048 caracteres)")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise ValidationError("URL contém espaços, barras invertidas ou caracteres de controle")
    try:
        raw = urlsplit(url)
        port = raw.port
    except ValueError as exc:
        raise ValidationError(f"URL malformada: {exc}") from exc
    if raw.scheme.lower() not in ("http", "https"):
        raise ValidationError("Somente os esquemas http:// e https:// são permitidos")
    if "@" in raw.netloc:
        raise ValidationError("Credenciais na URL não são permitidas")
    if not raw.hostname:
        raise ValidationError("URL sem host")
    if port == 0:
        raise ValidationError("Porta 0 é inválida")
    parts = split_url(url)
    return replace(parts, host=_normalize_host(raw.hostname))


def system_resolver(timeout: float) -> Resolver:
    """Resolvedor do sistema com prazo máximo (getaddrinfo não possui timeout)."""

    def resolve(host: str, port: int) -> list[str]:
        result: queue.Queue = queue.Queue(maxsize=1)

        def worker() -> None:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                result.put((list(dict.fromkeys(str(i[4][0]) for i in infos)), None))
            except (OSError, UnicodeError) as exc:
                result.put((None, exc))

        threading.Thread(target=worker, daemon=True).start()
        try:
            addresses, error = result.get(timeout=timeout)
        except queue.Empty:
            raise DNSResolutionError(f"Tempo esgotado ao resolver {host}") from None
        if error:
            raise DNSResolutionError(f"Falha de DNS para {host}: {error}")
        return addresses

    return resolve


def validate_target(url: str, config: ScanConfig, resolver: Resolver | None = None
                    ) -> tuple[URLParts, list[str]]:
    """Valida URL, porta e TODOS os IPs resolvidos. Retorna os IPs aprovados."""
    parts = parse_url(url)
    if parts.host in METADATA_HOSTNAMES:
        raise BlockedTargetError(f"Host de metadados de nuvem bloqueado: {parts.host}")
    if parts.port in SENSITIVE_PORTS:
        raise BlockedTargetError(f"Porta de serviço sensível bloqueada: {parts.port}")
    if parts.is_ip_literal:
        addresses = [parts.host]
    else:
        if not config.allow_local and (parts.host == "localhost" or parts.host.endswith(".localhost")):
            raise BlockedTargetError("localhost bloqueado (use --allow-local em laboratório autorizado)")
        resolve = resolver or system_resolver(config.dns_timeout)
        try:
            addresses = resolve(parts.host, parts.port)
        except OSError as exc:
            raise DNSResolutionError(f"Falha de DNS para {parts.host}: {exc}") from exc
    if not addresses:
        raise DNSResolutionError(f"Nenhum endereço encontrado para {parts.host}")
    for address in addresses:  # um único IP proibido reprova o host inteiro
        check_address(address, config.allow_local)
    return parts, addresses
