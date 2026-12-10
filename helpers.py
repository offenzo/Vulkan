"""Funções auxiliares genéricas, sem dependência de módulos de análise."""
from __future__ import annotations

import re


def clean_text(text: object) -> str:
    """Neutraliza caracteres de controle vindos do servidor (injeção no terminal)."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def decode_body(body: bytes, content_type: str, limit: int) -> str:
    """Decodifica até `limit` bytes usando o charset declarado (UTF-8 como alternativa)."""
    match = re.search(r"charset\s*=\s*\"?([\w.:-]+)", content_type, re.IGNORECASE)
    chunk = body[:limit]
    try:
        return chunk.decode(match.group(1) if match else "utf-8", errors="replace")
    except (LookupError, ValueError):
        return chunk.decode("utf-8", errors="replace")
