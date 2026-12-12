"""Tokenizador JavaScript em Python puro (sem regex ingênua para estruturas).

Reconhece comentários, strings (com escapes), template strings com `${}` aninhado, literais de
regex (por contexto), números, identificadores e pontuadores, preservando linha e coluna.
Não interpreta nem executa o código.
"""
from __future__ import annotations

from dataclasses import dataclass, field

PUNCTUATORS = sorted([
    ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=",
    "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**",
    "{", "}", "(", ")", "[", "]", ";", ",", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^", "!", "~", "?",
    ":", "=", ".", "@", "#"], key=len, reverse=True)
REGEX_AFTER_KEYWORDS = frozenset({"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new",
                                  "else", "do", "instanceof", "yield", "await"})
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
MAX_TEMPLATE_DEPTH = 20


class JSLexError(Exception):
    def __init__(self, message: str, line: int, col: int) -> None:
        super().__init__(f"{message} (linha {line}, coluna {col})")
        self.line, self.col = line, col


@dataclass
class Token:
    kind: str  # id | num | str | tpl | re | p
    value: str
    line: int
    col: int
    nl: bool = False  # há quebra de linha antes do token (inserção automática de ';')
    chunks: list[str] = field(default_factory=list)  # tpl: partes estáticas (len(exprs)+1)
    exprs: list[list["Token"]] = field(default_factory=list)  # tpl: tokens de cada ${...}


class _Lexer:
    def __init__(self, src: str, pos: int, line: int, col: int, limit: list[int], depth: int = 0) -> None:
        self.src, self.pos, self.line, self.col = src, pos, line, col
        self.limit, self.depth = limit, depth  # limit: [tokens restantes]
        self.tokens: list[Token] = []

    # utilitários de posição
    def _advance(self, count: int = 1) -> None:
        for _ in range(count):
            if self.pos < len(self.src) and self.src[self.pos] == "\n":
                self.line += 1
                self.col = 1
            else:
                self.col += 1
            self.pos += 1

    def _regex_allowed(self) -> bool:
        if not self.tokens:
            return True
        last = self.tokens[-1]
        if last.kind == "p":
            return last.value not in (")", "]", "}")
        if last.kind == "id":
            return last.value in REGEX_AFTER_KEYWORDS
        return False

    def run(self, stop_at_brace: bool = False) -> list[Token]:
        src, nl, braces = self.src, False, 0
        while self.pos < len(src):
            ch = src[self.pos]
            if ch == "\n":
                nl = True
                self._advance()
                continue
            if ch in " \t\r\f\v ﻿  ":
                self._advance()
                continue
            if src.startswith("//", self.pos) or (src.startswith("<!--", self.pos) and not self.tokens):
                while self.pos < len(src) and src[self.pos] != "\n":
                    self._advance()
                continue
            if src.startswith("/*", self.pos):
                end = src.find("*/", self.pos + 2)
                if end < 0:
                    raise JSLexError("comentário não terminado", self.line, self.col)
                if "\n" in src[self.pos:end]:
                    nl = True
                self._advance(end + 2 - self.pos)
                continue
            self.limit[0] -= 1
            if self.limit[0] < 0:
                raise JSLexError("limite de tokens excedido", self.line, self.col)
            line, col = self.line, self.col
            if ch in "\"'":
                token = Token("str", self._string(ch), line, col, nl)
            elif ch == "`":
                token = self._template(line, col, nl)
            elif ch.isdigit() or (ch == "." and self.pos + 1 < len(src) and src[self.pos + 1].isdigit()):
                token = Token("num", self._number(), line, col, nl)
            elif ch.isalpha() or ch in "_$\\" or ord(ch) > 127:
                token = Token("id", self._identifier(), line, col, nl)
            elif ch == "/" and self._regex_allowed():
                token = Token("re", self._regex(), line, col, nl)
            else:
                punct = next((p for p in PUNCTUATORS if src.startswith(p, self.pos)), None)
                if punct is None:
                    raise JSLexError(f"caractere inesperado {ch!r}", line, col)
                if stop_at_brace:
                    if punct == "{":
                        braces += 1
                    elif punct == "}":
                        if braces == 0:
                            self._advance()
                            return self.tokens
                        braces -= 1
                self._advance(len(punct))
                token = Token("p", punct, line, col, nl)
            self.tokens.append(token)
            nl = False
        if stop_at_brace:
            raise JSLexError("${ sem fechamento", self.line, self.col)
        return self.tokens

    def _number(self) -> str:
        start = self.pos
        src = self.src
        while self.pos < len(src) and (src[self.pos].isalnum() or src[self.pos] in "._"):
            if src[self.pos] in "eE" and self.pos + 1 < len(src) and src[self.pos + 1] in "+-" \
                    and not src.startswith(("0x", "0X"), start):
                self._advance()
            self._advance()
        return src[start:self.pos]

    def _identifier(self) -> str:
        start = self.pos
        src = self.src
        while self.pos < len(src) and (src[self.pos].isalnum() or src[self.pos] in "_$\\" or ord(src[self.pos]) > 127):
            self._advance()
        return src[start:self.pos]

    def _escape(self) -> str:
        """Consome uma sequência de escape (após a barra) e devolve o texto decodificado."""
        src = self.src
        ch = src[self.pos]
        self._advance()
        if ch in ESCAPES and not (ch == "0" and self.pos < len(src) and src[self.pos].isdigit()):
            return ESCAPES[ch]
        if ch == "x" and re_hex(src[self.pos:self.pos + 2], 2):
            value = chr(int(src[self.pos:self.pos + 2], 16))
            self._advance(2)
            return value
        if ch == "u":
            if src.startswith("{", self.pos):
                end = src.find("}", self.pos)
                if end > 0 and re_hex(src[self.pos + 1:end], None):
                    value = src[self.pos + 1:end]
                    self._advance(end + 1 - self.pos)
                    try:
                        return chr(int(value, 16))
                    except (ValueError, OverflowError):
                        return "�"
            elif re_hex(src[self.pos:self.pos + 4], 4):
                value = chr(int(src[self.pos:self.pos + 4], 16))
                self._advance(4)
                return value
        if ch == "\r" and self.pos < len(src) and src[self.pos] == "\n":
            self._advance()
            return ""
        if ch in "\r\n  ":
            return ""
        return ch

    def _string(self, quote: str) -> str:
        line, col = self.line, self.col
        self._advance()
        out: list[str] = []
        src = self.src
        while self.pos < len(src):
            ch = src[self.pos]
            if ch == quote:
                self._advance()
                return "".join(out)
            if ch == "\n":
                break
            if ch == "\\":
                self._advance()
                if self.pos >= len(src):
                    break
                out.append(self._escape())
                continue
            out.append(ch)
            self._advance()
        raise JSLexError("string não terminada", line, col)

    def _regex(self) -> str:
        line, col = self.line, self.col
        src = self.src
        start = self.pos
        self._advance()
        in_class = False
        while self.pos < len(src):
            ch = src[self.pos]
            if ch == "\n":
                break
            if ch == "\\":
                self._advance(2)
                continue
            if ch == "[":
                in_class = True
            elif ch == "]":
                in_class = False
            elif ch == "/" and not in_class:
                self._advance()
                while self.pos < len(src) and src[self.pos].isalpha():
                    self._advance()
                return src[start:self.pos]
            self._advance()
        raise JSLexError("regex não terminada", line, col)

    def _template(self, line: int, col: int, nl: bool) -> Token:
        if self.depth >= MAX_TEMPLATE_DEPTH:
            raise JSLexError("template aninhado demais", line, col)
        src = self.src
        self._advance()
        token = Token("tpl", "", line, col, nl)
        current: list[str] = []
        while self.pos < len(src):
            ch = src[self.pos]
            if ch == "`":
                self._advance()
                token.chunks.append("".join(current))
                return token
            if ch == "\\":
                self._advance()
                if self.pos >= len(src):
                    break
                current.append(self._escape())
                continue
            if ch == "$" and src.startswith("${", self.pos):
                self._advance(2)
                token.chunks.append("".join(current))
                current = []
                sub = _Lexer(src, self.pos, self.line, self.col, self.limit, self.depth + 1)
                token.exprs.append(sub.run(stop_at_brace=True))
                self.pos, self.line, self.col = sub.pos, sub.line, sub.col
                continue
            current.append(ch)
            self._advance()
        raise JSLexError("template não terminada", line, col)


def re_hex(text: str, size: int | None) -> bool:
    if not text or (size is not None and len(text) != size):
        return False
    return all(c in "0123456789abcdefABCDEF" for c in text)


def tokenize(source: str, max_tokens: int = 50_000, line: int = 1, col: int = 1) -> list[Token]:
    """Converte JavaScript em tokens. Levanta JSLexError em código malformado ou acima do limite."""
    if source.startswith("#!"):
        source = "//" + source[2:]
    return _Lexer(source, 0, line, col, [max_tokens]).run()
