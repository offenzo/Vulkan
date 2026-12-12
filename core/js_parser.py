"""Parser JavaScript leve (instruções + expressões) sobre os tokens de js_tokens.

Gera uma AST simplificada, suficiente para rastrear atribuições, chamadas, concatenações e templates.
Não implementa toda a linguagem: em trechos não suportados levanta ParseError por instrução e o
parser se ressincroniza na próxima instrução (os erros são devolvidos para o relatório).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.js_tokens import Token

KEYWORDS = frozenset({
    "var", "let", "const", "function", "return", "if", "else", "for", "while", "do", "switch", "case", "default",
    "try", "catch", "finally", "throw", "break", "continue", "class", "new", "delete", "typeof", "void", "in",
    "instanceof", "import", "export", "debugger", "with", "yield", "await", "extends", "super", "async"})
ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ">>>=", "**=", "&&=",
                        "||=", "??="})
PRECEDENCE = {"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7,
              "<": 8, ">": 8, "<=": 8, ">=": 8, "instanceof": 8, "in": 8, "<<": 9, ">>": 9, ">>>": 9,
              "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12}
PREFIX_PUNCT = frozenset({"!", "~", "+", "-", "++", "--", "..."})
PREFIX_WORDS = frozenset({"typeof", "void", "delete", "await", "yield"})
MAX_DEPTH = 150


class ParseError(Exception):
    def __init__(self, message: str, line: int = 0, col: int = 0) -> None:
        super().__init__(f"{message} (linha {line}, coluna {col})")
        self.line, self.col = line, col


@dataclass
class Node:
    kind: str  # id str num tpl member call new bin cond un assign func obj arr seq re other
    val: Any = None
    kids: list["Node"] = field(default_factory=list)
    line: int = 0
    col: int = 0


@dataclass
class Func:
    name: str | None
    params: list[Any]  # padrões de ligação
    body: list["Stmt"] | None
    expr: Node | None
    line: int = 0
    col: int = 0
    is_async: bool = False


@dataclass
class Stmt:
    kind: str  # decl expr func return block if loop try
    items: list[Any] = field(default_factory=list)
    node: Node | None = None
    name: str | None = None
    func: Func | None = None
    alt: list["Stmt"] | None = None
    pattern: Any = None  # loop for-of/in: padrão ligado ao iterável
    line: int = 0
    col: int = 0


# Padrões: ("name", n) | ("obj", [(chave, padrão)]) | ("arr", [padrão|None]) | ("rest", padrão)


def pattern_names(pattern: Any) -> list[str]:
    if pattern is None:
        return []
    kind = pattern[0]
    if kind == "name":
        return [pattern[1]]
    if kind == "rest":
        return pattern_names(pattern[1])
    if kind == "obj":
        return [n for _, p in pattern[1] for n in pattern_names(p)]
    return [n for p in pattern[1] for n in pattern_names(p)]


class Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.t = tokens
        self.i = 0
        self.errors: list[str] = []
        self.depth = 0

    # ------------------------------------------------------------ utilidades
    @property
    def eof(self) -> bool:
        return self.i >= len(self.t)

    def peek(self, k: int = 0) -> Token | None:
        j = self.i + k
        return self.t[j] if j < len(self.t) else None

    def is_p(self, value: str, k: int = 0) -> bool:
        tok = self.peek(k)
        return tok is not None and tok.kind == "p" and tok.value == value

    def is_id(self, value: str, k: int = 0) -> bool:
        tok = self.peek(k)
        return tok is not None and tok.kind == "id" and tok.value == value

    def next(self) -> Token:
        tok = self.peek()
        if tok is None:
            last = self.t[-1] if self.t else None
            raise ParseError("fim inesperado do código", last.line if last else 0, last.col if last else 0)
        self.i += 1
        return tok

    def expect(self, value: str) -> Token:
        tok = self.peek()
        if tok is None or tok.kind != "p" or tok.value != value:
            raise ParseError(f"esperado {value!r}", *(self._pos(tok)))
        self.i += 1
        return tok

    def _pos(self, tok: Token | None) -> tuple[int, int]:
        tok = tok or (self.t[-1] if self.t else None)
        return (tok.line, tok.col) if tok else (0, 0)

    def match_p(self, value: str) -> bool:
        if self.is_p(value):
            self.i += 1
            return True
        return False

    # ------------------------------------------------------------ instruções
    def parse_program(self) -> list[Stmt]:
        out: list[Stmt] = []
        while not self.eof:
            out.extend(self._safe_statement())
        return out

    def _safe_statement(self) -> list[Stmt]:
        start = self.i
        try:
            stmt = self.statement()
            return [stmt] if stmt else []
        except ParseError as exc:
            self.errors.append(str(exc))
            self.i = max(self.i, start)
            if not (self.i > start and self.t[self.i - 1].kind == "p" and self.t[self.i - 1].value == ";"):
                self._resync(start)
            return []

    def _resync(self, start: int) -> None:
        depth = 0
        while not self.eof:
            tok = self.t[self.i]
            if tok.kind == "p":
                if tok.value in ("{", "(", "["):
                    depth += 1
                elif tok.value in ("}", ")", "]"):
                    if depth == 0:
                        break
                    depth -= 1
                elif tok.value == ";" and depth == 0:
                    self.i += 1
                    return
            self.i += 1
        if self.i == start and not self.eof:
            self.i += 1  # garante progresso

    def block_body(self) -> list[Stmt]:
        """Instruções até '}' (consome o '}')."""
        out: list[Stmt] = []
        while not self.eof and not self.is_p("}"):
            out.extend(self._safe_statement())
        self.expect("}")
        return out

    def statement(self) -> Stmt | None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ParseError("aninhamento excessivo", *self._pos(self.peek()))
        try:
            return self._statement()
        finally:
            self.depth -= 1

    def _statement(self) -> Stmt | None:
        tok = self.peek()
        assert tok is not None
        line, col = tok.line, tok.col
        if tok.kind == "p":
            if tok.value == ";":
                self.i += 1
                return None
            if tok.value == "{":
                self.i += 1
                return Stmt("block", self.block_body(), line=line, col=col)
        if tok.kind == "id":
            word = tok.value
            nxt = self.peek(1)
            if word in ("var", "const") or (word == "let" and nxt is not None and (
                    nxt.kind == "id" or (nxt.kind == "p" and nxt.value in ("[", "{")))):
                return self._declaration(word)
            if word == "function" or (word == "async" and self.is_id("function", 1) and not nxt.nl):
                if word == "async":
                    self.i += 1
                func = self._function(is_async=word == "async")
                if func.name is None:
                    raise ParseError("função sem nome em instrução", line, col)
                return Stmt("func", name=func.name, func=func, line=line, col=col)
            if word == "class":
                return self._class_statement()
            if word == "return":
                self.i += 1
                node = None
                nt = self.peek()
                if nt is not None and not nt.nl and not (nt.kind == "p" and nt.value in (";", "}")):
                    node = self.expression()
                self._end()
                return Stmt("return", node=node, line=line, col=col)
            if word == "if":
                return self._if()
            if word in ("for", "while", "do"):
                return self._loop(word)
            if word == "switch":
                return self._switch()
            if word == "try":
                return self._try()
            if word == "throw":
                self.i += 1
                node = self.expression()
                self._end()
                return Stmt("expr", node=node, line=line, col=col)
            if word in ("break", "continue"):
                self.i += 1
                nt = self.peek()
                if nt is not None and nt.kind == "id" and not nt.nl and nt.value not in KEYWORDS:
                    self.i += 1
                self._end()
                return None
            if word == "debugger":
                self.i += 1
                self._end()
                return None
            if word == "import" and not (self.is_p("(", 1) or self.is_p(".", 1)):
                while not self.eof and not self.is_p(";"):
                    nt = self.next()
                    if nt.kind == "str":
                        break
                self.match_p(";")
                return None
            if word == "export":
                self.i += 1
                if self.is_id("default"):
                    self.i += 1
                if self.is_p("{") or self.is_p("*"):
                    depth = 0
                    while not self.eof:
                        nt = self.next()
                        if nt.kind == "p" and nt.value == "{":
                            depth += 1
                        elif nt.kind == "p" and nt.value == "}":
                            depth -= 1
                        elif nt.kind == "p" and nt.value == ";" and depth <= 0:
                            break
                        elif nt.kind == "str" and depth <= 0:
                            self.match_p(";")
                            break
                    return None
                return self._statement()
            if nxt is not None and nxt.kind == "p" and nxt.value == ":" and word not in KEYWORDS \
                    and word not in ("default",):
                self.i += 2  # rótulo
                return self._statement()
        node = self.expression()
        self._end()
        return Stmt("expr", node=node, line=line, col=col)

    def _end(self) -> None:
        if self.match_p(";"):
            return
        tok = self.peek()
        if tok is None or tok.nl or (tok.kind == "p" and tok.value == "}"):
            return
        raise ParseError(f"fim de instrução esperado, encontrado {tok.value!r}", tok.line, tok.col)

    def _body(self) -> list[Stmt]:
        stmt = self.statement()
        if stmt is None:
            return []
        return stmt.items if stmt.kind == "block" else [stmt]

    def _paren_expr(self) -> Node:
        self.expect("(")
        node = self.expression()
        self.expect(")")
        return node

    def _if(self) -> Stmt:
        tok = self.next()
        cond = self._paren_expr()
        then = self._body()
        alt = None
        if self.is_id("else"):
            self.i += 1
            alt = self._body()
        return Stmt("if", then, node=cond, alt=alt, line=tok.line, col=tok.col)

    def _loop(self, word: str) -> Stmt:
        tok = self.next()
        if word == "do":
            body = self._body()
            if not self.is_id("while"):
                raise ParseError("'while' esperado", *self._pos(self.peek()))
            self.i += 1
            cond = self._paren_expr()
            self.match_p(";")
            return Stmt("loop", body, node=cond, line=tok.line, col=tok.col)
        self.expect("(")
        if word == "while":
            cond = self.expression()
            self.expect(")")
            return Stmt("loop", self._body(), node=cond, line=tok.line, col=tok.col)
        pre: list[Stmt] = []
        pattern: Any = None
        iterable: Node | None = None
        nt = self.peek()
        if nt is not None and nt.kind == "id" and nt.value in ("var", "let", "const"):
            save = self.i
            self.i += 1
            try:
                pattern = self.pattern()
            except ParseError:
                pattern = None
            if pattern is not None and (self.is_id("of") or self.is_id("in")):
                self.i += 1
                iterable = self.expression()
                self.expect(")")
                return Stmt("loop", self._body(), node=iterable, pattern=pattern, name="iter",
                            line=tok.line, col=tok.col)
            self.i = save
            pre.append(self._declaration(nt.value, in_for=True))
        elif not self.is_p(";"):
            expr = self.expression()
            if self.is_id("of") or self.is_id("in"):
                self.i += 1
                iterable = self.expression()
                self.expect(")")
                return Stmt("loop", self._body(), node=iterable, pattern=None, name="iter",
                            line=tok.line, col=tok.col)
            pre.append(Stmt("expr", node=expr, line=tok.line, col=tok.col))
        self.expect(";")
        cond = None if self.is_p(";") else self.expression()
        self.expect(";")
        update = None if self.is_p(")") else self.expression()
        self.expect(")")
        body = self._body()
        if update is not None:
            body = body + [Stmt("expr", node=update, line=tok.line, col=tok.col)]
        # 'for' agrupa a inicialização (executa sempre) e o laço interno (pode não executar)
        return Stmt("loop", pre + [Stmt("loop", body, node=cond, line=tok.line, col=tok.col)],
                    name="for", line=tok.line, col=tok.col)

    def _switch(self) -> Stmt:
        tok = self.next()
        disc = self._paren_expr()
        self.expect("{")
        items: list[Stmt] = [Stmt("expr", node=disc, line=tok.line, col=tok.col)]
        while not self.eof and not self.is_p("}"):
            if self.is_id("case"):
                self.i += 1
                self.expression()
                self.expect(":")
            elif self.is_id("default"):
                self.i += 1
                self.expect(":")
            else:
                items.extend(self._safe_statement())
        self.expect("}")
        return Stmt("block", items, line=tok.line, col=tok.col)

    def _try(self) -> Stmt:
        tok = self.next()
        self.expect("{")
        items = self.block_body()
        if self.is_id("catch"):
            self.i += 1
            param = None
            if self.match_p("("):
                param = self.pattern()
                self.expect(")")
            self.expect("{")
            handler = self.block_body()
            if param is not None:
                handler = [Stmt("decl", [(param, None)], line=tok.line, col=tok.col), *handler]
            items.append(Stmt("block", handler, line=tok.line, col=tok.col))
        if self.is_id("finally"):
            self.i += 1
            self.expect("{")
            items.append(Stmt("block", self.block_body(), line=tok.line, col=tok.col))
        return Stmt("block", items, line=tok.line, col=tok.col)

    def _declaration(self, kind: str, in_for: bool = False) -> Stmt:
        tok = self.next()
        items: list[tuple[Any, Node | None]] = []
        while True:
            target = self.pattern()
            init = self.assign() if self.match_p("=") else None
            items.append((target, init))
            if not self.match_p(","):
                break
        if not in_for:
            self._end()
        return Stmt("decl", items, line=tok.line, col=tok.col)

    def pattern(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise ParseError("padrão esperado", *self._pos(None))
        if tok.kind == "id" and tok.value not in KEYWORDS - {"async"}:
            self.i += 1
            return ("name", tok.value)
        if tok.kind == "p" and tok.value == "{":
            self.i += 1
            entries: list[tuple[str | None, Any]] = []
            while not self.is_p("}"):
                if self.match_p("..."):
                    entries.append((None, ("rest", self.pattern())))
                else:
                    key_tok = self.next()
                    if key_tok.kind == "p" and key_tok.value == "[":
                        self.assign()
                        self.expect("]")
                        key = None
                    else:
                        key = key_tok.value
                    inner: Any = ("name", key) if key is not None else ("name", "_")
                    if self.match_p(":"):
                        inner = self.pattern()
                    if self.match_p("="):
                        self.assign()
                    entries.append((key, inner))
                if not self.match_p(","):
                    break
            self.expect("}")
            return ("obj", entries)
        if tok.kind == "p" and tok.value == "[":
            self.i += 1
            elems: list[Any] = []
            while not self.is_p("]"):
                if self.is_p(","):
                    self.i += 1
                    elems.append(None)
                    continue
                if self.match_p("..."):
                    elems.append(("rest", self.pattern()))
                else:
                    elem = self.pattern()
                    if self.match_p("="):
                        self.assign()
                    elems.append(elem)
                if not self.match_p(","):
                    break
            self.expect("]")
            return ("arr", elems)
        raise ParseError(f"padrão inválido: {tok.value!r}", tok.line, tok.col)

    def _function(self, is_async: bool = False) -> Func:
        tok = self.next()  # 'function'
        self.match_p("*")
        name = None
        nt = self.peek()
        if nt is not None and nt.kind == "id" and nt.value not in KEYWORDS:
            name = nt.value
            self.i += 1
        params = self._params()
        self.expect("{")
        body = self.block_body()
        return Func(name, params, body, None, tok.line, tok.col, is_async)

    def _params(self) -> list[Any]:
        self.expect("(")
        params: list[Any] = []
        while not self.is_p(")"):
            if self.match_p("..."):
                params.append(("rest", self.pattern()))
            else:
                params.append(self.pattern())
                if self.match_p("="):
                    self.assign()
            if not self.match_p(","):
                break
        self.expect(")")
        return params

    def _method_func(self, name: str | None, tok: Token) -> Func:
        params = self._params()
        self.expect("{")
        return Func(name, params, self.block_body(), None, tok.line, tok.col)

    def _class_statement(self) -> Stmt:
        tok = self.next()
        nt = self.peek()
        if nt is not None and nt.kind == "id" and nt.value not in ("extends",):
            self.i += 1
        if self.is_id("extends"):
            self.i += 1
            self.unary()
        self.expect("{")
        items: list[Stmt] = []
        while not self.is_p("}"):
            if self.eof:
                raise ParseError("classe não terminada", tok.line, tok.col)
            if self.match_p(";"):
                continue
            while self.peek() is not None and self.peek().kind == "id" and self.peek().value in (
                    "static", "async", "get", "set") and not self.is_p("(", 1) and not self.is_p("=", 1):
                self.i += 1
                if self.is_p("{"):  # bloco estático
                    self.i += 1
                    items.append(Stmt("func", func=Func(None, [], self.block_body(), None, tok.line, tok.col),
                                      line=tok.line, col=tok.col))
                    break
            else:
                self.match_p("*")
                key = self.next()
                if key.kind == "p" and key.value == "[":
                    self.assign()
                    self.expect("]")
                elif key.kind == "p" and key.value == "#":
                    self.next()
                if self.is_p("("):
                    items.append(Stmt("func", func=self._method_func(None, key), line=key.line, col=key.col))
                else:
                    if self.match_p("="):
                        self.assign()
                    self._end()
        self.expect("}")
        return Stmt("block", items, line=tok.line, col=tok.col)

    # ------------------------------------------------------------ expressões
    def expression(self) -> Node:
        first = self.assign()
        if self.is_p(","):
            nodes = [first]
            while self.match_p(","):
                nodes.append(self.assign())
            return Node("seq", None, nodes, first.line, first.col)
        return first

    def _arrow_ahead(self) -> bool:
        tok = self.peek()
        if tok is None:
            return False
        k = 0
        if tok.kind == "id" and tok.value == "async" and not (self.peek(1) and self.peek(1).nl):
            nxt = self.peek(1)
            if nxt is not None and (nxt.kind == "id" and nxt.value not in KEYWORDS or self.is_p("(", 1)):
                k = 1
        cur = self.peek(k)
        if cur is None:
            return False
        if cur.kind == "id" and cur.value not in KEYWORDS:
            return self.is_p("=>", k + 1)
        if cur.kind == "p" and cur.value == "(":
            depth = 0
            j = k
            while self.peek(j) is not None:
                t = self.peek(j)
                if t.kind == "p":
                    if t.value in ("(", "[", "{"):
                        depth += 1
                    elif t.value in (")", "]", "}"):
                        depth -= 1
                        if depth == 0:
                            return self.is_p("=>", j + 1)
                j += 1
        return False

    def _arrow(self) -> Node:
        tok = self.peek()
        is_async = False
        if tok.kind == "id" and tok.value == "async" and (self.peek(1).kind == "id" and self.peek(1).value not in KEYWORDS
                                                          or self.is_p("(", 1)):
            is_async = True
            self.i += 1
        if self.is_p("("):
            params = self._params()
        else:
            params = [("name", self.next().value)]
        self.expect("=>")
        if self.is_p("{"):
            self.i += 1
            func = Func(None, params, self.block_body(), None, tok.line, tok.col, is_async)
        else:
            func = Func(None, params, None, self.assign(), tok.line, tok.col, is_async)
        return Node("func", func, [], tok.line, tok.col)

    def assign(self) -> Node:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ParseError("aninhamento excessivo", *self._pos(self.peek()))
        try:
            if self._arrow_ahead():
                return self._arrow()
            left = self.conditional()
            tok = self.peek()
            if tok is not None and tok.kind == "p" and tok.value in ASSIGN_OPS:
                self.i += 1
                right = self.assign()
                return Node("assign", tok.value, [left, right], left.line, left.col)
            return left
        finally:
            self.depth -= 1

    def conditional(self) -> Node:
        test = self.binary(0)
        if self.match_p("?"):
            a = self.assign()
            self.expect(":")
            b = self.assign()
            return Node("cond", None, [test, a, b], test.line, test.col)
        return test

    def binary(self, min_prec: int) -> Node:
        left = self.unary()
        while True:
            tok = self.peek()
            if tok is None:
                break
            op = tok.value if (tok.kind == "p" or (tok.kind == "id" and tok.value in ("instanceof", "in"))) else None
            prec = PRECEDENCE.get(op) if op else None
            if prec is None or prec < min_prec or prec == 0:
                break
            self.i += 1
            right = self.binary(prec if op == "**" else prec + 1)
            left = Node("bin", op, [left, right], left.line, left.col)
        return left

    def unary(self) -> Node:
        tok = self.peek()
        if tok is None:
            raise ParseError("expressão esperada", *self._pos(None))
        if (tok.kind == "p" and tok.value in PREFIX_PUNCT) or (tok.kind == "id" and tok.value in PREFIX_WORDS):
            self.i += 1
            operand = self.unary()
            return Node("un", tok.value, [operand], tok.line, tok.col)
        if tok.kind == "id" and tok.value == "new":
            return self._postfix(self._new())
        return self._postfix(self.primary())

    def _new(self) -> Node:
        tok = self.next()
        if self.is_p(".") and self.is_id("target", 1):
            self.i += 2
            return Node("other", "new.target", [], tok.line, tok.col)
        callee = self.primary() if not self.is_id("new") else self._new()
        while True:  # membro sem chamada
            if self.is_p("."):
                self.i += 1
                name = self.next()
                callee = Node("member", name.value, [callee], callee.line, callee.col)
            elif self.is_p("["):
                self.i += 1
                idx = self.expression()
                self.expect("]")
                callee = self._computed(callee, idx)
            else:
                break
        args = self._args() if self.is_p("(") else []
        return Node("new", None, [callee, *args], tok.line, tok.col)

    def _computed(self, obj: Node, idx: Node) -> Node:
        if idx.kind == "str":
            return Node("member", idx.val, [obj], obj.line, obj.col)
        return Node("member", None, [obj, idx], obj.line, obj.col)

    def _args(self) -> list[Node]:
        self.expect("(")
        args: list[Node] = []
        while not self.is_p(")"):
            args.append(self.assign())
            if not self.match_p(","):
                break
        self.expect(")")
        return args

    def _postfix(self, node: Node) -> Node:
        while True:
            tok = self.peek()
            if tok is None:
                break
            if tok.kind == "p" and tok.value in (".", "?."):
                self.i += 1
                if tok.value == "?." and self.is_p("("):
                    node = Node("call", None, [node, *self._args()], node.line, node.col)
                elif tok.value == "?." and self.is_p("["):
                    self.i += 1
                    idx = self.expression()
                    self.expect("]")
                    node = self._computed(node, idx)
                else:
                    if self.is_p("#"):
                        self.i += 1
                    name = self.next()
                    if name.kind != "id":
                        raise ParseError("nome de propriedade esperado", name.line, name.col)
                    node = Node("member", name.value, [node], node.line, node.col)
            elif tok.kind == "p" and tok.value == "[":
                self.i += 1
                idx = self.expression()
                self.expect("]")
                node = self._computed(node, idx)
            elif tok.kind == "p" and tok.value == "(":
                node = Node("call", None, [node, *self._args()], node.line, node.col)
            elif tok.kind == "tpl" and not tok.nl:
                node = Node("call", None, [node, self._template(self.next())], node.line, node.col)
            elif tok.kind == "p" and tok.value in ("++", "--") and not tok.nl:
                self.i += 1
                node = Node("un", tok.value + "post", [node], node.line, node.col)
            else:
                break
        return node

    def _template(self, tok: Token) -> Node:
        kids = []
        for tokens in tok.exprs:
            sub = Parser(tokens)
            sub.depth = self.depth
            kids.append(sub.expression())
            if not sub.eof:
                raise ParseError("expressão de template inválida", tok.line, tok.col)
        return Node("tpl", list(tok.chunks), kids, tok.line, tok.col)

    def primary(self) -> Node:
        tok = self.next()
        line, col = tok.line, tok.col
        if tok.kind == "str":
            return Node("str", tok.value, [], line, col)
        if tok.kind == "num":
            return Node("num", tok.value, [], line, col)
        if tok.kind == "tpl":
            return self._template(tok)
        if tok.kind == "re":
            return Node("re", tok.value, [], line, col)
        if tok.kind == "id":
            word = tok.value
            if word == "function" or (word == "async" and self.is_id("function")):
                self.i -= 1
                is_async = word == "async"
                if is_async:
                    self.i += 1
                func = self._function(is_async)
                return Node("func", func, [], line, col)
            if word == "class":
                self.i -= 1
                self._class_statement()
                return Node("other", "class", [], line, col)
            if word in ("null", "true", "false", "undefined", "NaN", "Infinity"):
                return Node("num", word, [], line, col)
            if word in KEYWORDS - {"async", "await", "yield", "of", "let"} and word not in ("this", "super"):
                raise ParseError(f"palavra reservada inesperada {word!r}", line, col)
            return Node("id", word, [], line, col)
        if tok.kind == "p":
            if tok.value == "(":
                node = self.expression()
                self.expect(")")
                return node
            if tok.value == "[":
                kids: list[Node] = []
                while not self.is_p("]"):
                    if self.is_p(","):
                        self.i += 1
                        continue
                    kids.append(self.assign())
                    if not self.match_p(","):
                        break
                self.expect("]")
                return Node("arr", None, kids, line, col)
            if tok.value == "{":
                return self._object(tok)
        raise ParseError(f"token inesperado {tok.value!r}", line, col)

    def _object(self, tok: Token) -> Node:
        values: list[Node] = []
        keys: list[str | None] = []
        while not self.is_p("}"):
            if self.eof:
                raise ParseError("objeto não terminado", tok.line, tok.col)
            if self.match_p("..."):
                values.append(self.assign())
                keys.append(None)
            else:
                key_tok = self.next()
                while key_tok.kind == "id" and key_tok.value in ("get", "set", "async") \
                        and not (self.is_p(":") or self.is_p("(") or self.is_p(",") or self.is_p("}")):
                    key_tok = self.next()
                if key_tok.kind == "p" and key_tok.value == "*":
                    key_tok = self.next()
                key: str | None = key_tok.value
                if key_tok.kind == "p" and key_tok.value == "[":
                    self.assign()
                    self.expect("]")
                    key = None
                if self.match_p(":"):
                    values.append(self.assign())
                elif self.is_p("("):
                    func = self._method_func(None, key_tok)
                    values.append(Node("func", func, [], key_tok.line, key_tok.col))
                else:  # abreviação {a}
                    if self.match_p("="):
                        self.assign()
                    values.append(Node("id", key_tok.value, [], key_tok.line, key_tok.col))
                keys.append(key)
            if not self.match_p(","):
                break
        self.expect("}")
        return Node("obj", keys, values, tok.line, tok.col)


def parse(tokens: list[Token]) -> tuple[list[Stmt], list[str]]:
    parser = Parser(tokens)
    program = parser.parse_program()
    return program, parser.errors
