"""Módulo 'dom': análise ESTÁTICA de DOM-based XSS (sources -> sinks) em scripts inline e externos.

Estratégia: tokenizador (core/js_tokens) + parser leve (core/js_parser) + interpretação abstrata
simples: cada valor carrega os "fluxos" de dados controláveis que o originaram, o caminho percorrido
(variáveis, funções) e as sanitizações aplicadas. Um finding exige um caminho source -> sink
encontrado na AST; presença de ambos no mesmo arquivo nunca basta. Nada é executado e nenhum
navegador é usado, portanto nenhum achado é CONFIRMED.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from typing import Any, Callable

from config import ScanConfig
from core.crawler import classify_url
from core.headers_check import blocks_inline_script, exposure_for
from core.js_parser import Func, Node, Stmt, parse, pattern_names
from core.js_tokens import JSLexError, tokenize
from core.models import Confidence as C, Evidence, Finding, ModuleResult, Status as S
from core.scorer import calculate_score, dom_factors, severity_for
from utils.helpers import clean_text, decode_body
from utils.http_client import FetchResult, HTTPClient, HTTPClientError, HTTPResponse, RequestLimitExceeded
from utils.logger import get_logger
from utils.url_utils import URLParts, same_origin
from utils.validators import ValidationError

log = get_logger("dom")

CATEGORY = "DOM_XSS"
REFERENCES = [
    "https://owasp.org/www-community/attacks/DOM_Based_XSS",
    "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
]
STATIC_NOTE = ("Análise estática: nenhum JavaScript foi executado; o fluxo é plausível, não comprovado em execução.")
MAX_SNIPPET = 160
MAX_PATH = 12
MAX_FLOWS_PER_VAL = 16
MAX_STEPS = 400_000
MAX_LIST = 200  # sources, sinks, scripts, fluxos registrados nos detalhes
JS_TYPES = frozenset({"", "text/javascript", "application/javascript", "application/x-javascript",
                      "text/ecmascript", "application/ecmascript", "module", "text/jsx", "jsx"})
ENTITIES = {"&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&#34;": '"', "&#x22;": '"',
            "&#39;": "'", "&#x27;": "'", "&apos;": "'"}
ESCAPE_CHARS = frozenset("<>&\"'")
LOCATION_PROPS = frozenset({"search", "hash", "href", "pathname"})

# --------------------------------------------------------------- tabelas

SOURCES = {  # nome normalizado -> categoria
    "location.search": "url", "location.hash": "url", "location.href": "url", "location.pathname": "url",
    "document.URL": "url", "document.documentURI": "url", "document.baseURI": "url",
    "document.referrer": "referrer", "name": "window_name", "document.cookie": "cookie"}
GLOBAL_PREFIXES = ("window.", "self.", "globalThis.", "top.", "parent.")

HTML_PROPS = frozenset({"innerHTML", "outerHTML", "srcdoc"})
SAFE_PROPS = frozenset({"textContent", "innerText", "nodeValue"})
NAV_GENERIC_PROPS = frozenset({"href", "src", "action", "formAction", "data", "poster"})
TIMER_FUNCS = frozenset({"setTimeout", "setInterval", "setImmediate"})
JQ_HTML_METHODS = frozenset({"html", "append", "prepend", "after", "before", "appendTo", "prependTo", "replaceWith"})
PROPAGATING_METHODS = frozenset({
    "substring", "substr", "slice", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toString",
    "concat", "split", "join", "at", "charAt", "padStart", "padEnd", "repeat", "normalize", "get", "getAll",
    "match", "exec", "toLocaleLowerCase", "toLocaleUpperCase", "valueOf", "flat", "pop", "shift", "values"})
CONCAT_METHODS = frozenset({"concat", "padStart", "padEnd"})
DOM_LOOKUPS = frozenset({
    "getElementById", "querySelector", "querySelectorAll", "getElementsByClassName", "getElementsByTagName",
    "getElementsByName", "closest", "matches", "getAttribute", "hasAttribute", "contains", "test",
    "createElement", "addEventListener", "removeEventListener", "log", "warn", "info", "error", "debug",
    "hasOwnProperty", "includes", "startsWith", "endsWith", "indexOf", "lastIndexOf", "push", "preventDefault",
    "stopPropagation", "focus", "scrollTo", "getItem", "setItem"})
ITERATION_METHODS = frozenset({"forEach", "map", "filter", "some", "every", "find", "flatMap"})
LIB_SANITIZERS = {  # nome qualificado exato -> contextos em que a saída é considerada adequada
    "DOMPurify.sanitize": frozenset({"html"}), "sanitizeHtml": frozenset({"html"}),
    "_.escape": frozenset({"html"}), "lodash.escape": frozenset({"html"}), "he.encode": frozenset({"html"}),
    "he.escape": frozenset({"html"}), "validator.escape": frozenset({"html"}),
    "Handlebars.Utils.escapeExpression": frozenset({"html"}),
    "encodeURIComponent": frozenset({"html", "url"}), "encodeURI": frozenset({"url"}),
    "escape": frozenset({"html"})}
NUMERIC_FUNCS = frozenset({"Number", "parseInt", "parseFloat", "Math.floor", "Math.ceil", "Math.round",
                           "Math.abs", "Math.max", "Math.min", "Boolean", "isNaN", "Number.parseInt",
                           "Number.parseFloat", "Date.now", "Math.random"})
DECODE_FUNCS = frozenset({"decodeURIComponent", "decodeURI", "unescape", "atob", "String", "JSON.parse",
                          "JSON.stringify", "Array.from", "Object.values", "Object.keys", "Object.assign",
                          "structuredClone"})
CONSTRUCTORS_PASS = frozenset({"URLSearchParams", "URL", "String", "Array"})


class AnalysisLimit(Exception):
    """Limite de tempo ou de passos da análise de um script (parada controlada)."""


# ------------------------------------------------------------ modelo de dados

@dataclass(frozen=True)
class Source:
    name: str
    category: str
    line: int
    col: int
    snippet: str


@dataclass(frozen=True)
class Flow:
    source: Source
    path: tuple[str, ...]
    escaped: frozenset = frozenset()  # caracteres HTML escapados via .replace
    safe_ctx: frozenset = frozenset()  # contextos cobertos por sanitizador de biblioteca
    sanitizers: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    weak: int = 0  # 0 rastreamento completo, 1 parcial, 2 incerto (chamada não analisada)
    event: bool = False  # objeto de evento 'message' (somente .data é source)
    origin_checked: bool = False

    def key(self) -> tuple:
        return (self.source.name, self.source.line, self.source.col, self.path, self.escaped, self.safe_ctx,
                self.event, self.weak)


@dataclass(frozen=True)
class Val:
    flows: tuple[Flow, ...] = ()
    lead: str | None = None  # texto constante conhecido no INÍCIO do valor (None = desconhecido)
    func: Func | None = None
    fscope: Any = None
    tag: str | None = None  # elemento criado via createElement('tag')


EMPTY = Val()


def merge(vals: list[Val]) -> Val:
    flows: list[Flow] = []
    seen: set = set()
    for val in vals:
        for flow in val.flows:
            k = flow.key()
            if k not in seen and len(flows) < MAX_FLOWS_PER_VAL:
                seen.add(k)
                flows.append(flow)
    leads = {v.lead for v in vals}
    func = next((v.func for v in vals if v.func is not None), None)
    fscope = next((v.fscope for v in vals if v.func is not None), None)
    return Val(tuple(flows), leads.pop() if len(leads) == 1 else None, func, fscope)


class Scope:
    def __init__(self, parent: "Scope | None" = None, is_function: bool = False) -> None:
        self.vars: dict[str, Val] = {}
        self.parent = parent
        self.is_function = is_function
        self.returns: list[Val] = []

    def lookup(self, name: str) -> Val | None:
        scope: Scope | None = self
        while scope is not None:
            if name in scope.vars:
                return scope.vars[name]
            scope = scope.parent
        return None

    def declare(self, name: str, val: Val) -> None:
        self.vars[name] = val

    def assign(self, name: str, val: Val) -> None:
        scope: Scope | None = self
        while scope is not None:
            if name in scope.vars:
                scope.vars[name] = val
                return
            if scope.parent is None:
                break
            scope = scope.parent
        (scope or self).vars[name] = val

    def function_scope(self) -> "Scope":
        scope = self
        while not scope.is_function and scope.parent is not None:
            scope = scope.parent
        return scope


@dataclass
class ScriptAnalysis:
    flows: list[dict[str, Any]] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    sinks: list[dict[str, Any]] = field(default_factory=list)
    sanitizations: list[dict[str, Any]] = field(default_factory=list)
    safe_uses: list[dict[str, Any]] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    failed: bool = False  # nada pôde ser analisado (erro de tokenização/parsing total)


# ------------------------------------------------------------------ AST util

def dotted(node: Node) -> str | None:
    """'a.b.c' para cadeias de id/member com nomes fixos; None caso contrário."""
    parts: list[str] = []
    while node.kind == "member" and node.val is not None and len(node.kids) == 1:
        parts.append(node.val)
        node = node.kids[0]
    if node.kind != "id":
        return None
    parts.append(node.val)
    return ".".join(reversed(parts))


def normalize(name: str) -> str:
    changed = True
    while changed:
        changed = False
        for prefix in GLOBAL_PREFIXES:
            if name.startswith(prefix) and len(name) > len(prefix):
                name, changed = name[len(prefix):], True
    if name.startswith("document.location"):
        name = "location" + name[len("document.location"):]
    return name


def walk(node: Any, visit: Callable[[Node], None]) -> None:
    """Percorre expressões e instruções (incluindo corpos de funções)."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur is None:
            continue
        if isinstance(cur, Node):
            visit(cur)
            stack.extend(cur.kids)
            if cur.kind == "func":
                func: Func = cur.val
                stack.extend(func.body or [])
                stack.append(func.expr)
        elif isinstance(cur, Stmt):
            stack.append(cur.node)
            stack.extend(cur.items if cur.kind != "decl" else [i for _, i in cur.items])
            stack.extend(cur.alt or [])
            if cur.func:
                stack.append(Node("func", cur.func))
        elif isinstance(cur, list):
            stack.extend(cur)


class Analyzer:
    def __init__(self, source: str, base_line: int, deadline: float | None, clock: Callable[[], float]) -> None:
        self.lines = source.splitlines() or [""]
        self.base_line = base_line
        self.deadline = deadline
        self.clock = clock
        self.result = ScriptAnalysis()
        self.steps = 0
        self.memo: dict[tuple, Val] = {}
        self.standalone: set[int] = set()
        self.depth = 0
        self.entity_maps: dict[str, str] = {}
        self._seen_sources: set[tuple] = set()
        self._seen_sinks: set[tuple] = set()
        self._seen_flows: set[tuple] = set()
        self.unknown_calls = 0

    # ---------------------------------------------------------- utilidades
    def snippet(self, line: int) -> str:
        text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        text = clean_text(text.strip())
        return text if len(text) <= MAX_SNIPPET else text[:MAX_SNIPPET] + "…"

    def absolute(self, line: int) -> int:
        return line + self.base_line - 1

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise AnalysisLimit("limite de passos da análise atingido")
        if self.deadline is not None and self.steps % 256 == 0 and self.clock() > self.deadline:
            raise AnalysisLimit("tempo máximo de análise atingido")

    def new_source(self, name: str, category: str, node: Node, event: bool = False) -> Flow:
        src = Source(name, category, self.absolute(node.line), node.col, self.snippet(node.line))
        key = (src.name, src.line, src.col)
        if key not in self._seen_sources and not event and len(self.result.sources) < MAX_LIST:
            self._seen_sources.add(key)
            self.result.sources.append({"source": name, "category": category, "line": src.line, "column": src.col,
                                       "snippet": src.snippet})
        return Flow(src, (name,), event=event)

    # ------------------------------------------------------------- entrada
    def run(self, program: list[Stmt]) -> None:
        def visit(node: Node) -> None:
            if node.kind == "obj":
                for key, value in zip(node.val, node.kids):
                    if key in ESCAPE_CHARS and value.kind == "str" and ENTITIES.get(value.val) == key:
                        self.entity_maps[key] = value.val
        walk(program, visit)
        scope = Scope(is_function=True)
        self.exec_block(program, scope)

    # ----------------------------------------------------------- instruções
    def exec_block(self, stmts: list[Stmt], scope: Scope) -> None:
        for stmt in stmts:
            if stmt.kind == "func" and stmt.name:
                scope.declare(stmt.name, Val(func=stmt.func, fscope=scope))
        for stmt in stmts:
            self.tick()
            self.exec_stmt(stmt, scope)

    def exec_stmt(self, stmt: Stmt, scope: Scope) -> None:
        kind = stmt.kind
        if kind == "decl":
            for pattern, init in stmt.items:
                val = self.eval(init, scope) if init is not None else EMPTY
                self.bind(pattern, val, scope, init)
        elif kind == "expr":
            self.eval(stmt.node, scope)
        elif kind == "func":
            if stmt.func is not None:
                self.analyze_standalone(stmt.func, scope)
        elif kind == "return":
            val = self.eval(stmt.node, scope) if stmt.node is not None else EMPTY
            scope.function_scope().returns.append(val)
        elif kind == "block":
            self.exec_block(stmt.items, scope)
        elif kind == "if":
            self.eval(stmt.node, scope)
            self.branches(scope, [stmt.items, stmt.alt or []])
        elif kind == "loop":
            if stmt.name == "for":
                for item in stmt.items:
                    self.exec_stmt(item, scope)
                return
            if stmt.node is not None:
                val = self.eval(stmt.node, scope)
                if stmt.name == "iter" and stmt.pattern is not None:
                    self.bind(stmt.pattern, val, scope, stmt.node)
            self.branches(scope, [stmt.items, []])

    def branches(self, scope: Scope, bodies: list[list[Stmt]]) -> None:
        snapshot = dict(scope.vars)
        outcomes: list[dict[str, Val]] = []
        for body in bodies:
            scope.vars = dict(snapshot)
            self.exec_block(body, scope)
            outcomes.append(scope.vars)
        merged: dict[str, Val] = {}
        for name in {n for o in outcomes for n in o}:
            present = [o[name] for o in outcomes if name in o]
            merged[name] = present[0] if len(present) == 1 and len(outcomes) == 1 else merge(present)
            if len(present) == 1 and len(outcomes) > 1:
                merged[name] = present[0]
        scope.vars = merged

    def bind(self, pattern: Any, val: Val, scope: Scope, init: Node | None = None) -> None:
        kind = pattern[0]
        if kind == "name":
            scope.declare(pattern[1], self.relabel(val, pattern[1]))
        elif kind == "rest":
            self.bind(pattern[1], val, scope)
        elif kind == "obj":
            for key, sub in pattern[1]:
                self.bind(sub, self.pick(val, key), scope)
        else:
            for sub in pattern[1]:
                if sub is not None:
                    self.bind(sub, val, scope)

    def pick(self, val: Val, key: str | None) -> Val:
        """Valor da propriedade `key` de um objeto (destructuring)."""
        out: list[Flow] = []
        for flow in val.flows:
            converted = self.member_flow(flow, key)
            if converted is not None:
                out.append(converted)
        return Val(tuple(out))

    def member_flow(self, flow: Flow, prop: str | None) -> Flow | None:
        """Fluxo resultante de ler `.prop` de um valor com fluxo (None = leitura limpa)."""
        if flow.event:
            if prop == "data":
                return replace(flow, event=False, path=("event.data",),
                               source=Source("event.data", "postmessage", flow.source.line, flow.source.col,
                                             flow.source.snippet))
            return None
        if flow.source.name in ("location", "window.location") and flow.path == (flow.source.name,):
            if prop in LOCATION_PROPS:
                src = Source(f"location.{prop}", "url", flow.source.line, flow.source.col, flow.source.snippet)
                self.record_source(src)
                return Flow(src, (src.name,))
            return None
        if prop == "length":
            return None
        return flow

    def record_source(self, src: Source) -> None:
        key = (src.name, src.line, src.col)
        if key not in self._seen_sources and len(self.result.sources) < MAX_LIST:
            self._seen_sources.add(key)
            self.result.sources.append({"source": src.name, "category": src.category, "line": src.line,
                                        "column": src.col, "snippet": src.snippet})

    @staticmethod
    def relabel(val: Val, name: str) -> Val:
        if not val.flows:
            return val
        flows = tuple(replace(f, path=(f.path if f.path and f.path[-1] == name else f.path + (name,))[-MAX_PATH:])
                      if not f.event else f for f in val.flows)
        return replace(val, flows=flows)

    # ----------------------------------------------------------- expressões
    def eval(self, node: Node | None, scope: Scope) -> Val:
        if node is None:
            return EMPTY
        self.tick()
        kind = node.kind
        if kind in ("str", "num"):
            return Val(lead=str(node.val) if kind == "str" else None)
        if kind == "id":
            return self.eval_id(node, scope)
        if kind == "tpl":
            return self.eval_template(node, scope)
        if kind == "member":
            return self.eval_member(node, scope)
        if kind == "call":
            return self.eval_call(node, scope)
        if kind == "new":
            return self.eval_new(node, scope)
        if kind == "bin":
            return self.eval_binary(node, scope)
        if kind == "cond":
            self.eval(node.kids[0], scope)
            return merge([self.eval(node.kids[1], scope), self.eval(node.kids[2], scope)])
        if kind == "un":
            return self.eval_unary(node, scope)
        if kind == "assign":
            return self.eval_assign(node, scope)
        if kind == "func":
            self.analyze_standalone(node.val, scope)
            return Val(func=node.val, fscope=scope)
        if kind in ("obj", "arr"):
            return replace(merge([self.eval(k, scope) for k in node.kids]), lead=None)
        if kind == "seq":
            vals = [self.eval(k, scope) for k in node.kids]
            return vals[-1]
        return EMPTY

    def eval_id(self, node: Node, scope: Scope) -> Val:
        name = node.val
        found = scope.lookup(name)
        if found is not None:
            return found
        if name == "location":
            return Val((self.whole_location(node, "location"),))
        if name == "name":
            return Val((self.new_source("window.name", "window_name", node),))
        return EMPTY

    def whole_location(self, node: Node, name: str) -> Flow:
        flow = self.new_source(name, "url", node)
        return replace(flow, weak=1, notes=("objeto location inteiro usado como valor",))

    def eval_template(self, node: Node, scope: Scope) -> Val:
        parts = [self.eval(k, scope) for k in node.kids]
        chunks: list[str] = node.val
        lead: str | None = chunks[0] if chunks else ""
        if lead == "" and parts:
            lead = parts[0].lead
        merged = merge(parts)
        return replace(merged, lead=lead, func=None)

    def eval_binary(self, node: Node, scope: Scope) -> Val:
        left, right = self.eval(node.kids[0], scope), self.eval(node.kids[1], scope)
        op = node.val
        if op == "+":
            lead = left.lead if left.lead not in (None, "") else (right.lead if left.lead == "" else None)
            if left.lead is None and left.flows:
                lead = None
            merged = merge([left, right])
            return replace(merged, lead=lead, func=None)
        if op in ("&&", "||", "??"):
            return merge([left, right])
        return EMPTY  # aritmética, comparação e bit a bit produzem números/booleanos

    def eval_unary(self, node: Node, scope: Scope) -> Val:
        inner = self.eval(node.kids[0], scope)
        if node.val in ("await", "yield", "..."):
            return inner
        return EMPTY

    def eval_member(self, node: Node, scope: Scope) -> Val:
        name = dotted(node)
        if name is not None:
            root = name.split(".")[0]
            if scope.lookup(root) is None:
                norm = normalize(name)
                category = SOURCES.get(norm)
                if category and (norm != "name" or name != "name"):
                    return Val((self.new_source(norm, category, node),))
                if norm == "location":
                    return Val((self.whole_location(node, "window.location"),))
        obj = self.eval(node.kids[0], scope)
        if len(node.kids) > 1:
            self.eval(node.kids[1], scope)
        if not obj.flows:
            return EMPTY
        out = [f2 for f in obj.flows if (f2 := self.member_flow(f, node.val)) is not None]
        return Val(tuple(out), tag=None)

    # --------------------------------------------------------------- atribuição
    def eval_assign(self, node: Node, scope: Scope) -> Val:
        target, rhs_node = node.kids
        rhs = self.eval(rhs_node, scope)
        op = node.val
        if target.kind == "id":
            name = target.val
            if scope.lookup(name) is None and name == "location":
                self.sink("location", "nav", target, rhs)
                return rhs
            value = rhs
            if op != "=":
                value = merge([scope.lookup(name) or EMPTY, rhs]) if op == "+=" else (
                    rhs if op in ("||=", "&&=", "??=") else EMPTY)
                value = replace(value, lead=None)
            scope.assign(name, self.relabel(value, name))
            return value
        if target.kind == "member":
            self.assign_member(target, rhs, rhs_node, scope, op)
        return rhs

    def assign_member(self, target: Node, rhs: Val, rhs_node: Node, scope: Scope, op: str) -> None:
        prop = target.val
        full = dotted(target)
        receiver = target.kids[0]
        recv_val = self.eval(receiver, scope) if full is None or receiver.kind != "id" else (
            scope.lookup(receiver.val) or EMPTY)
        norm = normalize(full) if full else None
        if len(target.kids) > 1:
            self.eval(target.kids[1], scope)
        if prop in HTML_PROPS:
            self.sink(prop, "html", target, rhs)
        elif norm in ("location", "location.href"):
            self.sink(norm, "nav", target, rhs)
        elif prop in SAFE_PROPS:
            if recv_val.tag == "script" and prop in ("textContent", "innerText"):
                self.sink(f"script.{prop}", "js", target, rhs)
            else:
                self.safe_use(prop, target, rhs)
        elif prop == "text" and recv_val.tag == "script":
            self.sink("script.text", "js", target, rhs)
        elif prop == "src" and recv_val.tag == "script":
            self.sink("script.src", "script_src", target, rhs)
        elif prop in NAV_GENERIC_PROPS:
            self.sink(prop, "nav_generic", target, rhs)
        elif isinstance(prop, str) and prop.startswith("on") and len(prop) > 2:
            if rhs.func is not None:
                if prop == "onmessage":
                    self.bind_message_handler(rhs, scope)
            else:
                self.sink(prop, "js", target, rhs)
        elif receiver.kind == "id" and scope.lookup(receiver.val) is not None and prop is not None:
            current = scope.lookup(receiver.val) or EMPTY
            scope.assign(receiver.val, replace(merge([current, self.relabel(rhs, f"{receiver.val}.{prop}")]),
                                               tag=current.tag, lead=None))

    # -------------------------------------------------------------- chamadas
    def eval_new(self, node: Node, scope: Scope) -> Val:
        callee, *args = node.kids
        name = dotted(callee)
        argvals = [self.eval(a, scope) for a in args]
        if name == "Function" or name == "window.Function":
            self.sink("new Function", "js", node, merge(argvals))
            return EMPTY
        if name in CONSTRUCTORS_PASS and scope.lookup(name) is None:
            return replace(merge(argvals), lead=None)
        return EMPTY

    def eval_call(self, node: Node, scope: Scope) -> Val:
        callee, *args = node.kids
        name = dotted(callee)
        norm = normalize(name) if name else None
        root = name.split(".")[0] if name else None
        shadowed = root is not None and scope.lookup(root) is not None
        argvals = [self.eval(a, scope) for a in args]
        recv_val: Val | None = None
        prop = callee.val if callee.kind == "member" else None
        if callee.kind == "member":
            recv_node = callee.kids[0]
            recv_val = self.eval(recv_node, scope) if not (
                recv_node.kind == "id" and norm and norm.startswith("location.")) else EMPTY
        elif callee.kind not in ("id",):
            self.eval(callee, scope)
        merged_args = merge(argvals)

        # ------------------------------------------------ sinks de chamada
        if not shadowed or callee.kind == "member":
            self.check_call_sinks(node, callee, norm, name, prop, args, argvals, recv_val, scope, shadowed)
        # --------------------------------------------- funções locais
        if callee.kind == "id":
            fv = scope.lookup(callee.val)
            if fv is not None and fv.func is not None:
                return self.call_function(fv.func, fv.fscope or scope, argvals, callee.val)
        if norm in LIB_SANITIZERS and not shadowed:
            return self.sanitize(merged_args, norm, node, LIB_SANITIZERS[norm])
        if norm in NUMERIC_FUNCS and not shadowed:
            return EMPTY
        if norm in DECODE_FUNCS and not shadowed:
            return self.decoded(merged_args)
        # --------------------------------------------------------- métodos
        if prop is not None and recv_val is not None:
            return self.eval_method(node, prop, recv_node, recv_val, args, argvals, scope)
        if callee.kind == "id" and not shadowed and norm in ("Function", "eval"):
            return EMPTY
        if merged_args.flows and callee.kind == "id":
            self.unknown_calls += 1
            note = f"chamada não analisada: {callee.val}()"
            return Val(tuple(replace(f, weak=2, notes=f.notes + (note,), path=(f.path + (f"{callee.val}()",))[-MAX_PATH:])
                             for f in merged_args.flows if not f.event))
        return EMPTY

    def eval_method(self, node: Node, prop: str, recv_node: Node, recv: Val, args: list[Node],
                    argvals: list[Val], scope: Scope) -> Val:
        merged_args = merge(argvals)
        if prop == "createElement" and args and args[0].kind == "str":
            return Val(tag=str(args[0].val).lower())
        if prop in ("replace", "replaceAll"):
            return self.eval_replace(recv, args, argvals)
        if prop in ITERATION_METHODS and recv.flows and argvals and argvals[0].func is not None:
            ret = self.call_function(argvals[0].func, argvals[0].fscope or scope, [recv], f"{prop}-callback")
            return ret if prop in ("map", "flatMap") else recv
        if prop in PROPAGATING_METHODS:
            vals = [recv] + (argvals if prop in CONCAT_METHODS else [])
            out = merge(vals)
            out = replace(out, lead=None, func=None)
            return self.step(out, f"{prop}()") if out.flows else out
        if prop in DOM_LOOKUPS:
            return EMPTY
        if recv.flows or merged_args.flows:
            self.unknown_calls += 1
            note = f"chamada de método não analisada: .{prop}()"
            flows = [f for f in merge([recv, merged_args]).flows if not f.event]
            return Val(tuple(replace(f, weak=2, notes=f.notes + (note,),
                                     path=(f.path + (f".{prop}()",))[-MAX_PATH:]) for f in flows))
        return EMPTY

    @staticmethod
    def step(val: Val, label: str) -> Val:
        return replace(val, flows=tuple(replace(f, path=(f.path + (label,))[-MAX_PATH:]) if not f.event else f
                                        for f in val.flows))

    @staticmethod
    def decoded(val: Val) -> Val:
        """Decodificar desfaz codificações/sanitizações anteriores."""
        return Val(tuple(replace(f, escaped=frozenset(), safe_ctx=frozenset(), sanitizers=()) for f in val.flows
                         if not f.event))

    def sanitize(self, val: Val, name: str, node: Node, contexts: frozenset) -> Val:
        out = []
        for f in val.flows:
            if f.event:
                continue
            out.append(replace(f, safe_ctx=f.safe_ctx | contexts, sanitizers=f.sanitizers + (name,),
                               path=(f.path + (f"{name}()",))[-MAX_PATH:]))
        return Val(tuple(out))

    def eval_replace(self, recv: Val, args: list[Node], argvals: list[Val]) -> Val:
        if len(args) < 2:
            return replace(recv, lead=None)
        pattern, repl = args[0], args[1]
        covered: set[str] = set()
        global_flag = False
        if pattern.kind == "re":
            body, _, flags = pattern.val[1:].rpartition("/")
            global_flag = "g" in flags
            covered = {c for c in ESCAPE_CHARS if c in body}
        elif pattern.kind == "str":
            global_flag = False  # replace(string) só troca a 1ª ocorrência
            covered = {pattern.val} & ESCAPE_CHARS
        escaped: set[str] = set()
        if repl.kind == "str" and repl.val in ENTITIES and ENTITIES[repl.val] in covered:
            escaped.add(ENTITIES[repl.val])
        elif repl.kind == "func" or repl.kind == "id":
            escaped |= {c for c in covered if c in self.entity_maps}
        out = []
        for f in merge([recv, argvals[1]] if argvals[1].flows else [recv]).flows:
            if f.event:
                continue
            new_escaped = f.escaped | (frozenset(escaped) if global_flag or repl.kind in ("func", "id") else frozenset())
            label = "replace()"
            out.append(replace(f, escaped=new_escaped,
                               sanitizers=f.sanitizers + ((f"replace({''.join(sorted(escaped))})",) if escaped and global_flag else ()),
                               path=(f.path + (label,))[-MAX_PATH:]))
        return Val(tuple(out))

    # -------------------------------------------------------- funções locais
    def call_function(self, func: Func, fscope: Scope, argvals: list[Val], name: str) -> Val:
        key = (id(func), tuple(tuple(f.key() for f in v.flows) for v in argvals))
        if key in self.memo:
            return self.memo[key]
        if self.depth >= 5:
            flows = merge(argvals).flows
            return Val(tuple(replace(f, weak=2, notes=f.notes + ("profundidade de chamadas excedida",)) for f in flows
                             if not f.event))
        self.memo[key] = EMPTY  # evita recursão infinita
        self.depth += 1
        try:
            scope = Scope(fscope, is_function=True)
            for index, pattern in enumerate(func.params):
                val = argvals[index] if index < len(argvals) else EMPTY
                if pattern[0] == "rest":
                    val = merge(argvals[index:])
                self.bind(pattern, self.step(val, f"{name}()") if val.flows else val, scope)
            if func.expr is not None:
                result = self.eval(func.expr, scope)
            else:
                self.exec_block(func.body or [], scope)
                result = merge(scope.returns) if scope.returns else EMPTY
        finally:
            self.depth -= 1
        result = replace(result, func=None)
        self.memo[key] = result
        return result

    def analyze_standalone(self, func: Func, fscope: Scope) -> None:
        if id(func) in self.standalone:
            return
        self.standalone.add(id(func))
        clean = [EMPTY] * len(func.params)
        self.call_function(func, fscope, clean, func.name or "anônima")

    def bind_message_handler(self, handler: Val, scope: Scope) -> None:
        if handler.func is None or not handler.func.params:
            return
        func = handler.func
        param = pattern_names(func.params[0])
        checked = False
        if param:
            def visit(node: Node) -> None:
                nonlocal checked
                if node.kind == "member" and node.val == "origin" and node.kids and node.kids[0].kind == "id" \
                        and node.kids[0].val == param[0]:
                    checked = True
            walk([Stmt("block", func.body or [])] if func.body else [func.expr], visit)
        src = Source("event.data", "postmessage", self.absolute(func.line), func.col, self.snippet(func.line))
        flow = Flow(src, ("event",), event=True, origin_checked=checked)
        self.call_function(func, handler.fscope or scope, [Val((flow,))], "message-handler")

    # --------------------------------------------------------------- sinks
    def check_call_sinks(self, node: Node, callee: Node, norm: str | None, name: str | None, prop: str | None,
                         args: list[Node], argvals: list[Val], recv: Val | None, scope: Scope,
                         shadowed: bool) -> None:
        merged = merge(argvals)
        if callee.kind == "id" and not shadowed:
            fn = callee.val
            if fn == "eval" or fn == "execScript":
                self.sink(fn, "js", node, merged)
            elif fn == "Function":
                self.sink("Function", "js", node, merged)
            elif fn in TIMER_FUNCS:
                self.timer_sink(fn, node, args, argvals, scope)
            elif fn in ("$", "jQuery"):
                if merged.flows:
                    flows = tuple(replace(f, weak=max(f.weak, 1), notes=f.notes + (
                        "jQuery interpreta strings iniciadas por '<' como HTML (depende da versão)",)) for f in merged.flows
                                  if not f.event)
                    self.sink(f"{fn}(…)", "html", node, Val(flows))
            return
        if norm is None and prop is None:
            return
        if norm in ("eval", "Function"):
            self.sink(norm, "js", node, merged)
        elif norm in ("setTimeout", "setInterval", "setImmediate"):
            self.timer_sink(norm, node, args, argvals, scope)
        elif norm in ("document.write", "document.writeln"):
            self.sink(norm, "html", node, merged)
        elif norm in ("location.assign", "location.replace", "open"):
            self.sink(norm if norm != "open" else "window.open", "nav", node,
                      argvals[0] if argvals else EMPTY)
        elif prop == "insertAdjacentHTML" and len(args) >= 2:
            self.sink("insertAdjacentHTML", "html", node, argvals[1])
        elif prop == "createContextualFragment" and args:
            self.sink("createContextualFragment", "html", node, argvals[0])
        elif prop == "setAttribute" and len(args) >= 2 and args[0].kind == "str":
            attr = str(args[0].val).lower()
            if attr.startswith("on"):
                self.sink(f"setAttribute({attr})", "js", node, argvals[1])
            elif attr == "srcdoc":
                self.sink("setAttribute(srcdoc)", "html", node, argvals[1])
            elif attr == "src" and recv is not None and recv.tag == "script":
                self.sink("setAttribute(src)", "script_src", node, argvals[1])
            elif attr in ("href", "src", "action", "formaction"):
                self.sink(f"setAttribute({attr})", "nav_generic", node, argvals[1])
        elif prop == "createTextNode" and args:
            self.safe_use("createTextNode", node, argvals[0])
        elif prop in JQ_HTML_METHODS and args and callee.kind == "member":
            recv_node = callee.kids[0]
            if self.is_jquery(recv_node, scope):
                self.sink(f"jQuery.{prop}", "html", node, argvals[0])
        elif prop in ("addEventListener", "on", "one", "bind") and len(args) >= 2 \
                and args[0].kind == "str" and args[0].val == "message" and argvals[1].func is not None:
            self.bind_message_handler(argvals[1], scope)
        elif prop == "postMessage":
            return

    def is_jquery(self, node: Node, scope: Scope) -> bool:
        if node.kind == "call" and node.kids and node.kids[0].kind == "id" and node.kids[0].val in ("$", "jQuery"):
            return True
        if node.kind == "id" and node.val.startswith("$"):
            return True
        if node.kind == "member" and node.kids:
            return self.is_jquery(node.kids[0], scope)
        return False

    def timer_sink(self, name: str, node: Node, args: list[Node], argvals: list[Val], scope: Scope) -> None:
        if not args:
            return
        first = argvals[0]
        if args[0].kind == "func" or first.func is not None:
            return  # callback de função: não é execução de string
        self.sink(f"{name}(string)", "js", node, first)

    def safe_use(self, api: str, node: Node, val: Val) -> None:
        if len(self.result.safe_uses) < MAX_LIST:
            self.result.safe_uses.append({"api": api, "line": self.absolute(node.line), "column": node.col,
                                          "tainted": bool(val.flows), "snippet": self.snippet(node.line)})

    def sink(self, name: str, kind: str, node: Node, val: Val) -> None:
        line = self.absolute(node.line)
        live = [f for f in val.flows if not f.event]
        key = (name, line, node.col)
        if key not in self._seen_sinks and len(self.result.sinks) < MAX_LIST:
            self._seen_sinks.add(key)
            self.result.sinks.append({"sink": name, "kind": kind, "line": line, "column": node.col,
                                      "tainted": bool(live), "snippet": self.snippet(node.line)})
        for flow in live:
            self.record_flow(flow, name, kind, node, val)

    # ---------------------------------------------------------------- fluxos
    def record_flow(self, flow: Flow, sink: str, kind: str, node: Node, val: Val) -> None:
        line = self.absolute(node.line)
        fkey = (flow.source.name, flow.source.line, flow.source.col, sink, line, node.col)
        if fkey in self._seen_flows or len(self.result.flows) >= MAX_LIST:
            return
        notes = list(flow.notes)
        sanitizers = list(flow.sanitizers)
        outcome, confidence = "potential", C.HIGH
        adequacy = None
        if kind == "html":
            if "html" in flow.safe_ctx or ESCAPE_CHARS <= flow.escaped:
                outcome, adequacy = "sanitized", "adequada ao contexto HTML"
            elif {"<", ">", "&"} <= flow.escaped:
                confidence, adequacy = C.LOW, "parcial: não escapa aspas; inadequada para atributos"
                notes.append("sanitização parcial (aspas não escapadas)")
            elif flow.safe_ctx or flow.escaped:
                confidence, adequacy = C.MEDIUM, "inadequada ao contexto HTML"
                notes.append("sanitização presente, mas não adequada ao contexto do sink")
        elif kind == "js":
            if flow.safe_ctx or flow.escaped:
                adequacy = "inadequada ao contexto JavaScript"
                notes.append("sanitização presente, mas não adequada a código JavaScript")
        elif kind in ("nav", "script_src", "nav_generic"):
            lead = val.lead
            executable = lead is None or lead.strip() == "" or "javascript:".startswith(lead.lower().lstrip())
            if "url" in flow.safe_ctx:
                outcome, adequacy = "sanitized", "valor codificado como componente de URL"
            elif kind == "nav_generic" or (kind == "nav" and not executable):
                outcome = "navigation"
                notes.append("navegação/recurso sem evidência de contexto executável"
                             if kind == "nav_generic" else "prefixo constante impede o esquema javascript:")
            elif kind == "nav":
                confidence = C.LOW
                notes.append("valor controlável sem prefixo constante: esquema javascript: possível")
            else:
                confidence = C.MEDIUM if executable else C.LOW
                notes.append("script carregado a partir de valor controlável")
        if outcome == "potential":
            if flow.weak == 1:
                confidence = min_conf(confidence, C.MEDIUM)
            elif flow.weak == 2:
                confidence = C.LOW
            category = flow.source.category
            if category in ("cookie", "referrer"):
                confidence = min_conf(confidence, C.MEDIUM)
                notes.append(f"controlabilidade de {flow.source.name} depende do cenário de ataque")
            if category == "postmessage" and flow.origin_checked:
                confidence = min_conf(confidence, C.MEDIUM)
                notes.append("o handler consulta event.origin; validar se a checagem é suficiente")
            if category == "postmessage" and not flow.origin_checked:
                notes.append("o handler não consulta event.origin")
        self._seen_flows.add(fkey)
        path = list(flow.path) + [sink]
        record = {
            "source": {"name": flow.source.name, "category": flow.source.category, "line": flow.source.line,
                       "column": flow.source.col, "snippet": flow.source.snippet},
            "sink": {"name": sink, "kind": kind, "line": line, "column": node.col, "snippet": self.snippet(node.line)},
            "path": path, "intermediates": list(flow.path[1:]), "classification": outcome,
            "confidence": confidence.value if outcome == "potential" else None,
            "sanitizations": sanitizers, "sanitization_adequacy": adequacy, "notes": notes}
        self.result.flows.append(record)
        if sanitizers or flow.escaped:
            self.result.sanitizations.append({
                "function": ", ".join(sanitizers) or "escape manual", "variable": flow.path[-1] if flow.path else "",
                "line": line, "column": node.col, "sink": sink, "context": kind,
                "outcome": "adequada" if outcome == "sanitized" else "inadequada", "detail": adequacy})


def min_conf(a: C, b: C) -> C:
    order = {C.LOW: 0, C.MEDIUM: 1, C.HIGH: 2}
    return a if order[a] <= order[b] else b


def analyze_script(source: str, *, base_line: int = 1, max_tokens: int = 50_000, deadline: float | None = None,
                   clock: Callable[[], float] = time.monotonic) -> ScriptAnalysis:
    """Analisa um script. Nunca levanta: erros e limites ficam em ScriptAnalysis."""
    analyzer = Analyzer(source, base_line, deadline, clock)
    result = analyzer.result
    try:
        tokens = tokenize(source, max_tokens)
    except JSLexError as exc:
        result.failed = True
        result.parse_errors.append(f"tokenização: {exc}")
        return result
    program, errors = parse(tokens)
    result.parse_errors.extend(errors[:10])
    if not program and errors:
        result.failed = True
        return result
    if max((len(line) for line in source.splitlines()), default=0) > 1500:
        result.limitations.append("código aparentemente minificado: o rastreamento pode estar incompleto")
    try:
        analyzer.run(program)
    except AnalysisLimit as exc:
        result.limitations.append(str(exc))
    except RecursionError:
        result.limitations.append("aninhamento excessivo: análise interrompida")
        result.parse_errors.append("recursão excessiva durante a análise")
    except Exception as exc:  # falha interna não pode derrubar o módulo
        log.exception("Falha na análise de script")
        result.parse_errors.append(f"erro interno: {type(exc).__name__}: {exc}")
    if analyzer.unknown_calls:
        result.limitations.append(f"{analyzer.unknown_calls} chamada(s) a funções não analisadas "
                                  "(outros arquivos, bibliotecas ou métodos desconhecidos): fluxos por elas são incertos")
    return result


# =========================================================== coleta de scripts

@dataclass
class ScriptRef:
    kind: str  # inline | external
    attrs: dict[str, str]
    text: str
    line: int
    index: int


class _ScriptParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.refs: list[ScriptRef] = []
        self.base: str | None = None
        self._cur: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and self.base is None and data.get("href", "").strip():
            self.base = data["href"].strip()
        if tag == "script":
            self._cur = {"attrs": data, "text": [], "line": self.getpos()[0], "data_line": None}

    def handle_data(self, data: str) -> None:
        if self._cur is not None:
            if self._cur["data_line"] is None:
                self._cur["data_line"] = self.getpos()[0]
            self._cur["text"].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._cur is not None:
            cur, self._cur = self._cur, None
            kind = "external" if cur["attrs"].get("src", "").strip() else "inline"
            self.refs.append(ScriptRef(kind, cur["attrs"], "".join(cur["text"]),
                                       cur["data_line"] or cur["line"], len(self.refs)))


def collect_scripts(doc: str) -> tuple[list[ScriptRef], str | None]:
    parser = _ScriptParser()
    parser.feed(doc)
    parser.close()
    if parser._cur is not None:  # <script> sem fechamento: aproveita o que foi lido
        cur = parser._cur
        parser.refs.append(ScriptRef("inline", cur["attrs"], "".join(cur["text"]),
                                     cur["data_line"] or cur["line"], len(parser.refs)))
    return parser.refs, parser.base


def is_javascript_type(attrs: dict[str, str]) -> bool:
    kind = attrs.get("type", "").split(";")[0].strip().lower()
    return kind in JS_TYPES


@dataclass
class ScriptRecord:
    key: str
    kind: str
    label: str
    status: str  # analyzed | ignored | parse_error | error | limit
    reason: str | None
    size: int
    pages: list[str]
    analysis: ScriptAnalysis | None = None
    page_url: str = ""
    line: int = 1


class DomXssModule:
    """Módulo 'dom'. O runner chama bind() e depois analyze() para a página inicial e, com o crawler
    ativo, para cada página descoberta (reaproveitando as respostas já obtidas)."""

    name = "dom"

    def __init__(self) -> None:
        self.client: HTTPClient | None = None
        self.config: ScanConfig | None = None
        self.clock: Callable[[], float] = time.monotonic
        self.origin: URLParts | None = None
        self.deadline: float | None = None
        self.records: dict[str, ScriptRecord] = {}
        self.analyzed = 0
        self.total_size = 0
        self.external_requests = 0
        self.pages: list[str] = []
        self.ignored_pages: list[dict[str, str]] = []
        self.limits: list[str] = []
        self.stop_collection = False
        self.findings_count = 0
        self._flow_keys: set[tuple] = set()

    def bind(self, client: HTTPClient, config: ScanConfig) -> None:
        self.client, self.config = client, config

    # ------------------------------------------------------------------ API
    def analyze(self, fetch: FetchResult) -> ModuleResult:
        if self.client is None or self.config is None:
            raise RuntimeError("Módulo dom sem cliente HTTP (bind não chamado)")
        result = ModuleResult()
        final = fetch.final
        if final is None:
            return result
        config = self.config
        if self.origin is None:
            self.origin = fetch.responses[0].url
            self.deadline = self.clock() + config.max_dom_analysis_time
        page_url = final.url.safe_url
        if page_url in self.pages:
            return self._finish(result)
        self.pages.append(page_url)
        content_type = ", ".join(final.get_all("content-type")).lower()
        looks_html = "html" in content_type if content_type else b"<" in final.body[:1024]
        if not looks_html or final.status >= 400 or not same_origin(final.url, self.origin):
            self.ignored_pages.append({"page": page_url, "reason": "resposta não HTML, com erro ou fora da origem"})
            return self._finish(result)
        doc = decode_body(final.body, content_type, config.max_html_bytes)
        try:
            refs, base_href = collect_scripts(doc)
        except Exception as exc:  # HTML problemático
            log.exception("Falha ao coletar scripts de %s", page_url)
            result.errors.append({"source": "dom", "kind": "collect_error",
                                  "message": f"{page_url}: {type(exc).__name__}: {exc}"})
            return self._finish(result)
        base = final.url.url
        if base_href:
            target, _ = classify_url(base_href, base, self.origin, check_static=False)
            if target is not None:
                base = target.url
        for ref in refs:
            if self.stop_collection:
                break
            try:
                self._process(ref, page_url, base, final, result)
            except Exception as exc:  # falha em um script não interrompe os demais
                log.exception("Falha ao processar script")
                result.errors.append({"source": "dom", "kind": "script_error",
                                      "message": f"{page_url}: {type(exc).__name__}: {exc}"})
        return self._finish(result)

    # -------------------------------------------------------------- coleta
    def _limit(self, message: str, stop: bool = True) -> None:
        if message not in self.limits:
            self.limits.append(message)
        if stop:
            self.stop_collection = True

    def _register(self, record: ScriptRecord) -> None:
        self.records[record.key] = record

    def _process(self, ref: ScriptRef, page_url: str, base: str, response: HTTPResponse, result: ModuleResult) -> None:
        config = self.config
        assert config is not None and self.origin is not None
        if self.deadline is not None and self.clock() > self.deadline:
            self._limit(f"tempo máximo de {config.max_dom_analysis_time:g}s atingido")
            return
        if ref.kind == "inline":
            self._inline(ref, page_url, result, response)
        else:
            self._external(ref, page_url, base, result, response)

    def _inline(self, ref: ScriptRef, page_url: str, result: ModuleResult, response: HTTPResponse) -> None:
        config = self.config
        assert config is not None
        text = ref.text
        digest = hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]
        key = f"inline:{digest}"
        label = f"{page_url} <script inline #{ref.index + 1}>"
        if not is_javascript_type(ref.attrs):
            self._ignore(key + f":{page_url}:{ref.index}", "inline", label, page_url,
                         f"tipo '{ref.attrs.get('type', '')}' não é JavaScript executável")
            return
        if not text.strip():
            self._ignore(key + f":{page_url}:{ref.index}", "inline", label, page_url, "script vazio")
            return
        if key in self.records:
            if page_url not in self.records[key].pages:
                self.records[key].pages.append(page_url)
            return
        size = len(text.encode("utf-8", "replace"))
        if size > config.max_dom_script_size:
            self._ignore(key, "inline", label, page_url, f"acima de {config.max_dom_script_size} bytes", size)
            return
        self._analyze_text(key, "inline", label, text, size, ref.line, page_url, result, response)

    def _external(self, ref: ScriptRef, page_url: str, base: str, result: ModuleResult,
                  response: HTTPResponse) -> None:
        config, client = self.config, self.client
        assert config is not None and client is not None and self.origin is not None
        raw = ref.attrs.get("src", "")
        if not is_javascript_type(ref.attrs):
            self._ignore(f"ext:{raw}:{page_url}", "external", raw, page_url, "tipo não é JavaScript executável")
            return
        target, reason = classify_url(raw, base, self.origin, check_static=False)
        if target is None:
            self._ignore(f"ext:{raw}:{page_url}", "external", clean_text(raw)[:200], page_url,
                         f"fora do escopo autorizado ou inválido ({reason}); não requisitado")
            return
        key = f"ext:{target.url}"
        if key in self.records:
            if page_url not in self.records[key].pages:
                self.records[key].pages.append(page_url)
            return
        label = target.safe_url
        if self.analyzed >= config.max_dom_scripts:
            self._limit(f"limite de {config.max_dom_scripts} scripts atingido")
            return
        if client.requests_made >= config.max_requests:
            self._limit("orçamento global de requisições esgotado; scripts externos restantes não coletados")
            return
        try:
            fetched = client.fetch(target.url)
            self.external_requests += len(fetched.responses)
        except RequestLimitExceeded:
            self._limit("orçamento global de requisições esgotado; scripts externos restantes não coletados")
            return
        except (HTTPClientError, ValidationError) as exc:
            self._register(ScriptRecord(key, "external", label, "error", clean_text(str(exc)), 0, [page_url]))
            result.errors.append({"source": "dom", "kind": getattr(exc, "kind", "blocked_target"),
                                  "message": f"{label}: {exc}"})
            return
        final = fetched.final
        if final is None or fetched.redirect_stopped and final.status in (301, 302, 303, 307, 308):
            self._ignore(key, "external", label, page_url, "redirecionamento não concluído")
            return
        if not same_origin(final.url, self.origin):
            self._ignore(key, "external", label, page_url, "resposta final em outra origem; não analisada")
            return
        ctype = ", ".join(final.get_all("content-type")).lower()
        body = final.body
        if final.status < 200 or final.status >= 300:
            self._ignore(key, "external", label, page_url, f"HTTP {final.status}")
            return
        if "html" in ctype or "json" in ctype or "css" in ctype or "image/" in ctype:
            self._ignore(key, "external", label, page_url, f"Content-Type '{ctype.split(';')[0]}' não é JavaScript")
            return
        size = len(body)
        if final.truncated or size > config.max_dom_script_size:
            self._ignore(key, "external", label, page_url,
                         f"acima do limite de {config.max_dom_script_size} bytes (ou truncado)", size)
            return
        text = decode_body(body, ctype, config.max_dom_script_size)
        if text.lstrip().startswith("<"):
            self._ignore(key, "external", label, page_url, "conteúdo parece HTML, não JavaScript", size)
            return
        self._analyze_text(key, "external", label, text, size, 1, page_url, result, response)

    def _ignore(self, key: str, kind: str, label: str, page_url: str, reason: str, size: int = 0) -> None:
        if key not in self.records:
            self._register(ScriptRecord(key, kind, label, "ignored", reason, size, [page_url]))

    def _analyze_text(self, key: str, kind: str, label: str, text: str, size: int, base_line: int, page_url: str,
                      result: ModuleResult, response: HTTPResponse) -> None:
        config = self.config
        assert config is not None
        if self.total_size + size > config.max_dom_total_size:
            self._limit(f"limite de {config.max_dom_total_size} bytes analisados no total atingido")
            return
        if self.findings_count >= config.max_dom_findings:
            self._limit(f"limite de {config.max_dom_findings} findings atingido")
            return
        self.analyzed += 1
        self.total_size += size
        analysis = analyze_script(text, base_line=base_line, max_tokens=config.max_dom_ast_nodes,
                                  deadline=self.deadline, clock=self.clock)
        status = "parse_error" if analysis.failed else "analyzed"
        record = ScriptRecord(key, kind, label, status, "; ".join(analysis.parse_errors[:3]) or None, size,
                              [page_url], analysis, page_url, base_line)
        self._register(record)
        if analysis.failed:
            result.errors.append({"source": "dom", "kind": "parse_error", "message": f"{label}: "
                                  f"{analysis.parse_errors[0] if analysis.parse_errors else 'falha de parsing'}"})
        elif analysis.parse_errors:
            result.limitations.append(f"dom: {len(analysis.parse_errors)} trecho(s) de {label} não puderam ser "
                                      "interpretados e foram ignorados")
        for flow in analysis.flows:
            if flow["classification"] != "potential":
                continue
            if self.findings_count >= config.max_dom_findings:
                self._limit(f"limite de {config.max_dom_findings} findings atingido", stop=False)
                break
            self.findings_count += 1
            result.findings.append(self._finding(flow, record, page_url, response))

    # ------------------------------------------------------------- findings
    def _finding(self, flow: dict[str, Any], script: ScriptRecord, page_url: str, response: HTTPResponse) -> Finding:
        sink, source = flow["sink"], flow["source"]
        confidence = C(flow["confidence"])
        kind = sink["kind"]
        factors = dom_factors(kind, S.POTENTIAL, exposure_for(response), blocks_inline_script(response))
        score = calculate_score(factors, confidence, S.POTENTIAL)
        chain = " → ".join(flow["path"])
        reason = (f"{source['name']} ({source['category']}) alcança {sink['name']} sem sanitização adequada "
                  f"ao contexto: {chain}.")
        limitations = [STATIC_NOTE, "Rastreamento limitado a atribuições, concatenações, templates e funções locais "
                                    "do mesmo script; fluxos dinâmicos podem não ser vistos."] + flow["notes"]
        details = {
            "source": source, "sink": sink, "flow_path": flow["path"], "intermediate_variables": flow["intermediates"],
            "sanitizations": flow["sanitizations"], "sanitization_adequacy": flow["sanitization_adequacy"],
            "script": {"kind": script.kind, "label": script.label, "pages": list(script.pages)},
            "confidence": confidence.value, "limitations": limitations}
        title_kind = {"html": "interpretação de HTML", "js": "execução de JavaScript", "script_src": "carga de script",
                      "nav": "navegação"}[kind]
        recommendation = {
            "html": "Usar textContent/createTextNode (ou setAttribute seguro) em vez de innerHTML/document.write; "
                    "se HTML for necessário, sanitizar com biblioteca mantida (ex.: DOMPurify) e aplicar CSP/Trusted Types.",
            "js": "Eliminar eval/Function/setTimeout com strings; usar funções e dados estruturados (JSON.parse).",
            "script_src": "Não montar URLs de script a partir de entrada; usar lista permitida de origens.",
            "nav": "Validar o esquema (somente http/https) e o destino contra lista permitida antes de navegar."}[kind]
        return Finding(
            category=CATEGORY, title=f"Possível DOM XSS ({title_kind}): {source['name']} → {sink['name']}",
            description=f"{reason} {STATIC_NOTE}", url=page_url,
            target=f"{script.label}:{sink['line']}", parameter=source["name"], severity=severity_for(score),
            score=score, confidence=confidence, status=S.POTENTIAL,
            evidence=Evidence(reason, sink["snippet"], details), recommendation=recommendation,
            root_cause=f"dom:{script.key}:{sink['line']}:{sink['name']}:{source['name']}", references=list(REFERENCES))

    # ------------------------------------------------------------ resultado
    def _finish(self, result: ModuleResult) -> ModuleResult:
        result.details = self._details()
        result.limitations += [x for x in (
            "dom: análise estática de scripts; sem execução de JavaScript e sem navegador.",
            "dom: ausência de achados não indica ausência de vulnerabilidade (fluxos dinâmicos, minificados ou "
            "entre arquivos não são rastreados).") if x not in result.limitations]
        result.limitations += [f"dom: {x}" for x in self.limits if f"dom: {x}" not in result.limitations]
        return result

    def _details(self) -> dict[str, Any]:
        records = list(self.records.values())
        analyzed = [r for r in records if r.analysis is not None]
        flows = [dict(f, script=r.label) for r in analyzed for f in r.analysis.flows]
        sources = [dict(s, script=r.label) for r in analyzed for s in r.analysis.sources]
        sinks = [dict(s, script=r.label) for r in analyzed for s in r.analysis.sinks]
        sanitizations = [dict(s, script=r.label) for r in analyzed for s in r.analysis.sanitizations]
        safe = [dict(s, script=r.label) for r in analyzed for s in r.analysis.safe_uses]
        limitations = [f"{r.label}: {x}" for r in analyzed for x in r.analysis.limitations]
        summary = {
            "pages_examined": len(self.pages), "inline_scripts_analyzed": sum(r.kind == "inline" and r.status in ("analyzed",) for r in records),
            "external_scripts_analyzed": sum(r.kind == "external" and r.status == "analyzed" for r in records),
            "scripts_ignored": sum(r.status == "ignored" for r in records),
            "scripts_with_parse_errors": sum(r.status == "parse_error" or bool(r.analysis and r.analysis.parse_errors)
                                             for r in records),
            "scripts_with_errors": sum(r.status == "error" for r in records),
            "sources_found": len(sources), "sinks_found": len(sinks), "flows_found": len(flows),
            "flows_potential": sum(f["classification"] == "potential" for f in flows),
            "sanitizations_recognized": len(sanitizations), "findings": self.findings_count,
            "external_requests": self.external_requests, "bytes_analyzed": self.total_size}
        return {
            "evaluated": bool(analyzed), "summary": summary,
            "scripts": [{"kind": r.kind, "label": r.label, "status": r.status, "reason": r.reason, "size": r.size,
                         "pages": r.pages[:20], "flows": len(r.analysis.flows) if r.analysis else 0}
                        for r in records[:MAX_LIST]],
            "sources": sources[:MAX_LIST], "sinks": sinks[:MAX_LIST], "flows": flows[:MAX_LIST],
            "sanitizations": sanitizations[:MAX_LIST], "safe_sink_uses": safe[:MAX_LIST],
            "ignored_pages": self.ignored_pages, "limits_reached": list(self.limits),
            "limitations": limitations[:50]}
