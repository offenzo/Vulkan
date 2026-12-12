"""Análise estrutural de contexto em HTML e JavaScript (usada pelo módulo xss).

Tokenizador mínimo, inspirado nos estados do HTML5: não constrói DOM nem executa nada.
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

RAWTEXT_TAGS = ("script", "style", "textarea", "title", "iframe", "noscript", "xmp",
                "noembed", "noframes", "plaintext")
URL_ATTRS = frozenset({"href", "src", "action", "formaction", "data", "poster", "background",
                       "cite", "xlink:href", "manifest", "codebase"})
JS_TYPES = frozenset({"", "module", "text/javascript", "application/javascript",
                      "text/ecmascript", "application/ecmascript"})
# Somente o espaço em branco do HTML separa nomes (\s incluiria \v, NBSP etc.).
_TAG_NAME = re.compile(r"[a-zA-Z][^ \t\r\n\f/>]*")
_ATTR_NAME = re.compile(r"[^ \t\r\n\f/>][^ \t\r\n\f/>=]*")
_SPACE = " \t\r\n\f"


@dataclass(frozen=True)
class Context:
    """Posição de um marcador no documento.

    kind: html_body, attr_double, attr_single, attr_unquoted, url_attr, event_attr,
    script, script_data, comment, rcdata ou inconclusive.
    """

    kind: str
    tag: str = ""
    attribute: str = ""
    quote: str = ""  # '"', "'" ou "" (sem aspas)
    prefix: str = ""  # conteúdo do atributo/script anterior ao marcador
    js_state: str = ""

    def label(self) -> str:
        where = f"<{self.tag}> {self.attribute}".strip() if self.tag else ""
        extra = f", JS: {self.js_state}" if self.js_state else ""
        return f"{self.kind}" + (f" ({where}{extra})" if where else "")


@dataclass
class _Span:
    start: int
    end: int
    kind: str  # comment, rawtext, value, markup
    tag: str = ""
    attribute: str = ""
    quote: str = ""
    attrs: dict[str, str] = field(default_factory=dict)


def _tokenize(doc: str) -> list[_Span]:
    """Retorna os trechos que não são texto comum do corpo."""
    spans: list[_Span] = []
    i, size = 0, len(doc)
    while True:
        i = doc.find("<", i)
        if i < 0 or i + 1 >= size:
            return spans
        if doc.startswith("<!--", i):
            match = re.compile(r"--!?>").search(doc, i + 2)
            end = match.end() if match else size
            spans.append(_Span(i, end, "comment"))
            i = end
            continue
        if doc[i + 1] in "!?":
            end = doc.find(">", i)
            end = size if end < 0 else end + 1
            spans.append(_Span(i, end, "markup"))
            i = end
            continue
        closing = doc[i + 1] == "/"
        name = _TAG_NAME.match(doc, i + 2 if closing else i + 1)
        if not name:
            i += 1
            continue
        tag = name.group().lower()
        pos = name.end()
        attrs: dict[str, str] = {}
        values: list[_Span] = []
        while pos < size and doc[pos] != ">":
            if doc[pos] in _SPACE or doc[pos] == "/":
                pos += 1
                continue
            attr = _ATTR_NAME.match(doc, pos)
            assert attr is not None
            key = attr.group().lower()
            pos = attr.end()
            while pos < size and doc[pos] in _SPACE:
                pos += 1
            if pos >= size or doc[pos] != "=":
                attrs.setdefault(key, "")
                continue
            pos += 1
            while pos < size and doc[pos] in _SPACE:
                pos += 1
            if pos < size and doc[pos] in "\"'":
                quote, start = doc[pos], pos + 1
                end = doc.find(quote, start)
                end = size if end < 0 else end
                pos = end + 1
            else:
                quote, start = "", pos
                while pos < size and doc[pos] not in _SPACE and doc[pos] != ">":
                    pos += 1
                end = pos
            attrs.setdefault(key, html.unescape(doc[start:end]))
            values.append(_Span(start, end, "value", tag, key, quote))
        tag_end = min(pos + 1, size)
        for value in values:
            value.attrs = attrs
        spans.extend(values)
        spans.append(_Span(i, tag_end, "markup", tag))  # nomes de tag/atributo
        i = tag_end
        if not closing and tag in RAWTEXT_TAGS:
            match = re.compile(rf"</{tag}(?=[\s/>])", re.IGNORECASE).search(doc, i)
            end = size if (not match or tag == "plaintext") else match.start()
            spans.append(_Span(i, end, "rawtext", tag, attrs=attrs))
            i = end


def js_state(code: str) -> str:
    """Estado léxico ao fim de `code`: code, string_double, string_single, template,
    line_comment, block_comment ou regex. Heurística (não é um parser JavaScript)."""
    state, i, last = "code", 0, ""
    in_class = False
    while i < len(code):
        c, pair = code[i], code[i:i + 2]
        if state == "code":
            if c in "\"'`":
                state = {'"': "string_double", "'": "string_single", "`": "template"}[c]
            elif pair == "//":
                state, i = "line_comment", i + 1
            elif pair == "/*":
                state, i = "block_comment", i + 1
            elif c == "/" and (not last or last in "(,=:[!&|?{};+-*%<>~^"):
                state, in_class = "regex", False
            if not c.isspace():
                last = c
        elif state == "line_comment":
            if c in "\r\n":
                state = "code"
        elif state == "block_comment":
            if pair == "*/":
                state, i = "code", i + 1
        elif c == "\\":
            i += 1
        elif state == "regex":
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif (c == "/" and not in_class) or c in "\r\n":
                state, last = "code", "a"
        elif c == {"string_double": '"', "string_single": "'", "template": "`"}[state]:
            state, last = "code", "a"
        elif c in "\r\n" and state != "template":
            state = "code"
        i += 1
    return state


def locate(doc: str, positions: list[int]) -> list[Context]:
    """Classifica o contexto de cada posição do documento."""
    spans = _tokenize(doc)
    result: list[Context] = []
    for p in positions:
        span = next((s for s in spans if s.start <= p < s.end), None)
        if span is None:
            result.append(Context("html_body"))
        elif span.kind == "comment":
            result.append(Context("comment"))
        elif span.kind == "markup":
            result.append(Context("inconclusive", span.tag))
        elif span.kind == "rawtext":
            before = doc[span.start:p]
            if span.tag == "script":
                if span.attrs.get("type", "").strip().lower() in JS_TYPES:
                    result.append(Context("script", "script", prefix=before, js_state=js_state(before)))
                else:
                    result.append(Context("script_data", "script"))
            elif span.tag in ("textarea", "title"):
                result.append(Context("rcdata", span.tag))
            else:
                result.append(Context("inconclusive", span.tag))
        else:
            prefix = html.unescape(doc[span.start:p])
            name = span.attribute
            if name.startswith("on"):
                kind, state = "event_attr", js_state(prefix)
            else:
                state = ""
                if name in URL_ATTRS:
                    kind = "url_attr"
                elif name in ("style", "srcdoc") or (
                        span.tag == "meta" and name == "content" and "http-equiv" in span.attrs):
                    kind = "inconclusive"
                else:
                    kind = {'"': "attr_double", "'": "attr_single", "": "attr_unquoted"}[span.quote]
            result.append(Context(kind, span.tag, name, span.quote, prefix, state))
    return result


# ------------------------------------------------------------- formulários

@dataclass
class FormField:
    name: str
    type: str
    value: str


@dataclass
class Form:
    method: str
    action: str
    descriptor: str  # id, name, class e rótulos de botões (para detectar ações sensíveis)
    fields: list[FormField] = field(default_factory=list)
    overrides: bool = False  # botão com formmethod/formaction
    ident: str = ""  # id, name e class do <form>
    texts: list[str] = field(default_factory=list)  # texto visível de botões que enviam
    labels: list[str] = field(default_factory=list)  # aria-label e title de elementos do formulário
    confirm: bool = False  # data-confirm ou confirm() em onsubmit/onclick
    form_id: str = ""
    form_name: str = ""


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[Form] = []
        self.base: str | None = None
        self._form: Form | None = None
        self._select: list | None = None  # [nome, primeiro, selecionado]
        self._textarea: FormField | None = None
        self._button = False
        self._skip_text = False  # botão type=reset não envia nada

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = {k: v or "" for k, v in attrs}
        if tag == "base" and self.base is None and data.get("href"):
            self.base = data["href"]
        if tag == "form" and self._form is None:
            self._form = Form(data.get("method", "get").strip().lower() or "get", data.get("action", ""),
                              " ".join(data.get(k, "") for k in ("id", "name", "class")))
            self._form.ident = self._form.descriptor
            self._form.form_id, self._form.form_name = data.get("id", ""), data.get("name", "")
            self.forms.append(self._form)
            self._annotate(self._form, data)
            return
        form = self._form
        if form is None:
            return
        self._annotate(form, data)
        kind = data.get("type", "").lower()
        if "formmethod" in data or "formaction" in data:
            form.overrides = True
        if tag == "button" or (tag == "input" and kind in ("submit", "button", "image", "reset")):
            form.descriptor += " " + " ".join(data.get(k, "") for k in ("name", "value", "id"))
            if tag == "input" and kind != "reset" and data.get("value", "").strip():
                form.texts.append(data["value"].strip())
            self._button = tag == "button"
            self._skip_text = kind == "reset"
            return
        if "disabled" in data:
            return
        name = data.get("name", "")
        if tag == "input" and name:
            kind = kind or "text"
            if kind in ("checkbox", "radio"):
                if "checked" in data:
                    form.fields.append(FormField(name, kind, data.get("value", "on")))
            else:
                form.fields.append(FormField(name, kind, data.get("value", "")))
        elif tag == "textarea" and name:
            self._textarea = FormField(name, "textarea", "")
            form.fields.append(self._textarea)
        elif tag == "select" and name:
            self._select = [name, None, None]
        elif tag == "option" and self._select:
            value = data.get("value", "")
            if self._select[1] is None:
                self._select[1] = value
            if "selected" in data:
                self._select[2] = value

    @staticmethod
    def _annotate(form: Form, data: dict[str, str]) -> None:
        """Registra rótulos acessíveis e pedidos de confirmação de qualquer elemento do formulário."""
        form.labels += [data[k] for k in ("aria-label", "title") if data.get(k)]
        if "data-confirm" in data or any("confirm(" in data.get(k, "").lower() for k in ("onsubmit", "onclick")):
            form.confirm = True

    def handle_data(self, data: str) -> None:
        if self._textarea:
            self._textarea.value += data
        elif self._button and self._form:
            self._form.descriptor += " " + data
            if data.strip() and not self._skip_text:
                self._form.texts.append(data.strip())

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "textarea":
            self._textarea = None
        elif tag == "button":
            self._button = False
        elif tag == "select" and self._select and self._form:
            name, first, chosen = self._select
            value = chosen if chosen is not None else (first or "")
            self._form.fields.append(FormField(name, "select", value))
            self._select = None


def extract_forms(doc: str) -> tuple[list[Form], str | None]:
    """Retorna (formulários, href de <base>)."""
    parser = _FormParser()
    parser.feed(doc)
    parser.close()
    return parser.forms, parser.base
