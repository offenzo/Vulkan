"""Análise de cabeçalhos de segurança HTTP e de cookies."""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from core.models import Confidence as C, Evidence, Finding, ModuleResult, Status as S
from core.scorer import RiskFactors, calculate_score, severity_for
from utils.http_client import FetchResult, HTTPResponse, REDIRECT_CODES
from utils.logger import get_logger

log = get_logger("headers")

CAT_HEADERS = "HTTP_SECURITY_HEADERS"
CAT_COOKIES = "COOKIE_SECURITY"
_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/"
REF_CSP = [_MDN + "Content-Security-Policy", _OWASP + "Content_Security_Policy_Cheat_Sheet.html"]
REF_COOKIE = [_MDN + "Set-Cookie", _OWASP + "Session_Management_Cheat_Sheet.html"]
REF_HEADERS = _OWASP + "HTTP_Headers_Cheat_Sheet.html"

KNOWN_DIRECTIVES = frozenset("""default-src script-src script-src-elem script-src-attr style-src
style-src-elem style-src-attr img-src connect-src font-src object-src media-src frame-src child-src
worker-src manifest-src prefetch-src base-uri form-action frame-ancestors report-uri report-to
sandbox upgrade-insecure-requests block-all-mixed-content require-trusted-types-for trusted-types
plugin-types navigate-to webrtc fenced-frame-src""".split())
_UNQUOTED = {"self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic"}
_BROAD = {"*", "http:", "https:", "data:"}
Policy = dict[str, list[str]]


# Facilidade relativa de explorar cada causa (0-1); causas ausentes usam 0,5.
_EXPLOITABILITY = {
    "csp-unsafe-inline": 0.6, "csp-broad-script": 0.6, "csp-unsafe-eval": 0.4,
    "clickjacking": 0.6, "nosniff": 0.3, "referrer-policy": 0.4, "hsts": 0.4,
}
_COOKIE_EXPLOITABILITY = {"HttpOnly": 0.5, "Secure": 0.5, "SameSite": 0.4}
_PASSWORD_INPUT = re.compile(rb"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.IGNORECASE)


def exposure_for(resp: HTTPResponse) -> float:
    """1,0 se a resposta indica área sensível (campo de senha ou cookie de sessão); senão 0,7."""
    if _PASSWORD_INPUT.search(resp.body):
        return 1.0
    cookies = (parse_cookie(h) for h in resp.get_all("set-cookie"))
    return 1.0 if any(c and classify_cookie(c.name) in ("session", "auth") for c in cookies) else 0.7


def blocks_inline_script(resp: HTTPResponse) -> bool:
    """True se alguma CSP aplicada por cabeçalho impede scripts inline."""
    policies, _ = parse_policies(resp.get_all("content-security-policy"))
    scripts = (_effective(p, "script-src") for p in policies)
    return any(s is not None and "inline" not in _script_weaknesses(s)
               and "'unsafe-hashes'" not in s for s in scripts)


def _exploitability(cause: str) -> float:
    if cause.startswith("cookie:"):
        return _COOKIE_EXPLOITABILITY.get(cause.rsplit(":", 1)[-1], 0.5)
    return _EXPLOITABILITY.get(cause, 0.5)


def finding(resp: HTTPResponse, *, title: str, description: str, observed: str | None,
            evidence: str, recommendation: str, cause: str, status: S, confidence: C,
            factors: RiskFactors = RiskFactors(0.0), category: str = CAT_HEADERS,
            parameter: str | None = None, target: str | None = None,
            references: list[str] | None = None) -> Finding:
    factors = replace(factors, exploitability=_exploitability(cause), exposure=exposure_for(resp))
    score = calculate_score(factors, confidence, status)
    return Finding(
        category=category, title=title, description=description, url=resp.url.safe_url,
        target=target or resp.url.path, parameter=parameter, severity=severity_for(score),
        score=score, confidence=confidence, status=status,
        evidence=Evidence(evidence, observed), recommendation=recommendation, root_cause=cause,
        references=references if references is not None else [REF_HEADERS])


def parse_policies(values: list[str]) -> tuple[list[Policy], list[str]]:
    """Interpreta políticas CSP (vírgula separa políticas). Retorna (políticas, problemas)."""
    policies: list[Policy] = []
    problems: list[str] = []
    for value in values:
        for text in value.split(","):
            policy: Policy = {}
            for chunk in text.split(";"):
                tokens = chunk.split()
                if not tokens:
                    continue
                name, sources = tokens[0].lower(), [t.lower() for t in tokens[1:]]
                if name not in KNOWN_DIRECTIVES:
                    problems.append(f"diretiva desconhecida: {name}")
                    continue
                if name in policy:
                    problems.append(f"diretiva duplicada (ignorada): {name}")
                    continue
                bare = sorted(_UNQUOTED.intersection(sources))
                if bare:
                    problems.append(f"palavra-chave sem aspas em {name}: {', '.join(bare)}")
                if "'none'" in sources and len(sources) > 1:
                    problems.append(f"'none' combinado com outras origens em {name}")
                policy[name] = sources
            if policy:
                policies.append(policy)
            else:
                problems.append("política vazia ou sem diretivas reconhecidas")
    return policies, problems


def _effective(policy: Policy, name: str) -> list[str] | None:
    return policy.get(name, policy.get("default-src"))


def _script_weaknesses(sources: list[str]) -> set[str]:
    strict = "'strict-dynamic'" in sources
    hashed = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
    weak: set[str] = set()
    if "'unsafe-inline'" in sources and not (hashed or strict):
        weak.add("inline")
    if "'unsafe-eval'" in sources:
        weak.add("eval")
    if not strict and _BROAD.intersection(sources):
        weak.add("broad")
    return weak


class _MetaCSP(HTMLParser):
    """Coleta CSP declarada em <meta> dentro do <head>."""

    def __init__(self) -> None:
        super().__init__()
        self.values: list[str] = []
        self._in_body = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "body":
            self._in_body = True
        data = {k: v or "" for k, v in attrs}
        if (tag == "meta" and not self._in_body
                and data.get("http-equiv", "").lower() == "content-security-policy"):
            self.values.append(data.get("content", ""))


def _meta_policies(resp: HTTPResponse) -> list[Policy]:
    parser = _MetaCSP()
    parser.feed(resp.body.decode("utf-8", errors="replace"))
    policies, _ = parse_policies(parser.values) if parser.values else ([], [])
    for policy in policies:  # diretivas ignoradas pelos navegadores em <meta>
        for name in ("frame-ancestors", "sandbox", "report-uri"):
            policy.pop(name, None)
    return [p for p in policies if p]


def check_csp(resp: HTTPResponse) -> list[Finding]:
    headers = resp.get_all("content-security-policy")
    policies, problems = parse_policies(headers) if headers else ([], [])
    meta = _meta_policies(resp)
    policies += meta
    raw = " | ".join(headers) or None
    out: list[Finding] = []

    def add(title: str, desc: str, evidence: str, rec: str, cause: str, impact: float,
            status: S = S.POTENTIAL, confidence: C = C.HIGH, observed: str | None = raw) -> None:
        out.append(finding(resp, title=title, description=desc, observed=observed,
                           evidence=evidence, recommendation=rec, cause=cause, status=status,
                           confidence=confidence, factors=RiskFactors(impact), references=REF_CSP))

    if not policies:
        report_only = " | ".join(resp.get_all("content-security-policy-report-only")) or None
        if not headers:
            add("Content-Security-Policy ausente",
                "A resposta analisada não apresentou política CSP aplicada (cabeçalho ou meta).",
                "Somente Content-Security-Policy-Report-Only presente (não bloqueia)." if report_only
                else "Cabeçalho Content-Security-Policy não encontrado.",
                "Avaliar e implementar uma política CSP adequada à aplicação.",
                "csp-absent", 5.6, S.CONFIRMED, observed=report_only)
        else:
            add("Content-Security-Policy inválida ou vazia",
                "O cabeçalho existe, mas nenhuma diretiva reconhecida foi encontrada.",
                "; ".join(problems), "Corrigir a sintaxe da política.", "csp-absent", 5.6, S.CONFIRMED)
        return out

    if problems:
        add("CSP com sintaxe suspeita", "Partes da política podem ser ignoradas pelo navegador.",
            "; ".join(problems), "Revisar nomes de diretivas e colocar palavras-chave entre aspas.",
            "csp-syntax", 2.0, confidence=C.MEDIUM)

    script_lists = [s for p in policies if (s := _effective(p, "script-src")) is not None]
    if not script_lists:
        add("CSP não restringe scripts", "Não há script-src nem default-src.",
            "Nenhuma política define origem de scripts.",
            "Definir script-src (preferencialmente com nonces ou hashes) e default-src.",
            "csp-no-script-restriction", 5.6, S.CONFIRMED)
    else:
        # Com várias políticas todas se aplicam: a fraqueza só vale se nenhuma bloquear.
        weak = set.intersection(*(_script_weaknesses(s) for s in script_lists))
        if "inline" in weak:
            add("CSP permite 'unsafe-inline' em scripts",
                "Scripts inline são permitidos, reduzindo a mitigação contra XSS. "
                "Isso não demonstra a existência de XSS.",
                "'unsafe-inline' efetivo, sem nonce, hash ou 'strict-dynamic'.",
                "Substituir 'unsafe-inline' por nonces ou hashes.", "csp-unsafe-inline", 5.2)
        elif any("'unsafe-inline'" in s for s in script_lists):
            add("'unsafe-inline' presente, porém neutralizado",
                "Nonce, hash, 'strict-dynamic' ou outra política restringem scripts inline.",
                "'unsafe-inline' sem efeito em navegadores compatíveis com CSP 2+.",
                "Manter apenas se necessário para navegadores antigos.", "csp-unsafe-inline", 0.5,
                S.INFORMATIONAL)
        if "eval" in weak:
            add("CSP permite 'unsafe-eval'",
                "Avaliação dinâmica de código é permitida; o risco depende do código da aplicação.",
                "'unsafe-eval' na diretiva efetiva de scripts.",
                "Remover 'unsafe-eval' se a aplicação não depender dele.", "csp-unsafe-eval", 3.5)
        if "broad" in weak:
            add("CSP com origens de script excessivamente amplas",
                "Curinga ou esquema inteiro permite carregar scripts de muitas origens.",
                "Origem ampla (*, http:, https: ou data:) na diretiva efetiva de scripts.",
                "Restringir a origens específicas ou usar nonce com 'strict-dynamic'.",
                "csp-broad-script", 5.5)

    if not any("default-src" in p for p in policies):
        add("CSP sem default-src", "Tipos de recurso sem diretiva própria ficam sem restrição.",
            "default-src ausente.", "Definir default-src restritivo.", "csp-incomplete", 2.0, S.CONFIRMED)
    elif all("*" in p["default-src"] for p in policies if "default-src" in p):
        add("CSP com default-src excessivamente permissivo", "default-src aceita qualquer origem.",
            "'*' em default-src.", "Usar default-src 'self' ou 'none'.", "csp-broad-default", 3.0, S.CONFIRMED)

    objects = [s for p in policies if (s := _effective(p, "object-src")) is not None]
    if not objects:
        add("CSP sem restrição para object-src", "Plugins e objetos incorporados não são restritos.",
            "Sem object-src e sem default-src.", "Definir object-src 'none'.", "csp-incomplete", 2.8, S.CONFIRMED)
    elif all(_BROAD.intersection(s) for s in objects):
        add("CSP com object-src amplo", "Objetos podem vir de origens amplas.",
            "Origem ampla na diretiva efetiva de objetos.", "Definir object-src 'none'.",
            "csp-broad-object", 3.0, S.CONFIRMED)

    if not any("base-uri" in p for p in policies):
        add("CSP sem base-uri", "base-uri não herda de default-src.", "base-uri ausente.",
            "Definir base-uri 'none' ou 'self'.", "csp-base-uri", 2.0, S.CONFIRMED)
    elif all(_BROAD.intersection(p["base-uri"]) for p in policies if "base-uri" in p):
        add("CSP com base-uri amplo", "A URL base pode apontar para origens arbitrárias.",
            "Origem ampla em base-uri.", "Restringir base-uri a 'none' ou 'self'.",
            "csp-base-uri", 2.5, S.CONFIRMED)

    if not out:
        add("CSP sem fraquezas nas verificações executadas",
            "As diretivas verificadas estão restritas. Não é uma validação completa da política.",
            "Política presente.", "Revisar a política a cada mudança da aplicação.", "csp-ok", 0.0,
            S.NOT_VULNERABLE)
    return out


def check_clickjacking(resp: HTTPResponse) -> list[Finding]:
    headers = resp.get_all("content-security-policy")
    policies, _ = parse_policies(headers) if headers else ([], [])
    ancestors = [p["frame-ancestors"] for p in policies if "frame-ancestors" in p]
    xfo = resp.get_all("x-frame-options")
    observed_xfo = ", ".join(xfo) or None

    def make(title: str, desc: str, evidence: str, observed: str | None, status: S,
             impact: float) -> list[Finding]:
        return [finding(resp, title=title, description=desc, evidence=evidence, observed=observed,
                        recommendation="Usar CSP frame-ancestors 'none' ou 'self' (ou origens confiáveis); "
                                       "X-Frame-Options como compatibilidade.",
                        cause="clickjacking", status=status, confidence=C.HIGH,
                        factors=RiskFactors(impact), references=[_MDN + "X-Frame-Options", REF_HEADERS])]

    if ancestors:
        text = " | ".join("frame-ancestors " + " ".join(a) for a in ancestors)
        if any(not {"*", "http:", "https:"}.intersection(a) for a in ancestors):
            return make("Proteção contra clickjacking via frame-ancestors",
                        "A CSP restringe quem pode enquadrar a página.", "frame-ancestors restritivo.",
                        text, S.NOT_VULNERABLE, 0.0)
        return make("frame-ancestors permissivo",
                    "Qualquer origem (ou esquema inteiro) pode enquadrar a página; navegadores modernos "
                    "ignoram X-Frame-Options quando há frame-ancestors.",
                    "Origem ampla em frame-ancestors.", text, S.POTENTIAL, 5.0)
    values = {v.strip().upper() for item in xfo for v in item.split(",") if v.strip()}
    if values in ({"DENY"}, {"SAMEORIGIN"}):
        return make("Proteção contra clickjacking via X-Frame-Options", "Valor válido.",
                    "X-Frame-Options válido.", observed_xfo, S.NOT_VULNERABLE, 0.0)
    if xfo:
        return make("X-Frame-Options inválido ou obsoleto",
                    "Valor não suportado de forma confiável (ex.: ALLOW-FROM) ou conflitante.",
                    "Valor diferente de DENY/SAMEORIGIN e sem frame-ancestors.", observed_xfo,
                    S.POTENTIAL, 5.0)
    return make("Proteção contra clickjacking ausente",
                "Sem X-Frame-Options e sem frame-ancestors. O impacto depende de haver ações sensíveis.",
                "Nenhum mecanismo de restrição de enquadramento encontrado.", None, S.POTENTIAL, 5.0)


def check_nosniff(resp: HTTPResponse) -> list[Finding]:
    values = resp.get_all("x-content-type-options")
    observed = ", ".join(values) or None
    ok = bool(values) and observed.split(",")[0].strip().lower() == "nosniff"  # type: ignore[union-attr]
    return [finding(
        resp,
        title="X-Content-Type-Options configurado" if ok else
        ("X-Content-Type-Options com valor incorreto" if values else "X-Content-Type-Options ausente"),
        description="Controle de MIME sniffing.",
        evidence="Valor nosniff presente." if ok else "O valor nosniff não está aplicado.",
        observed=observed, recommendation="Enviar X-Content-Type-Options: nosniff.", cause="nosniff",
        status=S.NOT_VULNERABLE if ok else S.CONFIRMED, confidence=C.HIGH,
        factors=RiskFactors(3.2), references=[_MDN + "X-Content-Type-Options"])]


_REFERRER = {  # valor: (status, impacto, comentário)
    "no-referrer": (S.NOT_VULNERABLE, 0.0, "Não envia referenciador."),
    "same-origin": (S.NOT_VULNERABLE, 0.0, "Envia somente na mesma origem."),
    "strict-origin": (S.NOT_VULNERABLE, 0.0, "Envia somente a origem, sem rebaixamento."),
    "strict-origin-when-cross-origin": (S.NOT_VULNERABLE, 0.0, "Padrão moderno recomendado."),
    "origin": (S.INFORMATIONAL, 0.8, "Envia a origem inclusive em rebaixamento para HTTP."),
    "origin-when-cross-origin": (S.INFORMATIONAL, 0.8, "Envia a origem em rebaixamento para HTTP."),
    "no-referrer-when-downgrade": (S.POTENTIAL, 2.5, "URL completa é enviada a outras origens HTTPS."),
    "unsafe-url": (S.CONFIRMED, 4.0, "URL completa é enviada a qualquer destino."),
}


def check_referrer(resp: HTTPResponse) -> list[Finding]:
    values = resp.get_all("referrer-policy")
    observed = ", ".join(values) or None
    recognized = [t.strip().lower() for v in values for t in v.split(",") if t.strip().lower() in _REFERRER]
    if recognized:  # o último valor reconhecido prevalece
        policy = recognized[-1]
        status, impact, note = _REFERRER[policy]
        title = f"Referrer-Policy: {policy}"
    elif values:
        status, impact, note = S.POTENTIAL, 1.8, "Nenhum valor reconhecido; o navegador usará o padrão."
        title = "Referrer-Policy inválida"
    else:
        status, impact = S.INFORMATIONAL, 0.5
        note = "Navegadores modernos usam strict-origin-when-cross-origin por padrão; antigos podem vazar mais."
        title = "Referrer-Policy ausente"
    return [finding(resp, title=title, description=note, observed=observed,
                    evidence="Cabeçalho observado." if values else "Cabeçalho Referrer-Policy não encontrado.",
                    recommendation="Definir Referrer-Policy: strict-origin-when-cross-origin ou mais restritiva.",
                    cause="referrer-policy", status=status, confidence=C.HIGH,
                    factors=RiskFactors(impact), references=[_MDN + "Referrer-Policy"])]


def check_hsts(resp: HTTPResponse) -> list[Finding]:
    values = resp.get_all("strict-transport-security")
    observed = values[0] if values else None
    out: list[Finding] = []

    def add(title: str, desc: str, status: S, impact: float = 0.0, cause: str = "hsts") -> None:
        out.append(finding(resp, title=title, description=desc, observed=observed,
                           evidence="Cabeçalho observado." if values else "Strict-Transport-Security não encontrado.",
                           recommendation="Em HTTPS, definir max-age adequado (ex.: 31536000) após validar a "
                                          "disponibilidade de HTTPS; avaliar includeSubDomains/preload com cautela.",
                           cause=cause, status=status, confidence=C.HIGH, factors=RiskFactors(impact),
                           references=[_MDN + "Strict-Transport-Security"]))

    if resp.url.scheme != "https":
        add("HSTS não aplicável em conexão HTTP",
            "Navegadores ignoram HSTS recebido por HTTP; analise a URL HTTPS.", S.INFORMATIONAL, 0.5)
        return out
    if resp.url.is_ip_literal or resp.url.host == "localhost":
        add("HSTS não aplicável ou pouco relevante neste host",
            "HSTS não se aplica a endereços IP; em localhost indica ambiente de laboratório.",
            S.INFORMATIONAL, 0.5)
        return out
    if not values:
        add("HSTS ausente", "A resposta HTTPS não instrui o navegador a exigir HTTPS.", S.CONFIRMED, 4.4)
        return out
    directives: dict[str, str] = {}
    duplicated = False
    for chunk in values[0].split(";"):
        name, _, value = chunk.strip().partition("=")
        if name:
            key = name.strip().lower()
            duplicated |= key in directives
            directives[key] = value.strip().strip('"')
    max_age = directives.get("max-age", "")
    if duplicated or not re.fullmatch(r"[0-9]+", max_age):
        add("HSTS inválido", "max-age ausente/não numérico ou diretiva duplicada.", S.CONFIRMED, 4.4)
        return out
    age = int(max_age)
    if age == 0:
        add("HSTS desativado (max-age=0)", "O valor 0 remove a política no navegador.", S.POTENTIAL, 4.4)
        return out
    if age < 15_552_000:
        add("HSTS com max-age curto", f"max-age={age} é inferior a 180 dias.", S.POTENTIAL, 2.5)
    else:
        add("HSTS com max-age adequado", f"max-age={age}.", S.NOT_VULNERABLE)
    if "includesubdomains" not in directives:
        add("HSTS sem includeSubDomains", "Opcional: depende de todos os subdomínios suportarem HTTPS.",
            S.INFORMATIONAL, 0.5, "hsts-subdomains")
    if "preload" not in directives:
        add("HSTS sem preload", "Opcional: preload é uma decisão de longo prazo.",
            S.INFORMATIONAL, 0.2, "hsts-preload")
    elif age < 31_536_000 or "includesubdomains" not in directives:
        add("HSTS preload sem requisitos mínimos",
            "A lista de preload exige max-age >= 31536000 e includeSubDomains.",
            S.INFORMATIONAL, 0.5, "hsts-preload")
    return out


def check_xss_protection(resp: HTTPResponse) -> list[Finding]:
    values = resp.get_all("x-xss-protection")
    observed = ", ".join(values) or None
    return [finding(resp, title=f"X-XSS-Protection {'presente' if values else 'ausente'} (legado)",
                    description="Cabeçalho obsoleto, sem suporte nos navegadores modernos. "
                                "Sua ausência não é uma vulnerabilidade.",
                    observed=observed, evidence="Observação sobre configuração legada.",
                    recommendation="Não depender deste cabeçalho; se enviado, preferir o valor 0. "
                                   "Proteger com output encoding e CSP.",
                    cause="x-xss-protection", status=S.INFORMATIONAL, confidence=C.HIGH,
                    references=[_MDN + "X-XSS-Protection"])]


# ---------------------------------------------------------------- cookies

@dataclass(frozen=True)
class Cookie:
    name: str
    attributes: dict[str, str]

    @property
    def redacted(self) -> str:
        """Representação para evidência: o valor nunca é registrado."""
        attrs = "".join(f"; {k}={v}" if v else f"; {k}" for k, v in self.attributes.items())
        return f"{self.name}=<redacted>{attrs}"


def parse_cookie(header: str) -> Cookie | None:
    first, *rest = header.split(";")
    name, sep, _ = first.partition("=")
    if not sep or not name.strip():
        return None
    attributes = {}
    for chunk in rest:
        key, _, value = chunk.strip().partition("=")
        if key:
            attributes[key.strip().lower()] = value.strip()
    return Cookie(name.strip(), attributes)


def classify_cookie(name: str) -> str:
    """Heurística pelo nome: csrf, session, auth, preference ou unknown."""
    n = re.sub(r"^__(host|secure)-", "", name.lower())
    if re.search(r"csrf|xsrf", n):
        return "csrf"
    if re.search(r"sess|phpsessid|jsessionid|(^|[._-])sid($|[._-])", n):
        return "session"
    if re.search(r"auth(?!or)|token|jwt|remember_?me|login", n):
        return "auth"
    if re.search(r"(^|[._-])(lang|language|locale|theme|pref|prefs|preferences|tz|timezone|currency)($|[._-])", n):
        return "preference"
    return "unknown"


def _is_deletion(cookie: Cookie) -> bool:
    max_age = cookie.attributes.get("max-age")
    if max_age is not None and re.fullmatch(r"-?[0-9]+", max_age):
        return int(max_age) <= 0
    expires = cookie.attributes.get("expires")
    if expires:
        try:
            moment = parsedate_to_datetime(expires)
        except (TypeError, ValueError):
            return False
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment <= datetime.now(timezone.utc)
    return False


def analyze_cookie(resp: HTTPResponse, cookie: Cookie) -> list[Finding]:
    kind = classify_cookie(cookie.name)
    sensitive = kind in ("session", "auth")
    attrs = cookie.attributes
    samesite = attrs.get("samesite", "").lower()
    https = resp.url.scheme == "https"
    out: list[Finding] = []

    def add(attr: str, title: str, desc: str, rec: str, status: S, confidence: C, impact: float) -> None:
        out.append(finding(
            resp, category=CAT_COOKIES, title=f"Cookie '{cookie.name}': {title}",
            description=f"{desc} Finalidade inferida pelo nome: {kind}.", observed=cookie.redacted,
            evidence=f"Set-Cookie analisado (valor ocultado); atributo: {attr}.", recommendation=rec,
            cause=f"cookie:{cookie.name}:{attr}", status=status, confidence=confidence,
            factors=RiskFactors(impact), parameter=cookie.name,
            target=f"{resp.url.path} [cookie:{cookie.name}]", references=REF_COOKIE))

    def contextual(attr: str, title: str, desc: str, rec: str, impact: float) -> None:
        if sensitive:
            add(attr, title, desc, rec, S.POTENTIAL, C.MEDIUM, impact)
        elif kind == "unknown":
            add(attr, title, desc + " Verificar manualmente se o cookie é sensível.", rec,
                S.POTENTIAL, C.LOW, impact * 0.6)
        else:
            add(attr, title, desc + " Pode ser intencional para este tipo de cookie.", rec,
                S.INFORMATIONAL, C.MEDIUM, 0.5)

    if "httponly" not in attrs:
        contextual("HttpOnly", "sem HttpOnly", "O cookie pode ser lido por JavaScript.",
                   "Adicionar HttpOnly se o JavaScript não precisar ler o cookie.", 5.2)
    if "secure" not in attrs and samesite != "none":
        if https:
            contextual("Secure", "sem Secure", "O cookie pode ser enviado por HTTP sem criptografia.",
                       "Adicionar o atributo Secure.", 5.4)
        else:
            add("Secure", "sem Secure (conexão HTTP)",
                "Em HTTP não é possível concluir sobre o ambiente de produção.",
                "Servir a aplicação por HTTPS e marcar o cookie como Secure.", S.INFORMATIONAL, C.MEDIUM, 0.5)
    if samesite == "none" and "secure" not in attrs:
        add("SameSite", "SameSite=None sem Secure", "Navegadores modernos rejeitam esta combinação.",
            "Adicionar Secure ou usar SameSite=Lax/Strict.", S.CONFIRMED, C.HIGH, 3.0)
    elif samesite == "none":
        contextual("SameSite", "SameSite=None", "O cookie é enviado em contextos entre sites.",
                   "Usar Lax ou Strict se o uso entre sites não for necessário.", 3.5)
    elif samesite not in ("lax", "strict"):
        label = "SameSite inválido" if samesite else "sem SameSite"
        contextual("SameSite", label, "O comportamento depende do padrão de cada navegador.",
                   "Definir SameSite=Lax ou Strict explicitamente.", 3.2)
    if not out:
        add("flags", "atributos adequados", "HttpOnly, Secure e SameSite presentes.",
            "Manter a configuração.", S.NOT_VULNERABLE, C.HIGH, 0.0)
    return out


class HeadersModule:
    """Módulo 'headers': cabeçalhos de segurança e cookies."""

    name = "headers"

    def analyze(self, fetch: FetchResult) -> ModuleResult:
        result = ModuleResult()
        final = fetch.final
        if final is None:
            return result
        checks = [check_hsts]
        content_type = ", ".join(final.get_all("content-type")).lower()
        if final.status in REDIRECT_CODES:
            result.limitations.append(
                "A resposta final é um redirecionamento: somente HSTS e cookies foram avaliados.")
        elif content_type and "html" not in content_type:
            checks.append(check_nosniff)
            result.limitations.append(
                "A resposta não é HTML: CSP, clickjacking, Referrer-Policy e X-XSS-Protection não avaliados.")
        else:
            checks += [check_csp, check_clickjacking, check_nosniff, check_referrer, check_xss_protection]

        def guarded(label: str, call) -> None:
            try:
                result.findings.extend(call())
            except Exception as exc:  # isolamento deliberado de cada verificação
                log.exception("Falha na verificação %s", label)
                result.errors.append({"source": f"headers.{label}", "kind": "check_error",
                                      "message": f"{type(exc).__name__}: {exc}"})

        for check in checks:
            guarded(check.__name__, lambda c=check: c(final))
        if final.status >= 400:
            result.limitations.append(
                f"Status HTTP {final.status}: a página de erro pode não representar a aplicação.")
            for item in result.findings:
                if item.status is S.CONFIRMED:
                    item.status, item.confidence = S.POTENTIAL, C.MEDIUM
                    item.score = round(item.score * 0.85, 1)
                    item.severity = severity_for(item.score)

        cookies: dict[tuple[str, str, str, str], tuple[HTTPResponse, Cookie]] = {}
        for resp in fetch.responses:
            for header in resp.get_all("set-cookie"):
                cookie = parse_cookie(header)
                if cookie is None:
                    result.limitations.append("Um cabeçalho Set-Cookie malformado foi ignorado.")
                    continue
                key = (resp.url.origin, cookie.name, cookie.attributes.get("path", ""),
                       cookie.attributes.get("domain", ""))
                if _is_deletion(cookie):
                    cookies.pop(key, None)
                else:
                    cookies[key] = (resp, cookie)
        for resp, cookie in cookies.values():
            guarded("cookies", lambda r=resp, c=cookie: analyze_cookie(r, c))
        return result
