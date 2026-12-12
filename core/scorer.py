"""Pontuação centralizada e independente de módulo."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable

from core.models import Confidence, Finding, Severity, Status


@dataclass(frozen=True)
class RiskFactors:
    """Fatores informados por qualquer módulo.

    impact: 0-10; exploitability e exposure: 0-1;
    context: ajuste de -3 a +3 conforme o cenário observado.
    """

    impact: float
    exploitability: float = 0.5
    exposure: float = 1.0
    context: float = 0.0


_CONFIDENCE_FACTOR = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.85, Confidence.LOW: 0.6}
_BANDS = ((9.0, Severity.CRITICAL, 10.0), (7.0, Severity.HIGH, 8.9),
          (4.0, Severity.MEDIUM, 6.9), (1.0, Severity.LOW, 3.9),
          (0.0, Severity.INFORMATIONAL, 0.9))


# Impacto por tipo de reflexão potencial (módulo xss).
_REFLECTION_IMPACT = {
    "script": 8.5, "html_body": 8.0, "event_attr": 8.0, "attr_double": 7.5, "attr_single": 7.5,
    "attr_unquoted": 7.5, "url_attr": 7.5, "url_scheme": 6.0, "script_data": 7.0, "rcdata": 6.5,
    "comment": 5.0,
}


def reflection_factors(risk: str, status: Status, exposure: float, csp_blocks_inline: bool) -> RiskFactors:
    """Fatores para reflexões. CSP restritiva reduz o risco, sem eliminá-lo."""
    if status is Status.NOT_VULNERABLE:
        return RiskFactors(0.0)
    if status is Status.INFORMATIONAL:
        return RiskFactors(1.0, 0.2, exposure)
    return RiskFactors(_REFLECTION_IMPACT.get(risk, 5.0), 0.7, exposure,
                       -1.0 if csp_blocks_inline else 0.0)


# Impacto por tipo de sink do módulo dom (análise estática: sem execução, nunca CONFIRMED).
_DOM_IMPACT = {"html": 8.0, "js": 8.5, "script_src": 7.0, "nav": 6.0}


def dom_factors(sink_kind: str, status: Status, exposure: float, csp_blocks_inline: bool) -> RiskFactors:
    """Fatores para fluxos DOM XSS. CSP restritiva reduz o risco, sem eliminá-lo."""
    if status is Status.NOT_VULNERABLE:
        return RiskFactors(0.0)
    if status is Status.INFORMATIONAL:
        return RiskFactors(1.0, 0.2, exposure)
    return RiskFactors(_DOM_IMPACT.get(sink_kind, 5.0), 0.6, exposure, -1.0 if csp_blocks_inline else 0.0)


def severity_for(score: float) -> Severity:
    if not 0.0 <= score <= 10.0:
        raise ValueError("score fora do intervalo 0-10")
    return next(sev for low, sev, _ in _BANDS if round(score, 1) >= low)


def calculate_score(factors: RiskFactors, confidence: Confidence, status: Status) -> float:
    """impacto x (0,6 + 0,2 exploração + 0,2 exposição) + contexto, x confiança."""
    if status is Status.NOT_VULNERABLE:
        return 0.0
    base = factors.impact * (0.6 + 0.2 * factors.exploitability + 0.2 * factors.exposure)
    score = max(0.0, min(10.0, base + factors.context)) * _CONFIDENCE_FACTOR[confidence]
    if status is Status.INFORMATIONAL:
        score = min(score, 0.9)
    if confidence is Confidence.LOW:
        score = min(score, 3.9)
    return round(score, 1)


def _is_risk(f: Finding) -> bool:
    return f.status in (Status.CONFIRMED, Status.POTENTIAL) and f.score >= 1.0


def _independent(findings: Iterable[Finding]) -> list[Finding]:
    """Mantém o achado de maior pontuação por causa raiz."""
    best: dict[str, Finding] = {}
    for f in findings:
        if f.root_cause not in best or f.score > best[f.root_cause].score:
            best[f.root_cause] = f
    return sorted(best.values(), key=lambda f: (-f.score, f.root_cause))


def _aggregate(findings: list[Finding]) -> float:
    """Maior risco + bônus limitado; a quantidade nunca eleva a faixa de severidade."""
    if not findings:
        return 0.0
    top = findings[0].score
    bonus = min(1.0, sum(f.score for f in findings[1:]) * 0.05)
    ceiling = next(high for low, _, high in _BANDS if top >= low)
    return round(min(top + bonus, ceiling), 1)


def overall_score(findings: list[Finding]) -> float:
    return _aggregate(_independent(f for f in findings if _is_risk(f)))


def most_vulnerable_target(findings: list[Finding]) -> tuple[dict[str, Any] | None, str]:
    """Retorna (componente, justificativa); componente é None se não houver base."""
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in findings:
        if _is_risk(f) and f.confidence is not Confidence.LOW:
            groups[(f.url.split("?", 1)[0], f.target)].append(f)
    ranking = []
    for (url, target), items in groups.items():
        causes = _independent(items)
        if causes[0].score >= 4.0:
            key = (_aggregate(causes), causes[0].score, len(causes),
                   sum(f.confidence is Confidence.HIGH for f in causes))
            ranking.append((key, url, target, causes))
    if not ranking:
        return None, "Nenhum componente com risco relevante (Medium ou superior e confiança ao menos MEDIUM)."
    ranking.sort(key=lambda r: r[0], reverse=True)
    if len(ranking) > 1 and ranking[0][0] == ranking[1][0]:
        return None, "Empate entre componentes; não há base para destacar um deles."
    key, url, target, causes = ranking[0]
    return ({"url": url, "target": target, "score": key[0], "severity": severity_for(key[0]).value,
             "independent_causes": len(causes), "finding_ids": [f.id for f in causes]},
            "Maior concentração de risco entre os componentes analisados nos módulos executados.")


def summarize(findings: list[Finding]) -> dict[str, Any]:
    reported = [f for f in findings if f.status is not Status.NOT_VULNERABLE]
    return {
        "total_findings": len(reported),
        "checks_not_vulnerable": len(findings) - len(reported),
        "by_severity": {s.value: sum(f.severity is s for f in reported) for s in Severity},
        "by_status": {s.value: sum(f.status is s for f in findings) for s in Status},
        "independent_risk_causes": len(_independent(f for f in findings if _is_risk(f))),
    }
