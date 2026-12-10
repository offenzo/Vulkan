"""Apresentação no terminal e exportação JSON (ambos partem de ScanReport)."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from core.models import ScanReport, Severity, Status
from utils.helpers import clean_text

_COLORS = {Severity.CRITICAL: "1;35", Severity.HIGH: "1;31", Severity.MEDIUM: "33",
           Severity.LOW: "36", Severity.INFORMATIONAL: "37"}
_MARKS = {Severity.CRITICAL: "!!!!", Severity.HIGH: "!!! ", Severity.MEDIUM: "!!  ",
          Severity.LOW: "!   ", Severity.INFORMATIONAL: "i   "}


clean = clean_text  # nome público mantido por compatibilidade


def render_terminal(report: ScanReport, color: bool = False) -> str:
    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    lines = [paint("=== Vuln Scanner — relatório preliminar ===", "1"),
             f"URL analisada : {clean(report.target_url)}"]
    if report.final_url and report.final_url != report.target_url:
        lines.append(f"URL final     : {clean(report.final_url)}")
    lines += [f"Status HTTP   : {report.http_status if report.http_status is not None else 'sem resposta'}",
              f"Data/hora     : {report.started_at}",
              f"Módulos       : {', '.join(report.executed_modules) or 'nenhum executado'}",
              f"Achados       : {report.summary.get('total_findings', 0)} "
              f"(+ {report.summary.get('checks_not_vulnerable', 0)} verificações sem problema)",
              "Por severidade: " + "  ".join(f"{k}={v}" for k, v in report.summary.get("by_severity", {}).items())]
    if report.preliminary_score is None:
        lines.append("Pontuação     : indisponível (análise não realizada)")
    else:
        lines.append(f"Pontuação     : {report.preliminary_score:.1f}/10 ({report.preliminary_severity}) "
                     "— preliminar, somente dos módulos executados")
    top = report.most_vulnerable_target
    if top:
        lines.append(f"Ponto mais vulnerável: {clean(top['target'])} ({top['score']:.1f}, {top['severity']})")
    else:
        lines.append(f"Ponto mais vulnerável: não determinado — {report.most_vulnerable_target_reason}")

    shown = [f for f in report.findings if f.status is not Status.NOT_VULNERABLE]
    if shown:
        lines += ["", paint("--- Achados ---", "1")]
    elif report.executed_modules:
        lines += ["", "Nenhum achado nas verificações executadas (isso não garante que a aplicação é segura)."]
    for f in shown:
        tag = paint(f"[{_MARKS[f.severity]}{f.severity.value}]", _COLORS[f.severity])
        lines += [f"{tag} {f.id} {clean(f.title)}",
                  f"    pontuação {f.score:.1f} | confiança {f.confidence.value} | estado {f.status.value}",
                  f"    alvo: {clean(f.target)}",
                  f"    evidência: {clean(f.evidence.description)}"]
        details = f.evidence.details
        if details:
            lines.append(f"    probe {clean(details['probe_id'])} | contexto {clean(details['context'])} "
                         f"| HTTP {details['http_status']}")
            lines.append(f"    enviado: {clean(details['sent_value'])}")
        if f.evidence.observed_value is not None:
            lines.append(f"    observado: {clean(f.evidence.observed_value)[:300]}")
        lines.append(f"    recomendação: {clean(f.recommendation)}")
    if "xss" in report.module_details:
        lines += _render_xss(report.module_details["xss"], paint)
    if report.errors:
        lines += ["", paint("--- Erros ---", "1")]
        lines += [f"- [{e['kind']}] {clean(e['message'])}" for e in report.errors]
    lines += ["", paint("--- Limitações ---", "1")] + [f"- {clean(x)}" for x in report.limitations]
    return "\n".join(lines)


_OUTCOMES = {"potential": "RISCO POTENCIAL", "informational": "REFLEXÃO (informativo)",
             "encoded": "REFLETIDO E CODIFICADO", "not_reflected": "NÃO REFLETIDO",
             "inconclusive": "INCONCLUSIVO", "not_tested": "NÃO TESTADO"}


def _render_xss(data: dict, paint) -> list[str]:
    counts = data["counts"]
    lines = ["", paint("--- Reflected XSS: cobertura ---", "1"),
             f"Parâmetros enviados: {data['parameters_sent']}  |  " +
             "  ".join(f"{_OUTCOMES[k]}={v}" for k, v in counts.items())]
    for item in data["parameters"]:
        lines.append(f"- {clean(item['parameter'])} [{item['source']}] {clean(item['endpoint'])}: "
                     f"{_OUTCOMES[item['outcome']]} — {clean(item['reason'])}")
        if item.get("redirect_chain"):
            chain = " -> ".join(f"{c['status']} {clean(c['url'])}" for c in item["redirect_chain"])
            lines.append(f"    redirecionamento: {chain}")
        for occurrence in item.get("occurrences", []):
            encoding = ", ".join(f"{k}={v}" for k, v in occurrence["encoding"].items())
            lines += [f"    reflexão {item['reflection']} em {clean(occurrence['context'])}",
                      f"    codificação: {encoding}"]
    for form in data["forms"]:
        lines.append(f"- formulário {form['form']} ({clean(form['method']).upper()}) "
                     f"{clean(form['action'] or '')}: {clean(form['reason'])}")
    lines += [f"- limite: {clean(x)}" for x in data["limits_reached"]]
    return lines


def to_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


def export_json(report: ScanReport, path: str) -> None:
    """Grava o relatório de forma atômica (arquivo temporário + os.replace, modo 0600) e confere
    a integridade relendo o resultado. Levanta OSError (ou ValueError se a conferência falhar)."""
    destination = Path(path)
    content = to_json(report) + "\n"
    handle, temp = tempfile.mkstemp(prefix=".vs-", suffix=".tmp", dir=destination.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, destination)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    if json.loads(destination.read_text(encoding="utf-8")).get("target_url") != report.target_url:
        raise ValueError(f"relatório gravado em {path} não confere com o original")
