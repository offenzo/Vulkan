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
        if details and "flow_path" in details:
            lines.append(f"    fluxo: {' → '.join(clean(x) for x in details['flow_path'])} "
                         f"(linha {details['sink']['line']}, script {clean(details['script']['label'])})")
            lines += [f"    limitação: {clean(x)}" for x in details["limitations"][2:]]
        elif details:
            lines.append(f"    probe {clean(details['probe_id'])} | contexto {clean(details['context'])} "
                         f"| HTTP {details['http_status']}")
            lines.append(f"    enviado: {clean(details['sent_value'])}")
        if f.evidence.observed_value is not None:
            lines.append(f"    observado: {clean(f.evidence.observed_value)[:300]}")
        lines.append(f"    recomendação: {clean(f.recommendation)}")
    if "crawl" in report.module_details:
        lines += _render_crawl(report.module_details["crawl"], paint)
    if "dom" in report.module_details:
        lines += _render_dom(report.module_details["dom"], paint)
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


_REASONS = {"other_domain": "outro domínio", "subdomain": "subdomínio", "different_port": "outra porta",
            "different_scheme": "outro esquema (http/https)", "ignored_scheme": "esquema ignorado (mailto, javascript...)",
            "unsupported_scheme": "esquema não suportado", "malformed": "URL malformada",
            "static_resource": "recurso estático", "fragment_only": "somente fragmento", "empty": "vazio",
            "blocked_by_validator": "bloqueado pelo validador", "redirect_out_of_scope": "redirecionamento fora do escopo"}


def _render_crawl(data: dict, paint) -> list[str]:
    s = data["summary"]
    lines = ["", paint("--- Crawler: descoberta (somente GET, mesma origem) ---", "1"),
             f"Origem autorizada: {clean(s['authorized_origin'])}  |  duração {s['duration_seconds']}s  |  "
             f"requisições {s['requests_made']}",
             f"Páginas: descobertas={s['pages_discovered']} visitadas={s['pages_visited']} analisadas={s['pages_analyzed']}  |  "
             f"links: encontrados={s['links_found']} aceitos={s['links_accepted']} rejeitados={s['links_rejected']} "
             f"duplicados={s['duplicate_links']}",
             f"Parâmetros GET: {s['get_parameters_found']}  |  URLs de análise: {s['analysis_urls']}  |  "
             f"formulários mapeados={s['forms_mapped']} rejeitados={s['forms_rejected']}  |  "
             f"recursos ignorados={s['resources_ignored']}  |  erros={s['errors']}"]
    for page in data["pages"]:
        lines.append(f"- [{page['status'] if page['status'] is not None else '-'}] d{page['depth']} "
                     f"{clean(page['requested_url'])} ({page['kind']}; links {page['links_accepted']}/"
                     f"{page['links_found']}, formulários {page['forms_found']})")
    if data["get_parameters"]:
        lines.append("Parâmetros GET:")
        for item in data["get_parameters"]:
            lines.append(f"  - {clean(item['name'])}: {item['occurrences']}x em {len(item['urls'])} rota(s) "
                         f"[{', '.join(item['sources'])}] valores: {', '.join(clean(v) for v in item['values']) or '-'}")
    if data["forms"]:
        lines.append("Formulários (nunca enviados):")
        for form in data["forms"]:
            names = ", ".join(f"{clean(f['name'])}:{f['type']}" for f in form["fields"]) or "sem campos"
            extra = " [token CSRF aparente]" if form["csrf_token_apparent"] else ""
            lines.append(f"  - {form['method'].upper()} {clean(form['action'])} (em {clean(form['source_page'])}) "
                         f"{form['status']}: {names}{extra}")
    if data["rejection_reasons"]:
        lines.append("Links rejeitados por motivo: " + ", ".join(
            f"{_REASONS.get(k, k)}={v}" for k, v in data["rejection_reasons"].items()))
    for event in data["rate_limit_events"]:
        lines.append(f"- limitação do servidor: HTTP {event['status']} (Retry-After {event['retry_after'] or 'ausente'})")
    lines += [f"- limite atingido: {clean(x)}" for x in data["limits_reached"]]
    lines += [f"- erro: {clean(e['url'])} [{e['kind']}] {clean(e['message'])}" for e in data["request_errors"][:20]]
    return lines


_FLOW_LABELS = {"potential": "POTENCIAL", "sanitized": "SANITIZADO", "navigation": "NAVEGAÇÃO (sem contexto executável)"}


def _render_dom(data: dict, paint) -> list[str]:
    s = data["summary"]
    lines = ["", paint("--- DOM XSS: análise estática de scripts ---", "1"),
             f"Páginas: {s['pages_examined']}  |  scripts inline analisados={s['inline_scripts_analyzed']} "
             f"externos={s['external_scripts_analyzed']} ignorados={s['scripts_ignored']} "
             f"com erro de parsing={s['scripts_with_parse_errors']}  |  requisições externas={s['external_requests']}",
             f"Sources={s['sources_found']}  Sinks={s['sinks_found']}  Fluxos={s['flows_found']} "
             f"(potenciais={s['flows_potential']})  Sanitizações={s['sanitizations_recognized']}  "
             f"Findings={s['findings']}"]
    for item in data["scripts"]:
        if item["status"] != "analyzed":
            lines.append(f"- script {item['status']}: {clean(item['label'])} — {clean(item['reason'] or '')}")
    for item in data["sources"]:
        lines.append(f"- source {clean(item['source'])} [{item['category']}] linha {item['line']}:{item['column']} "
                     f"({clean(item['script'])})")
    for item in data["sinks"]:
        lines.append(f"- sink {clean(item['sink'])} [{item['kind']}] linha {item['line']}:{item['column']}"
                     f"{' (recebe dado controlável)' if item['tainted'] else ''} ({clean(item['script'])})")
    for item in data["flows"]:
        conf = f" confiança {item['confidence']}" if item["confidence"] else ""
        lines.append(f"- fluxo {_FLOW_LABELS.get(item['classification'], item['classification'])}{conf}: "
                     f"{' → '.join(clean(p) for p in item['path'])}")
        lines.append(f"    linha {item['sink']['line']}:{item['sink']['column']}: {clean(item['sink']['snippet'])}")
        for note in item["notes"]:
            lines.append(f"    nota: {clean(note)}")
    for item in data["sanitizations"]:
        lines.append(f"- sanitização {clean(item['function'])} sobre '{clean(item['variable'])}' antes de "
                     f"{clean(item['sink'])} (linha {item['line']}): {item['outcome']}")
    for item in data["safe_sink_uses"]:
        lines.append(f"- API segura {item['api']} (linha {item['line']}): sem interpretação de HTML")
    lines += [f"- limite: {clean(x)}" for x in data["limits_reached"]]
    return lines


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
