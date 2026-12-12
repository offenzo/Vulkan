"""Coordenação dos módulos e consolidação dos resultados."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Protocol, Sequence

from config import VERSION, ScanConfig
from core import scorer
from core.crawler import CrawledPage, CrawlerModule
from core.dom_xss import CATEGORY as DOM_CATEGORY, DomXssModule
from core.headers_check import HeadersModule
from core.models import ModuleResult, ScanReport
from core.reflection_check import CATEGORY as XSS_CATEGORY, ReflectionModule
from utils.http_client import FetchResult, HTTPClient, HTTPClientError
from utils.logger import get_logger
from utils.validators import (BlockedTargetError, DNSResolutionError, ValidationError, parse_url)

log = get_logger("runner")


class ScanModule(Protocol):
    name: str

    def analyze(self, fetch: FetchResult) -> ModuleResult: ...


AVAILABLE_MODULES: dict[str, type] = {HeadersModule.name: HeadersModule,
                                      ReflectionModule.name: ReflectionModule,
                                      CrawlerModule.name: CrawlerModule,
                                      DomXssModule.name: DomXssModule}

BASE_LIMITATIONS = (
    "A análise cobre apenas os módulos executados; não é uma avaliação completa de segurança.",
    "Sem autenticação e sem crawling.",
)
CRAWL_LIMITATION = "Sem autenticação; crawling restrito à mesma origem, somente GET, e sem envio de formulários."
MODULE_SCOPES = {"headers": "cabeçalhos HTTP e cookies",
                 "xss": "reflexão em parâmetros e formulários GET",
                 "dom": "análise estática de DOM XSS em scripts inline e externos da mesma origem",
                 "crawl": "descoberta de páginas, parâmetros GET e formulários da mesma origem"}


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _error_kind(exc: Exception) -> str:
    if isinstance(exc, DNSResolutionError):
        return "dns_error"
    if isinstance(exc, BlockedTargetError):
        return "blocked_target"
    if isinstance(exc, ValidationError):
        return "invalid_url"
    return getattr(exc, "kind", "unexpected_error")


class Runner:
    def __init__(self, config: ScanConfig, client: HTTPClient | None = None,
                 modules: Sequence[ScanModule] | None = None) -> None:
        self.config = config
        self.client = client or HTTPClient(config)
        self.modules = list(modules) if modules is not None else [HeadersModule(), ReflectionModule()]  # o crawler é opt-in (CLI: --module crawl/all)

    def run(self, url: str) -> ScanReport:
        """Executa a análise. Levanta ValidationError apenas para URL sintaticamente inválida."""
        parts = parse_url(url)
        report = ScanReport(
            target_url=parts.safe_url, started_at=_now(), config=self.config.to_dict(),
            requested_modules=[m.name for m in self.modules], scanner_version=VERSION,
            limitations=list(BASE_LIMITATIONS))
        if any(m.name == "crawl" for m in self.modules):
            report.limitations[report.limitations.index(BASE_LIMITATIONS[1])] = CRAWL_LIMITATION
        if any(m.name == "headers" for m in self.modules):
            report.limitations.append("A finalidade dos cookies é inferida pelo nome e pode estar incorreta.")
        report.scope = {"authorized_origins": [parts.origin, *self.config.allowed_redirect_origins],
                        "method": "GET", "crawling": any(m.name == "crawl" for m in self.modules), "modules_scope": ", ".join(MODULE_SCOPES.get(m.name, m.name) for m in self.modules)}
        try:
            fetch = self.client.fetch(url)
        except (HTTPClientError, ValidationError) as exc:
            report.errors.append({"source": "http", "kind": _error_kind(exc), "message": str(exc)})
        except Exception as exc:
            log.exception("Erro inesperado na requisição")
            report.errors.append({"source": "http", "kind": "unexpected_error",
                                  "message": f"{type(exc).__name__}: {exc}"})
        else:
            self._analyze(report, fetch)
        report.requests_made = self.client.requests_made
        report.summary = scorer.summarize(report.findings)
        report.finished_at = _now()
        return report

    def _analyze(self, report: ScanReport, fetch: FetchResult) -> None:
        final = fetch.final
        assert final is not None
        report.http_status = final.status
        report.final_url = final.url.safe_url
        report.redirect_chain = [{"url": r.url.safe_url, "status": r.status} for r in fetch.responses]
        report.errors.extend(fetch.errors)
        if final.truncated:
            report.limitations.append("O corpo da resposta foi truncado no limite configurado ou veio incompleto.")
        crawler = next((m for m in self.modules if m.name == CrawlerModule.name), None)
        ordered = ([crawler] if crawler else []) + [m for m in self.modules if m is not crawler]
        crawled: list[CrawledPage] = []
        for module in ordered:
            try:
                if hasattr(module, "bind"):  # módulos ativos usam o mesmo cliente e orçamento
                    module.bind(self.client, self.config)
                result = module.analyze(fetch)
            except Exception as exc:  # falha isolada não interrompe os demais módulos
                log.exception("Módulo %s falhou", module.name)
                report.errors.append({"source": module.name, "kind": "module_error",
                                      "message": f"{type(exc).__name__}: {exc}"})
                if module is crawler:  # resultados parciais do crawl continuam úteis
                    crawled = [p for p in crawler.pages if p.fetch is not fetch]
                continue
            if module is crawler:
                crawled = [p for p in crawler.pages if p.fetch is not fetch]
            elif crawled:
                result, _ = self._analyze_pages(report, module, result, crawled)
            report.executed_modules.append(module.name)
            if result.details:
                report.module_details[module.name] = result.details
            report.findings.extend(result.findings)
            report.errors.extend(result.errors)
            report.limitations.extend(x for x in result.limitations if x not in report.limitations)
        if crawler and "crawl" in report.module_details:
            analysis = [report.module_details.get(n, {}).get("pages_analyzed", 1)
                        for n in report.executed_modules if n != "crawl"]
            report.module_details["crawl"]["summary"]["pages_analyzed"] = max(analysis, default=0)
        report.findings.sort(key=lambda f: -f.score)
        for number, item in enumerate(report.findings, 1):
            prefix = {"COOKIE_SECURITY": "CKE", XSS_CATEGORY: "XSS", DOM_CATEGORY: "DOM"}.get(item.category, "HDR")
            item.id = f"{prefix}-{number:03d}"
        if not report.executed_modules:
            report.most_vulnerable_target_reason = "Nenhum módulo foi executado com sucesso."
            return
        if all(name == "crawl" for name in report.executed_modules):
            report.most_vulnerable_target_reason = "Somente o crawler foi executado; nenhuma vulnerabilidade foi avaliada."
            return
        if not report.findings and all(report.module_details.get(name, {}).get("evaluated") is False
                                       for name in report.executed_modules):
            report.most_vulnerable_target_reason = "Nada pôde ser avaliado; sem pontuação."
            return
        report.preliminary_score = scorer.overall_score(report.findings)
        report.preliminary_severity = scorer.severity_for(report.preliminary_score).value
        report.most_vulnerable_target, report.most_vulnerable_target_reason = \
            scorer.most_vulnerable_target(report.findings)


    def _analyze_pages(self, report: ScanReport, module: ScanModule, first: ModuleResult,
                       pages: list[CrawledPage]) -> tuple[ModuleResult, int]:
        """Aplica o módulo às páginas descobertas, reutilizando as respostas já obtidas."""
        results = [first]
        analyzed = 1
        active = hasattr(module, "bind")
        deadline = time.monotonic() + self.config.max_scan_seconds
        skipped = 0
        for index, page in enumerate(pages):
            if page.fetch is None:
                continue
            if active:
                sent = sum(r.details.get("parameters_sent", 0) for r in results)
                if (self.client.requests_made >= self.config.max_requests or time.monotonic() > deadline
                        or sent >= self.config.max_parameters):
                    skipped = sum(p.fetch is not None for p in pages[index:])
                    break
            try:
                results.append(module.analyze(page.fetch))
            except Exception as exc:  # falha em uma página não impede as demais
                log.exception("Módulo %s falhou em %s", module.name, page.url)
                report.errors.append({"source": module.name, "kind": "module_error",
                                      "message": f"{page.url}: {type(exc).__name__}: {exc}"})
                continue
            analyzed += 1
        merged = _merge_results(module.name, results)
        merged.details["pages_analyzed"] = analyzed
        if skipped:
            merged.limitations.append(
                f"{module.name}: {skipped} página(s) descoberta(s) não analisada(s) por limite de requisições, "
                "tempo ou parâmetros.")
        return merged, analyzed


def _merge_results(name: str, results: list[ModuleResult]) -> ModuleResult:
    """Une os resultados por página. Em 'headers' achados repetidos entre páginas são consolidados."""
    merged = ModuleResult()
    seen: set[tuple] = set()
    duplicates = 0
    for result in results:
        for item in result.findings:
            key = (item.category, item.title, item.root_cause) if name == "headers" else \
                (item.category, item.title, item.target, item.parameter)
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            merged.findings.append(item)
        merged.errors.extend(e for e in result.errors if e not in merged.errors)
        merged.limitations.extend(x for x in result.limitations if x not in merged.limitations)
    if name == "xss":
        details = [r.details for r in results if r.details]
        counts: dict[str, int] = {}
        for d in details:
            for k, v in d["counts"].items():
                counts[k] = counts.get(k, 0) + v
        merged.details = {
            "evaluated": any(d["evaluated"] for d in details),
            "parameters_sent": sum(d["parameters_sent"] for d in details), "counts": counts,
            "parameters": [p for d in details for p in d["parameters"]],
            "forms": [f for d in details for f in d["forms"]],
            "limits_reached": list(dict.fromkeys(x for d in details for x in d["limits_reached"]))}
    elif name == "dom":  # o módulo acumula os detalhes entre páginas: o último resultado é o mais completo
        merged.details = dict(results[-1].details)
    elif results and results[0].details:
        merged.details = dict(results[0].details)
    if duplicates:
        merged.details["duplicates_consolidated"] = duplicates
        merged.limitations.append(
            f"{name}: {duplicates} achado(s) repetido(s) em outras páginas foram consolidados no primeiro alvo.")
    return merged
