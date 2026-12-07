"""Coordenação dos módulos e consolidação dos resultados."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Protocol, Sequence

from config import VERSION, ScanConfig
from core import scorer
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
                                      ReflectionModule.name: ReflectionModule}

BASE_LIMITATIONS = (
    "A análise cobre apenas os módulos executados; não é uma avaliação completa de segurança.",
    "Sem autenticação e sem crawling.",
)
MODULE_SCOPES = {"headers": "cabeçalhos HTTP e cookies",
                 "xss": "reflexão em parâmetros e formulários GET"}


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
        self.modules = list(modules) if modules is not None else [c() for c in AVAILABLE_MODULES.values()]

    def run(self, url: str) -> ScanReport:
        """Executa a análise. Levanta ValidationError apenas para URL sintaticamente inválida."""
        parts = parse_url(url)
        report = ScanReport(
            target_url=parts.safe_url, started_at=_now(), config=self.config.to_dict(),
            requested_modules=[m.name for m in self.modules], scanner_version=VERSION,
            limitations=list(BASE_LIMITATIONS))
        if any(m.name == "headers" for m in self.modules):
            report.limitations.append("A finalidade dos cookies é inferida pelo nome e pode estar incorreta.")
        report.scope = {"authorized_origins": [parts.origin, *self.config.allowed_redirect_origins],
                        "method": "GET", "crawling": False, "modules_scope": ", ".join(MODULE_SCOPES.get(m.name, m.name) for m in self.modules)}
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
        for module in self.modules:
            try:
                if hasattr(module, "bind"):  # módulos ativos usam o mesmo cliente e orçamento
                    module.bind(self.client, self.config)
                result = module.analyze(fetch)
            except Exception as exc:  # falha isolada não interrompe os demais módulos
                log.exception("Módulo %s falhou", module.name)
                report.errors.append({"source": module.name, "kind": "module_error",
                                      "message": f"{type(exc).__name__}: {exc}"})
                continue
            report.executed_modules.append(module.name)
            if result.details:
                report.module_details[module.name] = result.details
            report.findings.extend(result.findings)
            report.errors.extend(result.errors)
            report.limitations.extend(x for x in result.limitations if x not in report.limitations)
        report.findings.sort(key=lambda f: -f.score)
        for number, item in enumerate(report.findings, 1):
            prefix = {"COOKIE_SECURITY": "CKE", XSS_CATEGORY: "XSS"}.get(item.category, "HDR")
            item.id = f"{prefix}-{number:03d}"
        if not report.executed_modules:
            report.most_vulnerable_target_reason = "Nenhum módulo foi executado com sucesso."
            return
        if not report.findings and all(report.module_details.get(name, {}).get("evaluated") is False
                                       for name in report.executed_modules):
            report.most_vulnerable_target_reason = "Nada pôde ser avaliado; sem pontuação."
            return
        report.preliminary_score = scorer.overall_score(report.findings)
        report.preliminary_severity = scorer.severity_for(report.preliminary_score).value
        report.most_vulnerable_target, report.most_vulnerable_target_reason = \
            scorer.most_vulnerable_target(report.findings)
