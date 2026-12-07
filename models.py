"""Modelos padronizados compartilhados por todos os módulos."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Status(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    INFORMATIONAL = "INFORMATIONAL"
    NOT_VULNERABLE = "NOT_VULNERABLE"


@dataclass(frozen=True)
class Evidence:
    description: str
    observed_value: str | None = None
    details: dict[str, Any] | None = None  # dados estruturados específicos do módulo


@dataclass
class Finding:
    category: str
    title: str
    description: str
    url: str
    target: str
    severity: Severity
    score: float
    confidence: Confidence
    status: Status
    evidence: Evidence
    recommendation: str
    root_cause: str  # agrupa achados decorrentes da mesma causa
    parameter: str | None = None
    references: list[str] = field(default_factory=list)
    id: str = ""

    def __post_init__(self) -> None:
        if not 0.0 <= self.score <= 10.0:
            raise ValueError("score fora do intervalo 0-10")
        if self.confidence is Confidence.LOW and self.status is Status.CONFIRMED:
            raise ValueError("achado de baixa confiança não pode ser CONFIRMED")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("severity", "confidence", "status"):
            data[key] = data[key].value
        return data


@dataclass
class ModuleResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)  # cobertura do módulo


@dataclass
class ScanReport:
    target_url: str
    started_at: str
    config: dict[str, Any]
    requested_modules: list[str]
    executed_modules: list[str] = field(default_factory=list)
    http_status: int | None = None
    final_url: str | None = None
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    requests_made: int = 0
    summary: dict[str, Any] = field(default_factory=dict)
    preliminary_score: float | None = None
    preliminary_severity: str | None = None
    most_vulnerable_target: dict[str, Any] | None = None
    most_vulnerable_target_reason: str = "Análise não concluída."
    scope: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    finished_at: str | None = None
    scanner_version: str = ""
    module_details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = {k: v for k, v in self.__dict__.items() if k != "findings"}
        data["findings"] = [f.to_dict() for f in self.findings]
        data["recommendations"] = list(dict.fromkeys(
            f.recommendation for f in sorted(self.findings, key=lambda f: -f.score)
            if f.status in (Status.CONFIRMED, Status.POTENTIAL)))
        return data
