"""Configurações centralizadas do Vuln Scanner."""
from __future__ import annotations

from dataclasses import asdict, dataclass

VERSION = "0.3.0"
USER_AGENT = f"VulnScanner/{VERSION} (auditoria autorizada)"


@dataclass(frozen=True)
class ScanConfig:
    """Parâmetros de uma execução. Todos os limites são obrigatórios."""

    connect_timeout: float = 10.0
    total_timeout: float = 20.0  # prazo total por requisição
    dns_timeout: float = 5.0
    max_requests: int = 30
    max_redirects: int = 5
    max_response_bytes: int = 1_048_576
    allow_local: bool = False
    allowed_redirect_origins: tuple[str, ...] = ()
    # Limites do módulo xss
    max_parameters: int = 15
    max_probes_per_parameter: int = 2
    max_forms: int = 5
    max_fields_per_form: int = 10
    max_html_bytes: int = 524_288
    max_scan_seconds: float = 60.0
    # Controle de ritmo e escopo de rotas (padrões glob sobre o caminho, ex.: /admin/*)
    request_interval: float = 0.0  # segundos mínimos entre requisições
    allowed_routes: tuple[str, ...] = ()  # rotas liberadas (anulam só sinais semânticos)
    blocked_routes: tuple[str, ...] = ()  # rotas que nunca recebem probes
    # Crawler controlado (módulo 'crawl'): valores conservadores
    max_crawl_depth: int = 2
    max_crawl_pages: int = 20
    max_crawl_links_per_page: int = 50
    max_crawl_forms: int = 20
    max_crawl_requests: int = 15  # sempre limitado também pelo orçamento global restante
    max_crawl_duration: float = 30.0
    crawl_request_delay: float = 0.0  # espera extra entre requisições do crawler (s)
    crawl_concurrency: int = 1  # somente execução sequencial é suportada
    # Módulo 'dom' (DOM XSS, análise estática): sem orçamento de requisições próprio
    max_dom_scripts: int = 20  # scripts (inline + externos) analisados
    max_dom_script_size: int = 262_144  # bytes por script
    max_dom_total_size: int = 1_048_576  # bytes somados
    max_dom_analysis_time: float = 20.0  # segundos
    max_dom_findings: int = 50
    max_dom_ast_nodes: int = 50_000  # tokens por script

    def __post_init__(self) -> None:
        for name in ("connect_timeout", "total_timeout", "dns_timeout"):
            if not 0 < getattr(self, name) <= 120:
                raise ValueError(f"{name} deve estar entre 0 (exclusivo) e 120 segundos")
        if not 1 <= self.max_requests <= 50:
            raise ValueError("max_requests deve estar entre 1 e 50")
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects deve estar entre 0 e 10")
        if not 1024 <= self.max_response_bytes <= 10_485_760:
            raise ValueError("max_response_bytes deve estar entre 1 KiB e 10 MiB")

        for name, low, high in (("max_parameters", 1, 50), ("max_probes_per_parameter", 1, 2),
                                ("max_forms", 0, 20), ("max_fields_per_form", 1, 50),
                                ("max_html_bytes", 1024, 10_485_760), ("max_scan_seconds", 1, 600)):
            if not low <= getattr(self, name) <= high:
                raise ValueError(f"{name} deve estar entre {low} e {high}")
        for name, low, high in (("max_crawl_depth", 0, 5), ("max_crawl_pages", 1, 200),
                                ("max_crawl_links_per_page", 1, 500), ("max_crawl_forms", 0, 200),
                                ("max_crawl_requests", 1, 200), ("max_crawl_duration", 1, 3600),
                                ("crawl_request_delay", 0, 60)):
            if not low <= getattr(self, name) <= high:
                raise ValueError(f"{name} deve estar entre {low} e {high}")
        for name, low, high in (("max_dom_scripts", 1, 200), ("max_dom_script_size", 1024, 5_242_880),
                                ("max_dom_total_size", 1024, 20_971_520), ("max_dom_analysis_time", 1, 600),
                                ("max_dom_findings", 1, 500), ("max_dom_ast_nodes", 1000, 1_000_000)):
            if not low <= getattr(self, name) <= high:
                raise ValueError(f"{name} deve estar entre {low} e {high}")
        if self.crawl_concurrency != 1:
            raise ValueError("crawl_concurrency deve ser 1 (somente execução sequencial é suportada)")
        if not 0 <= self.request_interval <= 60:
            raise ValueError("request_interval deve estar entre 0 e 60 segundos")
        for name in ("allowed_routes", "blocked_routes"):
            for pattern in getattr(self, name):
                if not pattern.startswith("/") or len(pattern) > 200 or any(c.isspace() for c in pattern):
                    raise ValueError(f"{name}: padrão inválido (deve começar com / e não ter espaços)")

    def to_dict(self) -> dict:
        data = asdict(self)
        for key in ("allowed_redirect_origins", "allowed_routes", "blocked_routes"):
            data[key] = list(getattr(self, key))
        return data


# Portas de serviços sensíveis: bloqueadas sempre, inclusive com --allow-local.
SENSITIVE_PORTS = frozenset({
    21, 22, 23, 25, 110, 111, 135, 139, 143, 389, 445, 465, 587, 636, 993, 995,
    1433, 1521, 2049, 2375, 2376, 2379, 2380, 3306, 3389, 5432, 5900, 5984,
    6379, 6443, 9200, 9300, 10250, 10255, 11211, 27017, 27018,
})

# Endpoints de metadados de nuvem: bloqueados sempre.
METADATA_ADDRESSES = frozenset({
    "169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200",
    "168.63.129.16", "192.0.0.192", "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254",
})
METADATA_HOSTNAMES = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog", "instance-data",
    "instance-data.ec2.internal",
})
