#!/usr/bin/env python3
"""Interface de linha de comando do Vuln Scanner."""
from __future__ import annotations

import sys

if sys.version_info < (3, 10):
    sys.exit("Vuln Scanner requer Python 3.10 ou superior.")

import argparse
import os

try:
    from config import VERSION, ScanConfig
    from core.reporter import export_json, render_terminal
    from core.runner import AVAILABLE_MODULES, Runner
    from utils.logger import get_logger, setup_logging
    from utils.validators import ValidationError, parse_url
except ImportError as exc:
    sys.exit(f"Dependência ou arquivo do projeto ausente: {exc}")

EXIT_OK, EXIT_SCAN_FAILED, EXIT_USAGE, EXIT_OUTPUT, EXIT_INTERRUPTED = 0, 1, 2, 3, 130
DEFAULTS = ScanConfig()  # fonte única dos padrões de limites
NOTICE = "Use somente em sistemas próprios, de laboratório ou com autorização explícita."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py", description="Vuln Scanner — cabeçalhos HTTP, cookies e reflexão em parâmetros GET.", epilog=NOTICE)
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="analisar uma URL", epilog=NOTICE)
    scan.add_argument("url", help="URL http:// ou https://")
    scan.add_argument("--module", action="append", choices=["all", *sorted(AVAILABLE_MODULES)],
                      help="módulo a executar (padrão: all)")
    scan.add_argument("--output", metavar="ARQUIVO", help="exportar relatório JSON")
    scan.add_argument("--allow-local", action="store_true",
                      help="permitir loopback/redes privadas (laboratório autorizado)")
    scan.add_argument("--allow-redirect-origin", action="append", default=[], metavar="ORIGEM",
                      help="autorizar redirecionamento para esta origem, ex.: https://exemplo.com")
    scan.add_argument("--timeout", type=float, default=DEFAULTS.connect_timeout, help="timeout de conexão/leitura em segundos")
    scan.add_argument("--total-timeout", type=float, default=DEFAULTS.total_timeout, help="prazo total por requisição")
    scan.add_argument("--max-redirects", type=int, default=DEFAULTS.max_redirects)
    scan.add_argument("--max-requests", type=int, default=DEFAULTS.max_requests)
    scan.add_argument("--max-params", type=int, default=DEFAULTS.max_parameters, help="xss: máximo de parâmetros")
    scan.add_argument("--probes-per-param", type=int, default=DEFAULTS.max_probes_per_parameter, choices=(1, 2),
                      help="xss: 2 repete o probe quando há risco potencial")
    scan.add_argument("--max-forms", type=int, default=DEFAULTS.max_forms, help="xss: máximo de formulários")
    scan.add_argument("--max-fields", type=int, default=DEFAULTS.max_fields_per_form, help="xss: campos por formulário")
    scan.add_argument("--max-html-bytes", type=int, default=DEFAULTS.max_html_bytes, help="xss: HTML analisado")
    scan.add_argument("--max-scan-time", type=float, default=DEFAULTS.max_scan_seconds, help="xss: tempo máximo (s)")
    scan.add_argument("--max-bytes", type=int, default=DEFAULTS.max_response_bytes, help="limite do corpo da resposta")
    scan.add_argument("--request-interval", type=float, default=DEFAULTS.request_interval,
                      help="segundos mínimos entre requisições")
    scan.add_argument("--allow-route", action="append", default=[], metavar="PADRAO",
                      help="rota liberada para probes, glob sobre o caminho (ex.: /busca/*)")
    scan.add_argument("--block-route", action="append", default=[], metavar="PADRAO",
                      help="rota que nunca recebe probes (tem prioridade sobre --allow-route)")
    scan.add_argument("--no-color", action="store_true")
    scan.add_argument("-v", "--verbose", action="store_true", help="logs no stderr")
    scan.add_argument("--log-file", metavar="ARQUIVO")
    return parser


def _error(message: str) -> None:
    print(f"Erro: {message}", file=sys.stderr)


def _discard_stdout() -> None:
    """Aponta o descritor da saída padrão para /dev/null após um pipe fechado, evitando que o
    esvaziamento de buffers no encerramento do Python gere outro erro."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass  # sem descritor real (ex.: stdout substituído): nada a redirecionar


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        setup_logging(args.verbose, args.log_file)
    except OSError as exc:
        _error(f"não foi possível abrir o arquivo de log: {exc}")
        return EXIT_OUTPUT
    try:
        parse_url(args.url)
        origins = tuple(parse_url(o).origin for o in args.allow_redirect_origin)
        config = ScanConfig(
            connect_timeout=args.timeout, total_timeout=args.total_timeout,
            max_redirects=args.max_redirects, max_requests=args.max_requests,
            max_response_bytes=args.max_bytes, allow_local=args.allow_local,
            allowed_redirect_origins=origins, max_parameters=args.max_params,
            max_probes_per_parameter=args.probes_per_param, max_forms=args.max_forms,
            max_fields_per_form=args.max_fields, max_html_bytes=args.max_html_bytes,
            max_scan_seconds=args.max_scan_time, request_interval=args.request_interval,
            allowed_routes=tuple(args.allow_route), blocked_routes=tuple(args.block_route))
    except (ValidationError, ValueError) as exc:
        _error(str(exc))
        return EXIT_USAGE
    selected = args.module or ["all"]
    names = list(AVAILABLE_MODULES) if "all" in selected else list(dict.fromkeys(selected))
    print(NOTICE, file=sys.stderr)
    try:
        report = Runner(config, modules=[AVAILABLE_MODULES[n]() for n in names]).run(args.url)
    except KeyboardInterrupt:
        _error("análise interrompida pelo usuário")
        return EXIT_INTERRUPTED
    except Exception as exc:  # último recurso: mensagem clara em vez de traceback
        get_logger("cli").debug("Erro inesperado", exc_info=True)
        _error(f"falha inesperada ({type(exc).__name__}): {exc}. Use --log-file para detalhes.")
        return EXIT_SCAN_FAILED
    status = EXIT_OK if report.executed_modules else EXIT_SCAN_FAILED
    # 1) JSON primeiro: a gravação não depende da saída no terminal (ex.: pipe fechado).
    if args.output:
        try:
            export_json(report, args.output)
        except (OSError, ValueError) as exc:
            _error(f"não foi possível gravar {args.output}: {exc}")
            status = EXIT_OUTPUT
        else:
            print(f"Relatório JSON salvo em: {args.output}", file=sys.stderr)
    # 2) Terminal depois.
    try:
        color = (not args.no_color and "NO_COLOR" not in os.environ
                 and os.environ.get("TERM") != "dumb" and sys.stdout.isatty())
        text = render_terminal(report, color)
        encoding = sys.stdout.encoding or "utf-8"
        print(text.encode(encoding, "replace").decode(encoding))
        sys.stdout.flush()
    except BrokenPipeError:
        _discard_stdout()  # consumidor fechou o pipe (ex.: `| head`): encerra sem traceback
    except KeyboardInterrupt:
        _error("exibição interrompida pelo usuário")
        return EXIT_INTERRUPTED
    except Exception as exc:
        get_logger("cli").debug("Erro ao exibir o relatório", exc_info=True)
        _error(f"falha ao exibir o relatório ({type(exc).__name__}): {exc}")
        status = EXIT_SCAN_FAILED if status == EXIT_OK else status
    return status


if __name__ == "__main__":
    sys.exit(main())
