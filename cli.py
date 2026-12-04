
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
NOTICE = "Use somente em sistemas próprios, de laboratório ou com autorização explícita."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py", description="Vuln Scanner — análise de cabeçalhos HTTP e cookies.", epilog=NOTICE)
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="analisar uma URL", epilog=NOTICE)
    scan.add_argument("url", help="URL http:// ou https://")
    scan.add_argument("--module", action="append", choices=sorted(AVAILABLE_MODULES),
                      help="módulo a executar (padrão: todos)")
    scan.add_argument("--output", metavar="ARQUIVO", help="exportar relatório JSON")
    scan.add_argument("--allow-local", action="store_true",
                      help="permitir loopback/redes privadas (laboratório autorizado)")
    scan.add_argument("--allow-redirect-origin", action="append", default=[], metavar="ORIGEM",
                      help="autorizar redirecionamento para esta origem, ex.: https://exemplo.com")
    scan.add_argument("--timeout", type=float, default=10.0, help="timeout de conexão/leitura em segundos")
    scan.add_argument("--total-timeout", type=float, default=20.0, help="prazo total por requisição")
    scan.add_argument("--max-redirects", type=int, default=5)
    scan.add_argument("--max-requests", type=int, default=10)
    scan.add_argument("--max-bytes", type=int, default=1_048_576, help="limite do corpo da resposta")
    scan.add_argument("--no-color", action="store_true")
    scan.add_argument("-v", "--verbose", action="store_true", help="logs no stderr")
    scan.add_argument("--log-file", metavar="ARQUIVO")
    return parser


def _error(message: str) -> None:
    print(f"Erro: {message}", file=sys.stderr)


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
            allowed_redirect_origins=origins)
    except (ValidationError, ValueError) as exc:
        _error(str(exc))
        return EXIT_USAGE
    names = list(dict.fromkeys(args.module or AVAILABLE_MODULES))
    print(NOTICE, file=sys.stderr)
    try:
        report = Runner(config, modules=[AVAILABLE_MODULES[n]() for n in names]).run(args.url)
        color = (not args.no_color and "NO_COLOR" not in os.environ
                 and os.environ.get("TERM") != "dumb" and sys.stdout.isatty())
        text = render_terminal(report, color)
        encoding = sys.stdout.encoding or "utf-8"
        print(text.encode(encoding, "replace").decode(encoding))
        if args.output:
            try:
                export_json(report, args.output)
            except OSError as exc:
                _error(f"não foi possível gravar {args.output}: {exc}")
                return EXIT_OUTPUT
            print(f"\nRelatório JSON salvo em: {args.output}")
    except KeyboardInterrupt:
        _error("análise interrompida pelo usuário")
        return EXIT_INTERRUPTED
    except Exception as exc:  # último recurso: mensagem clara em vez de traceback
        get_logger("cli").debug("Erro inesperado", exc_info=True)
        _error(f"falha inesperada ({type(exc).__name__}): {exc}. Use --log-file para detalhes.")
        return EXIT_SCAN_FAILED
    return EXIT_OK if report.executed_modules else EXIT_SCAN_FAILED


if __name__ == "__main__":
    sys.exit(main())
