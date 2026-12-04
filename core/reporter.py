"""Apresentação de resultados e compatibilidade do pacote core."""

import json
from pathlib import Path
from typing import Any

from reporter import export_json, render_terminal, to_json


__all__ = ["write_json_report", "export_json", "render_terminal", "to_json", "Reporter"]


def write_json_report(data: dict[str, Any], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


class Reporter:
    def generate(self, findings: list[dict[str, Any]], output_path: str | Path | None = None) -> dict[str, Any]:
        payload = {
            "total_findings": len(findings),
            "findings": findings,
        }
        if output_path:
            write_json_report(payload, output_path)
        return payload
