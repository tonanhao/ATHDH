"""Generate HTML and JSON reports from analysis results."""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from jinja2 import Environment, FileSystemLoader, select_autoescape

from analyzer.models import Finding


class ReportGenerator:
    def __init__(self, template_dir: str = None):
        if template_dir is None:
            template_dir = os.path.join(os.path.dirname(__file__), "templates")
        self.env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def generate(self, result: Dict[str, Any], output_path: str, fmt: str = "html"):
        if fmt == "json":
            self._generate_json(result, output_path)
        else:
            self._generate_html(result, output_path)

    def _generate_html(self, result: Dict[str, Any], output_path: str):
        verdict = result.get("verdict", "CLEAN")
        emoji_map = {"CLEAN": "OK", "SUSPICIOUS": "!!", "MALICIOUS": "XX"}

        fp = Path(result.get("file", ""))
        findings = result.get("findings", [])
        parts = result.get("parts", [])

        total_size = result.get("file_size", 0)
        if total_size < 1024:
            size_str = f"{total_size} B"
        elif total_size < 1024 * 1024:
            size_str = f"{total_size / 1024:.1f} KB"
        else:
            size_str = f"{total_size / (1024 * 1024):.1f} MB"

        template = self.env.get_template("report.html")
        html = template.render(
            verdict=verdict,
            verdict_emoji=emoji_map.get(verdict, ""),
            file_name=fp.name,
            file_path=fp,
            file_size=size_str,
            score=result.get("score", 0),
            findings=findings,
            parts=parts,
            scan_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            llm_analysis=result.get("llm_analysis"),
        )

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

    def _generate_json(self, result: Dict[str, Any], output_path: str):
        output = {
            "file": result.get("file"),
            "file_size": result.get("file_size"),
            "verdict": result.get("verdict"),
            "score": result.get("score"),
            "scan_time": datetime.now().isoformat(),
            "llm_analysis": result.get("llm_analysis"),
            "findings": [
                {
                    "vector": f.vector,
                    "severity": f.severity,
                    "description": f.description,
                    "location": f.location,
                    "score": f.score,
                }
                for f in result.get("findings", [])
            ],
            "parts": [
                {
                    "path": p.path,
                    "content_type": p.content_type,
                    "size": p.size,
                }
                for p in result.get("parts", [])
            ],
        }

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)
