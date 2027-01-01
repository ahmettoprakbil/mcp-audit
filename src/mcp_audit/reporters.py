"""Output formatters for Terminal, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .models import ScanReport, Severity
from .rules import RULES

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "critical": "\033[1;97;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[36m",
    "info": "\033[34m",
    "ok": "\033[1;32m",
}


def format_terminal(report: ScanReport, color: bool = True) -> str:
    use_color = color and sys.stdout.isatty()

    def c(style: str, text: str) -> str:
        return f"{_ANSI[style]}{text}{_ANSI['reset']}" if use_color else text

    lines: list[str] = []
    lines.append(c("bold", f"mcp-audit v{__version__} — Security Report"))
    lines.append(f"Target  : {report.target} ({report.mode})")
    lines.append(
        f"Scanned : {report.servers_scanned} server(s), {report.tools_scanned} tool(s)"
    )

    score = report.risk_score
    score_style = "critical" if score >= 60 else "high" if score >= 30 else "medium" if score > 0 else "ok"
    counts = report.counts
    lines.append(
        f"Risk    : {c(score_style, f'{score}/100')}  "
        f"[critical={counts['critical']} high={counts['high']} "
        f"medium={counts['medium']} low={counts['low']}]"
    )
    lines.append("-" * 72)

    if report.errors:
        for err in report.errors:
            lines.append(c("high", f"[ERROR] {err}"))
        lines.append("-" * 72)

    findings = report.sorted_findings()
    if not findings:
        lines.append(c("ok", "PASS: No security issues detected."))
        return "\n".join(lines)

    for idx, f in enumerate(findings, 1):
        sev_tag = c(f.severity.value, f"[{f.severity.value.upper():8s}]")
        loc = f"{f.target}" + (f":{f.line}" if f.line else "")
        lines.append(f"{idx:2d}. {sev_tag} {c('bold', f.rule_id)} {f.title}")
        lines.append(f"    Target      : {loc}")
        lines.append(f"    Detail      : {f.message}")
        if f.evidence:
            lines.append(f"    Evidence    : {c('dim', f.evidence)}")
        if f.remediation:
            lines.append(f"    Remediation : {f.remediation}")
        if f.cwe or f.owasp_llm:
            lines.append(f"    References  : {f.cwe} | OWASP {f.owasp_llm}")
        lines.append("")

    return "\n".join(lines).rstrip()


def format_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_markdown(report: ScanReport) -> str:
    counts = report.counts
    lines = [
        f"## mcp-audit Security Report (`{report.mode}`)",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Scanned:** {report.servers_scanned} server(s), {report.tools_scanned} tool(s)",
        f"- **Risk Score:** **{report.risk_score}/100**",
        f"- **Findings:** {counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, {counts['low']} low",
        "",
    ]
    if report.errors:
        lines.append("### Errors")
        for err in report.errors:
            lines.append(f"- `{err}`")
        lines.append("")

    findings = report.sorted_findings()
    if not findings:
        lines.append("> **PASS:** No security issues detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Target | Detail |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for f in findings:
        detail = f.message.replace("|", "\\|")
        target = f.target.replace("|", "\\|")
        lines.append(f"| **{f.severity.value.upper()}** | `{f.rule_id}` | `{target}` | {detail} |")
    return "\n".join(lines)


def format_sarif(report: ScanReport) -> str:
    """Format findings as SARIF 2.1.0 for GitHub Code Scanning."""
    rules_arr: list[dict[str, Any]] = []
    for meta in RULES.values():
        rules_arr.append(
            {
                "id": meta.id,
                "name": meta.title,
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "help": {"text": meta.remediation},
                "defaultConfiguration": {"level": meta.severity.sarif_level},
                "properties": {
                    "tags": ["security", "mcp", meta.category, meta.cwe, meta.owasp_llm],
                    "precision": "high",
                },
            }
        )

    results_arr: list[dict[str, Any]] = []
    for f in report.sorted_findings():
        uri = report.target.replace("\\", "/")
        region = {"startLine": f.line} if f.line and f.line > 0 else {"startLine": 1}
        results_arr.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {
                    "text": f"[{f.target}] {f.message}"
                    + (f" Evidence: {f.evidence}" if f.evidence else "")
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "cwe": f.cwe,
                    "owasp_llm": f.owasp_llm,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/ahmettoprakbil/mcp-audit",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render_report(report: ScanReport, fmt: str = "terminal", no_color: bool = False) -> str:
    if fmt == "json":
        return format_json(report)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "sarif":
        return format_sarif(report)
    return format_terminal(report, color=not no_color)
