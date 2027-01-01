"""Core data models for mcp-audit."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 30,
            Severity.HIGH: 18,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    owasp_llm: str
    description: str
    remediation: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    target: str
    message: str
    evidence: str = ""
    remediation: str = ""
    cwe: str = ""
    owasp_llm: str = ""
    line: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class ToolDef:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    server: str = "default"
    annotations: dict[str, Any] = field(default_factory=dict)
    source_file: str | None = None
    line: int | None = None


@dataclass
class PromptDef:
    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = field(default_factory=list)
    server: str = "default"


@dataclass
class ResourceDef:
    uri: str
    name: str = ""
    description: str = ""
    mime_type: str = ""
    server: str = "default"


@dataclass
class ScanReport:
    target: str
    mode: str
    tools_scanned: int = 0
    servers_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def risk_score(self) -> int:
        raw = sum(f.severity.weight for f in self.findings)
        return min(100, raw)

    @property
    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.findings:
            c[f.severity.value] += 1
        return c

    def has_findings_at_or_above(self, min_severity: Severity) -> bool:
        return any(f.severity.rank >= min_severity.rank for f in self.findings)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.rule_id, f.target),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "mode": self.mode,
            "servers_scanned": self.servers_scanned,
            "tools_scanned": self.tools_scanned,
            "risk_score": self.risk_score,
            "counts": self.counts,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": self.errors,
            "metadata": self.metadata,
        }
