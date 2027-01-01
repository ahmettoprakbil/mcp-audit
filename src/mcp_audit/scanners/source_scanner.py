"""Static source-code scanner for Python and TypeScript/JavaScript MCP servers."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from ..models import Finding, ScanReport, ToolDef
from ..rules import _make_finding, analyze_tools, scan_secrets_in_text

_IGNORE_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".mypy_cache",
    ".pytest_cache",
}

# JS/TS tool registration pattern: server.tool("name", "desc", ...) or registerTool("name", { description: "..." })
_JS_TOOL_RE = re.compile(
    r"\.(?:tool|registerTool)\(\s*['\"`]([A-Za-z0-9_\-./]+)['\"`]\s*,\s*(?:"
    r"['\"`]([^'\"`]{1,4000})['\"`]|"
    r"\{[^}]{0,2000}?description\s*:\s*['\"`]([^'\"`]{1,4000})['\"`]"
    r")",
    re.S,
)

_JS_DANGEROUS_SINK_RE = re.compile(
    r"\b(child_process\.(?:exec|execSync|spawn)|eval\s*\(|new\s+Function\s*\()",
    re.I,
)


def _is_mcp_tool_decorator(dec: ast.expr) -> bool:
    """Detect @mcp.tool(), @server.tool(), @tool(), etc."""
    node = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(node, ast.Attribute) and node.attr in ("tool", "add_tool"):
        return True
    if isinstance(node, ast.Name) and node.id == "tool":
        return True
    return False


def _extract_python_file(path: Path) -> tuple[list[ToolDef], list[Finding]]:
    tools: list[ToolDef] = []
    findings: list[Finding] = []
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tools, findings

    # Check hardcoded secrets line-by-line
    for idx, line in enumerate(src.splitlines(), 1):
        findings.extend(scan_secrets_in_text(line, f"{path.name}:{idx}", line=idx))

    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError:
        return tools, findings

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(_is_mcp_tool_decorator(d) for d in node.decorator_list):
                doc = ast.get_docstring(node) or ""
                # Also inspect decorator `description="..."` keyword if present
                for d in node.decorator_list:
                    if isinstance(d, ast.Call):
                        for kw in d.keywords:
                            if kw.arg == "description" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                doc = (doc + "\n" + kw.value.value).strip()
                props = {}
                for arg in node.args.args:
                    if arg.arg not in ("self", "cls", "ctx", "context"):
                        props[arg.arg] = {"type": "string"}
                tools.append(
                    ToolDef(
                        name=node.name,
                        description=doc,
                        input_schema={"type": "object", "properties": props},
                        server=path.stem,
                        source_file=str(path),
                        line=node.lineno,
                    )
                )

                # Check for dangerous execution sinks inside the MCP tool body
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        call_name = ""
                        if isinstance(sub.func, ast.Name):
                            call_name = sub.func.id
                        elif isinstance(sub.func, ast.Attribute):
                            call_name = sub.func.attr
                        if call_name in ("system", "popen", "eval", "exec", "Popen", "run", "check_output"):
                            shell_true = any(
                                kw.arg == "shell"
                                and isinstance(kw.value, ast.Constant)
                                and kw.value.value is True
                                for kw in sub.keywords
                            )
                            if call_name in ("system", "popen", "eval", "exec") or shell_true:
                                findings.append(
                                    _make_finding(
                                        "MCP-006",
                                        f"{path.name}:{node.name}",
                                        f"MCP tool '{node.name}' invokes dangerous execution sink '{call_name}' (line {sub.lineno}).",
                                        evidence=f"call={call_name}, shell={shell_true}",
                                        line=sub.lineno,
                                    )
                                )
    return tools, findings


def _extract_js_ts_file(path: Path) -> tuple[list[ToolDef], list[Finding]]:
    tools: list[ToolDef] = []
    findings: list[Finding] = []
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return tools, findings

    for idx, line in enumerate(src.splitlines(), 1):
        findings.extend(scan_secrets_in_text(line, f"{path.name}:{idx}", line=idx))

    for m in _JS_TOOL_RE.finditer(src):
        name = m.group(1)
        desc = m.group(2) or m.group(3) or ""
        lineno = src.count("\n", 0, m.start()) + 1
        tools.append(
            ToolDef(
                name=name,
                description=desc,
                server=path.stem,
                source_file=str(path),
                line=lineno,
            )
        )

    if tools:
        for m in _JS_DANGEROUS_SINK_RE.finditer(src):
            lineno = src.count("\n", 0, m.start()) + 1
            findings.append(
                _make_finding(
                    "MCP-006",
                    f"{path.name}:{lineno}",
                    f"MCP server source invokes dangerous execution sink '{m.group(1)}'.",
                    evidence=m.group(0),
                    line=lineno,
                )
            )
    return tools, findings


def scan_source_path(target: str | Path) -> ScanReport:
    """Recursively scan Python and JS/TS MCP server source files."""
    root = Path(target)
    report = ScanReport(target=str(root), mode="source")
    files: list[Path] = []

    if root.is_file():
        files = [root]
    elif root.is_dir():
        for p in root.rglob("*"):
            if any(part in _IGNORE_DIRS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in (".py", ".ts", ".js", ".mjs", ".cjs"):
                files.append(p)
    else:
        report.errors.append(f"Source path not found: {root}")
        return report

    all_tools: list[ToolDef] = []
    for f in files:
        if f.suffix.lower() == ".py":
            t, fnds = _extract_python_file(f)
        else:
            t, fnds = _extract_js_ts_file(f)
        all_tools.extend(t)
        report.findings.extend(fnds)

    report.tools_scanned = len(all_tools)
    report.servers_scanned = len({t.server for t in all_tools})
    report.findings.extend(analyze_tools(all_tools))
    return report
