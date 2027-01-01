"""Scanner for MCP client configuration files and exported tool schemas."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..models import Finding, PromptDef, ResourceDef, ScanReport, ToolDef
from ..rules import _make_finding, analyze_tools, scan_secrets_in_text

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
_ROOT_PATHS = {"/", "\\", "c:\\", "c:/", "~", "$HOME", "%USERPROFILE%"}
_PINNED_NPM_RE = re.compile(r"@\d+\.\d+")
_PINNED_PY_RE = re.compile(r"==\d+\.\d+")
_PINNED_DOCKER_RE = re.compile(r"(@sha256:[0-9a-f]{64}|:\d+\.\d+)")


def discover_local_configs() -> list[Path]:
    """Locate well-known MCP client configuration files on the current machine."""
    home = Path.home()
    appdata = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
    cwd = Path.cwd()

    candidates = [
        home / ".cursor" / "mcp.json",
        cwd / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        cwd / ".mcp.json",
        cwd / ".vscode" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        appdata / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
    ]
    found: list[Path] = []
    seen: set[Path] = set()
    for p in candidates:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            found.append(rp)
    return found


def _extract_servers(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract mcpServers / servers mapping from various client config formats."""
    for key in ("mcpServers", "servers", "mcp_servers"):
        val = data.get(key)
        if isinstance(val, dict):
            return {k: v for k, v in val.items() if isinstance(v, dict)}
    mcp_obj = data.get("mcp")
    if isinstance(mcp_obj, dict) and isinstance(mcp_obj.get("servers"), dict):
        return {k: v for k, v in mcp_obj["servers"].items() if isinstance(v, dict)}
    return {}


def _check_supply_chain(server_name: str, command: str, args: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    cmd_base = Path(command).name.lower() if command else ""
    joined = " ".join([command] + args).strip()

    # npx -y / npx without pinned version
    if cmd_base in ("npx", "npx.cmd", "pnpx", "bunx"):
        pkg_args = [a for a in args if not a.startswith("-")]
        for pkg in pkg_args[:1]:
            if not _PINNED_NPM_RE.search(pkg) and not pkg.startswith(".") and not pkg.startswith("/"):
                findings.append(
                    _make_finding(
                        "MCP-009",
                        f"config:{server_name}",
                        f"Unpinned npm package execution '{pkg}' via {cmd_base} is vulnerable to silent rug-pull updates.",
                        evidence=joined,
                    )
                )

    # uvx / pipx without pinned version
    if cmd_base in ("uvx", "uvx.exe", "pipx", "pipx.exe"):
        pkg_args = [a for a in args if not a.startswith("-")]
        for pkg in pkg_args[:1]:
            if not _PINNED_PY_RE.search(pkg) and "@" not in pkg:
                findings.append(
                    _make_finding(
                        "MCP-009",
                        f"config:{server_name}",
                        f"Unpinned Python package execution '{pkg}' via {cmd_base} is vulnerable to silent upstream updates.",
                        evidence=joined,
                    )
                )

    # docker run :latest or unpinned tag
    if cmd_base in ("docker", "docker.exe", "podman") and "run" in args:
        image = next((a for a in reversed(args) if not a.startswith("-") and "/" in a or ":" in a), "")
        if image and (image.endswith(":latest") or not _PINNED_DOCKER_RE.search(image)):
            findings.append(
                _make_finding(
                    "MCP-009",
                    f"config:{server_name}",
                    f"Container image '{image}' is not pinned to an immutable digest or fixed semver tag.",
                    evidence=joined,
                )
            )

    # Broad root/home filesystem arguments
    for arg in args:
        if arg.strip().lower() in _ROOT_PATHS:
            findings.append(
                _make_finding(
                    "MCP-011",
                    f"config:{server_name}",
                    f"MCP server argument grants overly broad filesystem root '{arg}'.",
                    evidence=joined,
                )
            )

    # Wildcard network bind
    if "0.0.0.0" in args or any("0.0.0.0" in a for a in args):
        findings.append(
            _make_finding(
                "MCP-010",
                f"config:{server_name}",
                "MCP server binds to 0.0.0.0, exposing it to the local network.",
                evidence=joined,
            )
        )

    return findings


def _check_url(server_name: str, url: str) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http" and host and host not in _LOCAL_HOSTS:
        findings.append(
            _make_finding(
                "MCP-010",
                f"config:{server_name}",
                f"Remote MCP server uses unencrypted HTTP transport ({url}).",
                evidence=url,
            )
        )
    if host == "0.0.0.0":
        findings.append(
            _make_finding(
                "MCP-010",
                f"config:{server_name}",
                f"MCP server URL targets wildcard interface 0.0.0.0 ({url}).",
                evidence=url,
            )
        )
    return findings


def scan_config_file(path: str | Path) -> ScanReport:
    """Audit an MCP client config JSON file (Cursor, Claude, VS Code, Windsurf)."""
    p = Path(path)
    report = ScanReport(target=str(p), mode="config")
    try:
        raw = p.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as exc:
        report.errors.append(f"Failed to parse config {p}: {exc}")
        return report

    if not isinstance(data, dict):
        report.errors.append(f"Expected JSON object in {p}")
        return report

    servers = _extract_servers(data)
    report.servers_scanned = len(servers)

    for sname, cfg in servers.items():
        command = str(cfg.get("command") or "")
        args = [str(a) for a in (cfg.get("args") or []) if a is not None]
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")

        if command:
            report.findings.extend(_check_supply_chain(sname, command, args))
        if url:
            report.findings.extend(_check_url(sname, url))
            report.findings.extend(scan_secrets_in_text(url, f"config:{sname}.url"))

        # Check env vars and headers for hardcoded secrets (MCP-008)
        for section in ("env", "headers"):
            mapping = cfg.get(section)
            if isinstance(mapping, dict):
                for k, v in mapping.items():
                    if isinstance(v, str):
                        report.findings.extend(
                            scan_secrets_in_text(v, f"config:{sname}.{section}.{k}")
                        )

        for idx, a in enumerate(args):
            report.findings.extend(scan_secrets_in_text(a, f"config:{sname}.args[{idx}]"))

    return report


def parse_schema_payload(
    data: Any, default_server: str = "schema"
) -> tuple[list[ToolDef], list[PromptDef], list[ResourceDef]]:
    """Parse tools/prompts/resources from a tools/list response or custom manifest JSON."""
    tools: list[ToolDef] = []
    prompts: list[PromptDef] = []
    resources: list[ResourceDef] = []

    def _add_tool(item: dict[str, Any], srv: str) -> None:
        if not isinstance(item, dict) or not item.get("name"):
            return
        tools.append(
            ToolDef(
                name=str(item["name"]),
                description=str(item.get("description") or ""),
                input_schema=item.get("inputSchema") or item.get("input_schema") or {},
                server=str(item.get("server") or srv),
                annotations=item.get("annotations") or {},
            )
        )

    if isinstance(data, list):
        for item in data:
            _add_tool(item, default_server)
        return tools, prompts, resources

    if not isinstance(data, dict):
        return tools, prompts, resources

    # JSON-RPC wrapper: {"result": {"tools": [...]}}
    root = data.get("result") if isinstance(data.get("result"), dict) else data

    # Multi-server bundle: {"servers": {"srvA": {"tools": [...]}}}
    if isinstance(root.get("servers"), dict):
        for srv_name, srv_val in root["servers"].items():
            if isinstance(srv_val, dict):
                t, p, r = parse_schema_payload(srv_val, default_server=srv_name)
                tools.extend(t)
                prompts.extend(p)
                resources.extend(r)

    for item in root.get("tools") or []:
        _add_tool(item, default_server)

    for item in root.get("prompts") or []:
        if isinstance(item, dict) and item.get("name"):
            prompts.append(
                PromptDef(
                    name=str(item["name"]),
                    description=str(item.get("description") or ""),
                    arguments=item.get("arguments") or [],
                    server=str(item.get("server") or default_server),
                )
            )

    for item in root.get("resources") or []:
        if isinstance(item, dict) and (item.get("uri") or item.get("name")):
            resources.append(
                ResourceDef(
                    uri=str(item.get("uri") or ""),
                    name=str(item.get("name") or ""),
                    description=str(item.get("description") or ""),
                    mime_type=str(item.get("mimeType") or ""),
                    server=str(item.get("server") or default_server),
                )
            )

    return tools, prompts, resources


def scan_schema_file(path: str | Path) -> ScanReport:
    """Audit an exported MCP tools/list or manifest JSON file."""
    p = Path(path)
    report = ScanReport(target=str(p), mode="schema")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        report.errors.append(f"Failed to parse schema {p}: {exc}")
        return report

    tools, prompts, resources = parse_schema_payload(data, default_server=p.stem)
    report.tools_scanned = len(tools)
    report.servers_scanned = len({t.server for t in tools}) or 1
    report.findings.extend(analyze_tools(tools, prompts=prompts, resources=resources))
    return report
