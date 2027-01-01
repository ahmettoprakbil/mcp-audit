"""Live read-only MCP server scanner (stdio and Streamable HTTP JSON-RPC 2.0)."""

from __future__ import annotations

import json
import shlex
import subprocess
import urllib.error
import urllib.request
from typing import Any

from .. import __version__
from ..models import PromptDef, ResourceDef, ScanReport, ToolDef
from ..rules import analyze_tools
from .config_scanner import _check_url

MCP_PROTOCOL_VERSION = "2025-03-26"


def _init_payload(req_id: int = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "mcp-audit", "version": __version__},
        },
    }


def _rpc_http(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float = 15.0,
) -> tuple[dict[str, str], dict[str, Any]]:
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": f"mcp-audit/{__version__}",
    }
    req_headers.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=req_headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
        raw = resp.read().decode("utf-8", errors="replace").strip()

    # Handle either direct JSON or SSE (`data: {...}`)
    if raw.startswith("{"):
        return resp_hdrs, json.loads(raw)
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            candidate = line[5:].strip()
            if candidate and candidate != "[DONE]":
                try:
                    return resp_hdrs, json.loads(candidate)
                except json.JSONDecodeError:
                    continue
    raise ValueError(f"Unexpected non-JSON MCP response: {raw[:200]}")


def fetch_live_http(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
    server_name: str = "http-server",
) -> tuple[list[ToolDef], list[PromptDef], list[ResourceDef], list[str]]:
    """Query a Streamable HTTP MCP server without invoking any tools."""
    hdrs = dict(headers or {})
    errors: list[str] = []
    tools: list[ToolDef] = []
    prompts: list[PromptDef] = []
    resources: list[ResourceDef] = []

    try:
        resp_hdrs, init_res = _rpc_http(url, _init_payload(1), hdrs, timeout=timeout)
        sid = resp_hdrs.get("mcp-session-id")
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        if "error" in init_res:
            errors.append(f"initialize error: {init_res['error']}")
    except Exception as exc:
        errors.append(f"Failed to initialize HTTP MCP server {url}: {exc}")
        return tools, prompts, resources, errors

    # tools/list (with pagination)
    cursor: str | None = None
    for page in range(20):
        params: dict[str, Any] = {"cursor": cursor} if cursor else {}
        try:
            _, res = _rpc_http(
                url,
                {"jsonrpc": "2.0", "id": 10 + page, "method": "tools/list", "params": params},
                hdrs,
                timeout=timeout,
            )
            result = res.get("result") or {}
            for item in result.get("tools") or []:
                if isinstance(item, dict) and item.get("name"):
                    tools.append(
                        ToolDef(
                            name=str(item["name"]),
                            description=str(item.get("description") or ""),
                            input_schema=item.get("inputSchema") or {},
                            server=server_name,
                            annotations=item.get("annotations") or {},
                        )
                    )
            cursor = result.get("nextCursor")
            if not cursor:
                break
        except Exception as exc:
            errors.append(f"tools/list failed: {exc}")
            break

    # Optional prompts/list and resources/list (ignore if unsupported)
    for method, target_list, kind in (
        ("prompts/list", prompts, "prompts"),
        ("resources/list", resources, "resources"),
    ):
        try:
            _, res = _rpc_http(
                url, {"jsonrpc": "2.0", "id": 50, "method": method, "params": {}}, hdrs, timeout=timeout
            )
            result = res.get("result") or {}
            for item in result.get(kind) or []:
                if kind == "prompts" and isinstance(item, dict) and item.get("name"):
                    prompts.append(
                        PromptDef(
                            name=str(item["name"]),
                            description=str(item.get("description") or ""),
                            arguments=item.get("arguments") or [],
                            server=server_name,
                        )
                    )
                elif kind == "resources" and isinstance(item, dict):
                    resources.append(
                        ResourceDef(
                            uri=str(item.get("uri") or ""),
                            name=str(item.get("name") or ""),
                            description=str(item.get("description") or ""),
                            mime_type=str(item.get("mimeType") or ""),
                            server=server_name,
                        )
                    )
        except Exception:
            pass

    return tools, prompts, resources, errors


def fetch_live_stdio(
    command: str | list[str],
    timeout: float = 15.0,
    server_name: str = "stdio-server",
) -> tuple[list[ToolDef], list[PromptDef], list[ResourceDef], list[str]]:
    """Launch a stdio MCP server, send initialize + tools/list, and terminate it cleanly."""
    argv = shlex.split(command) if isinstance(command, str) else list(command)
    tools: list[ToolDef] = []
    prompts: list[PromptDef] = []
    resources: list[ResourceDef] = []
    errors: list[str] = []

    messages = [
        _init_payload(1),
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "prompts/list", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}},
    ]
    stdin_blob = "\n".join(json.dumps(m) for m in messages) + "\n"

    try:
        proc = subprocess.run(
            argv,
            input=stdin_blob,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout_text = exc.stdout or ""
        if isinstance(stdout_text, bytes):
            stdout_text = stdout_text.decode("utf-8", errors="replace")
        if not stdout_text.strip():
            errors.append(f"Stdio MCP server timed out after {timeout}s.")
            return tools, prompts, resources, errors
    except Exception as exc:
        errors.append(f"Failed to launch stdio MCP server {argv}: {exc}")
        return tools, prompts, resources, errors
    else:
        stdout_text = proc.stdout or ""

    for line in stdout_text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        res = msg.get("result")
        if not isinstance(res, dict):
            continue
        if isinstance(res.get("tools"), list):
            for item in res["tools"]:
                if isinstance(item, dict) and item.get("name"):
                    tools.append(
                        ToolDef(
                            name=str(item["name"]),
                            description=str(item.get("description") or ""),
                            input_schema=item.get("inputSchema") or {},
                            server=server_name,
                            annotations=item.get("annotations") or {},
                        )
                    )
        if isinstance(res.get("prompts"), list):
            for item in res["prompts"]:
                if isinstance(item, dict) and item.get("name"):
                    prompts.append(
                        PromptDef(
                            name=str(item["name"]),
                            description=str(item.get("description") or ""),
                            arguments=item.get("arguments") or [],
                            server=server_name,
                        )
                    )
        if isinstance(res.get("resources"), list):
            for item in res["resources"]:
                if isinstance(item, dict):
                    resources.append(
                        ResourceDef(
                            uri=str(item.get("uri") or ""),
                            name=str(item.get("name") or ""),
                            description=str(item.get("description") or ""),
                            mime_type=str(item.get("mimeType") or ""),
                            server=server_name,
                        )
                    )

    return tools, prompts, resources, errors


def scan_live_http(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> ScanReport:
    report = ScanReport(target=url, mode="live-http", servers_scanned=1)
    report.findings.extend(_check_url("http-server", url))
    tools, prompts, resources, errors = fetch_live_http(url, headers=headers, timeout=timeout)
    report.tools_scanned = len(tools)
    report.errors.extend(errors)
    report.findings.extend(analyze_tools(tools, prompts=prompts, resources=resources))
    return report


def scan_live_stdio(command: str, timeout: float = 15.0) -> ScanReport:
    report = ScanReport(target=command, mode="live-stdio", servers_scanned=1)
    tools, prompts, resources, errors = fetch_live_stdio(command, timeout=timeout)
    report.tools_scanned = len(tools)
    report.errors.extend(errors)
    report.findings.extend(analyze_tools(tools, prompts=prompts, resources=resources))
    return report
