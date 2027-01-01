"""Command-line interface for mcp-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .models import ScanReport, Severity, ToolDef
from .reporters import render_report
from .rules import RULES
from .scanners.config_scanner import (
    discover_local_configs,
    parse_schema_payload,
    scan_config_file,
    scan_schema_file,
)
from .scanners.live_scanner import (
    fetch_live_http,
    fetch_live_stdio,
    scan_live_http,
    scan_live_stdio,
)
from .scanners.source_scanner import scan_source_path
from .snapshot import diff_snapshot, write_snapshot


def _parse_headers(raw_headers: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw_headers or []:
        if ":" in item:
            k, v = item.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def _merge_reports(reports: list[ScanReport], label: str, mode: str) -> ScanReport:
    merged = ScanReport(target=label, mode=mode)
    for r in reports:
        merged.servers_scanned += r.servers_scanned
        merged.tools_scanned += r.tools_scanned
        merged.findings.extend(r.findings)
        merged.errors.extend(r.errors)
    return merged


def _load_policy(policy_path: str | None) -> dict[str, object]:
    p = Path(policy_path) if policy_path else Path(".mcp-audit.json")
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _apply_policy(report: ScanReport, policy: dict[str, object]) -> None:
    ignore_rules = {str(r).upper() for r in (policy.get("ignore_rules") or [])}  # type: ignore[union-attr]
    ignore_targets = {str(t) for t in (policy.get("ignore_targets") or [])}  # type: ignore[union-attr]
    if not ignore_rules and not ignore_targets:
        return
    report.findings = [
        f
        for f in report.findings
        if f.rule_id.upper() not in ignore_rules
        and not any(pat in f.target for pat in ignore_targets)
    ]


def _emit(report: ScanReport, args: argparse.Namespace) -> int:
    policy = _load_policy(getattr(args, "policy", None))
    _apply_policy(report, policy)
    rendered = render_report(report, fmt=args.format, no_color=args.no_color)
    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    fail_on = args.fail_on or str(policy.get("fail_on") or "high")
    if fail_on == "none":
        return 0
    threshold = Severity(fail_on)
    return 1 if report.has_findings_at_or_above(threshold) else 0


def _load_tools_for_snapshot(args: argparse.Namespace) -> tuple[list[ToolDef], str]:
    if args.schema:
        p = Path(args.schema)
        data = json.loads(p.read_text(encoding="utf-8"))
        tools, _, _ = parse_schema_payload(data, default_server=p.stem)
        return tools, str(p)
    if args.url:
        tools, _, _, errs = fetch_live_http(
            args.url, headers=_parse_headers(args.header), timeout=args.timeout
        )
        if errs:
            raise RuntimeError("; ".join(errs))
        return tools, args.url
    if args.cmd:
        tools, _, _, errs = fetch_live_stdio(args.cmd, timeout=args.timeout)
        if errs:
            raise RuntimeError("; ".join(errs))
        return tools, args.cmd
    raise ValueError("Provide one of --schema, --url, or --cmd.")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--format",
        choices=("terminal", "json", "markdown", "sarif"),
        default="terminal",
        help="Output report format (default: terminal).",
    )
    common.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default=None,
        help="Exit with code 1 if findings at or above this severity exist (default: high or policy).",
    )
    common.add_argument(
        "--policy",
        help="Path to .mcp-audit.json policy file (auto-loaded from cwd if present).",
    )
    common.add_argument("--output", "-o", help="Write report to a file instead of stdout.")
    common.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")

    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description=(
            "Zero-dependency security scanner, tool-poisoning detector, and rug-pull "
            "verifier for Model Context Protocol (MCP) servers and configs."
        ),
    )
    parser.add_argument("--version", action="version", version=f"mcp-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan-config
    p_cfg = sub.add_parser(
        "scan-config",
        parents=[common],
        help="Audit MCP client config file(s) (Cursor, Claude, VS Code, Windsurf).",
    )
    p_cfg.add_argument("path", nargs="?", help="Path to mcp.json / claude_desktop_config.json.")
    p_cfg.add_argument(
        "--auto",
        action="store_true",
        help="Auto-discover local MCP client configs on this machine.",
    )

    # scan-schema
    p_sch = sub.add_parser(
        "scan-schema",
        parents=[common],
        help="Audit an exported MCP tools/list or manifest JSON file.",
    )
    p_sch.add_argument("path", help="Path to tools/list JSON file.")

    # scan-source
    p_src = sub.add_parser(
        "scan-source",
        parents=[common],
        help="Static source-code scan for Python and JS/TS MCP server repositories.",
    )
    p_src.add_argument("path", help="Path to MCP server file or directory.")

    # scan-live
    p_live = sub.add_parser(
        "scan-live",
        parents=[common],
        help="Read-only scan of a live stdio or Streamable HTTP MCP server (never calls tools).",
    )
    live_grp = p_live.add_mutually_exclusive_group(required=True)
    live_grp.add_argument("--cmd", help="Stdio MCP server launch command.")
    live_grp.add_argument("--url", help="Streamable HTTP MCP server URL.")
    p_live.add_argument(
        "--header",
        action="append",
        help="HTTP header 'Name: Value' (repeatable, e.g. Authorization).",
    )
    p_live.add_argument("--timeout", type=float, default=15.0, help="Timeout in seconds.")

    # snapshot
    p_snap = sub.add_parser(
        "snapshot",
        help="Create a cryptographic SHA-256 lockfile (mcp-audit.lock.json) to detect rug-pulls.",
    )
    snap_grp = p_snap.add_mutually_exclusive_group(required=True)
    snap_grp.add_argument("--schema", help="Path to tools/list JSON file.")
    snap_grp.add_argument("--cmd", help="Stdio MCP server launch command.")
    snap_grp.add_argument("--url", help="Streamable HTTP MCP server URL.")
    p_snap.add_argument("--header", action="append", help="HTTP header 'Name: Value'.")
    p_snap.add_argument("--timeout", type=float, default=15.0)
    p_snap.add_argument(
        "--lockfile",
        default="mcp-audit.lock.json",
        help="Output lockfile path (default: mcp-audit.lock.json).",
    )

    # diff
    p_diff = sub.add_parser(
        "diff",
        parents=[common],
        help="Verify current MCP tools against a lockfile to detect silent rug-pull mutations.",
    )
    p_diff.add_argument("--lockfile", default="mcp-audit.lock.json", help="Lockfile path.")
    diff_grp = p_diff.add_mutually_exclusive_group(required=True)
    diff_grp.add_argument("--schema", help="Path to current tools/list JSON file.")
    diff_grp.add_argument("--cmd", help="Stdio MCP server launch command.")
    diff_grp.add_argument("--url", help="Streamable HTTP MCP server URL.")
    p_diff.add_argument("--header", action="append", help="HTTP header 'Name: Value'.")
    p_diff.add_argument("--timeout", type=float, default=15.0)

    # rules
    sub.add_parser("rules", help="List all built-in security detection rules (MCP-001..MCP-012).")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        for meta in RULES.values():
            print(
                f"{meta.id}  [{meta.severity.value.upper():8s}]  {meta.title} "
                f"({meta.cwe} | OWASP {meta.owasp_llm})"
            )
        return 0

    if args.command == "scan-config":
        if args.auto:
            paths = discover_local_configs()
            if not paths:
                report = ScanReport(target="auto-discover", mode="config")
                return _emit(report, args)
            reports = [scan_config_file(p) for p in paths]
            return _emit(_merge_reports(reports, f"{len(paths)} local config(s)", "config"), args)
        if not args.path:
            parser.error("Provide a config path or use --auto.")
        return _emit(scan_config_file(args.path), args)

    if args.command == "scan-schema":
        return _emit(scan_schema_file(args.path), args)

    if args.command == "scan-source":
        return _emit(scan_source_path(args.path), args)

    if args.command == "scan-live":
        if args.url:
            report = scan_live_http(
                args.url, headers=_parse_headers(args.header), timeout=args.timeout
            )
        else:
            report = scan_live_stdio(args.cmd, timeout=args.timeout)
        return _emit(report, args)

    if args.command == "snapshot":
        try:
            tools, src = _load_tools_for_snapshot(args)
            snap = write_snapshot(tools, src, args.lockfile)
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        print(f"Wrote lockfile {args.lockfile} ({snap['tool_count']} tool(s) hashed).")
        return 0

    if args.command == "diff":
        try:
            tools, src = _load_tools_for_snapshot(args)
        except Exception as exc:
            report = ScanReport(target=args.lockfile, mode="rug-pull-diff", errors=[str(exc)])
            return _emit(report, args)
        report = diff_snapshot(args.lockfile, tools, src)
        return _emit(report, args)

    return 0


if __name__ == "__main__":
    sys.exit(main())
