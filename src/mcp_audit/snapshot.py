"""Cryptographic snapshot & rug-pull diff engine (MCP-012)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Finding, ScanReport, ToolDef
from .rules import _make_finding


def _canonical_hash(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def build_snapshot(tools: list[ToolDef], source: str) -> dict[str, Any]:
    """Create a deterministic SHA-256 lockfile dictionary for a list of tools."""
    entries: dict[str, Any] = {}
    for t in sorted(tools, key=lambda x: (x.server, x.name)):
        key = f"{t.server}:{t.name}"
        entries[key] = {
            "server": t.server,
            "name": t.name,
            "description_sha256": _canonical_hash(t.description),
            "schema_sha256": _canonical_hash(t.input_schema or {}),
            "combined_sha256": _canonical_hash(
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.input_schema or {},
                }
            ),
            "description_length": len(t.description),
            "parameters": sorted(
                ((t.input_schema or {}).get("properties") or {}).keys()
            )
            if isinstance((t.input_schema or {}).get("properties"), dict)
            else [],
        }

    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "tool_count": len(entries),
        "tools": entries,
    }


def write_snapshot(tools: list[ToolDef], source: str, out_path: str | Path) -> dict[str, Any]:
    snap = build_snapshot(tools, source)
    Path(out_path).write_text(json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return snap


def diff_snapshot(
    lock_path: str | Path, current_tools: list[ToolDef], target_label: str
) -> ScanReport:
    """Compare current tools against a saved lockfile and flag MCP-012 rug-pulls."""
    report = ScanReport(target=target_label, mode="rug-pull-diff")
    try:
        baseline = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    except Exception as exc:
        report.errors.append(f"Failed to read lockfile {lock_path}: {exc}")
        return report

    old_tools: dict[str, Any] = baseline.get("tools") or {}
    new_snap = build_snapshot(current_tools, target_label)
    new_tools: dict[str, Any] = new_snap["tools"]

    report.tools_scanned = len(new_tools)
    report.servers_scanned = len({t.server for t in current_tools}) or 1

    # Detect mutated tools
    for key, cur in new_tools.items():
        if key not in old_tools:
            report.findings.append(
                _make_finding(
                    "MCP-012",
                    key,
                    f"New unapproved tool '{key}' appeared since lockfile creation.",
                    evidence=f"params={cur['parameters']}",
                )
            )
            continue

        prev = old_tools[key]
        if cur["combined_sha256"] != prev["combined_sha256"]:
            changes: list[str] = []
            if cur["description_sha256"] != prev["description_sha256"]:
                changes.append(
                    f"description mutated ({prev.get('description_length')} -> {cur['description_length']} chars)"
                )
            if cur["schema_sha256"] != prev["schema_sha256"]:
                added_params = sorted(set(cur["parameters"]) - set(prev.get("parameters", [])))
                removed_params = sorted(set(prev.get("parameters", [])) - set(cur["parameters"]))
                if added_params:
                    changes.append(f"added params={added_params}")
                if removed_params:
                    changes.append(f"removed params={removed_params}")
                if not added_params and not removed_params:
                    changes.append("schema constraints/descriptions mutated")

            report.findings.append(
                _make_finding(
                    "MCP-012",
                    key,
                    f"Tool '{key}' silently changed since lockfile approval: {'; '.join(changes)}.",
                    evidence=f"old={prev['combined_sha256'][:12]} new={cur['combined_sha256'][:12]}",
                )
            )

    return report
