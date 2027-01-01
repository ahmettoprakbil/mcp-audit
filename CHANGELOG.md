# Changelog

All notable changes to `mcp-audit` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2027-01-01

### Added
- Native **OpenAI Codex (`~/.codex/config.toml`)** discovery and TOML config scanning (`scan-config --auto`).
- **MCP-013 (HIGH):** Base64-encoded payload smuggling detector & automatic decoded payload re-analysis.
- **MCP-014 (MEDIUM):** Missing `destructiveHint` and misleading `readOnlyHint=true` check on destructive tools.
- `.mcp-audit.json` policy/suppression support (`--policy`, `ignore_rules`, `ignore_targets`, `fail_on`).
- Official `.pre-commit-hooks.yaml` definitions for `mcp-audit-source` and `mcp-audit-config`.

### Changed
- Upgraded SARIF upload workflow to `github/codeql-action/upload-sarif@v4`.

## [0.1.0] - 2027-01-01

### Added
- Core zero-dependency Python 3.10+ package (`mcp-audit`) and CLI.
- 12 security detection rules (`MCP-001` – `MCP-012`) covering invisible Unicode Tag smuggling, tool poisoning, cross-tool shadowing, sensitive credential path exfiltration, covert sideloading parameters, unrestricted execution, Lethal Trifecta combinations, hardcoded config secrets, unpinned supply-chain packages, insecure HTTP/0.0.0.0 transport, bloated descriptions, and rug-pull mutations.
- 4 scan modes: `scan-config` (with `--auto` local discovery), `scan-schema`, `scan-source` (Python AST & JS/TS), and `scan-live` (stdio & Streamable HTTP JSON-RPC 2.0).
- Cryptographic SHA-256 lockfile engine (`snapshot` and `diff`) for MCP rug-pull detection.
- Terminal, JSON, Markdown, and SARIF 2.1.0 reporters.
- Reusable GitHub Action (`action.yml`) and CI/CD workflows (`.github/workflows/ci.yml`, `release.yml`).
