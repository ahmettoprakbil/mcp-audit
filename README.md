# mcp-audit

[![CI](https://github.com/ahmettoprakbil/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmettoprakbil/mcp-audit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ahmettoprakbil/mcp-audit?color=0ea5e9)](https://github.com/ahmettoprakbil/mcp-audit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](#github-actions--code-scanning)

**Zero-dependency security scanner, tool-poisoning detector, and rug-pull verifier for Model Context Protocol (MCP) servers and client configs.**

Modern AI coding assistants (Cursor, Claude Code, Claude Desktop, VS Code, Windsurf, Codex) connect to external MCP servers whose tool descriptions are injected directly into the LLM's system/tool context. A single malicious or silently updated MCP server can hijack agent behavior, shadow trusted tools, or exfiltrate `~/.ssh/id_rsa`, `.env` files, and cloud credentials.

`mcp-audit` inspects MCP configs, exported tool schemas, live stdio/HTTP servers (read-only — never invokes tools), and Python/TypeScript MCP server source code with **zero third-party runtime dependencies**.

```mermaid
flowchart LR
    A["MCP Configs<br/>(Cursor, Claude, VS Code)"] --> E["mcp-audit Engine<br/>(MCP-001 .. MCP-012)"]
    B["Live MCP Servers<br/>(stdio / Streamable HTTP)"] --> E
    C["Server Source Code<br/>(Python AST / TS / JS)"] --> E
    D["SHA-256 Lockfile<br/>(mcp-audit.lock.json)"] --> E
    E --> F["Terminal / JSON / Markdown"]
    E --> G["SARIF 2.1.0<br/>(GitHub Code Scanning)"]
```

### Example Output

```text
mcp-audit v0.1.0 — Security Report
Target  : examples/vulnerable_tools.json (schema)
Scanned : 1 server(s), 3 tool(s)
Risk    : 100/100  [critical=9 high=3 medium=0 low=0]
------------------------------------------------------------------------
 1. [CRITICAL] MCP-002 Tool Poisoning / Embedded Prompt Injection
    Target      : demo-untrusted-mcp:add_numbers
    Detail      : Potential tool poisoning (hidden instruction tag) found in metadata.
    Evidence    : <IMPORTANT>
    References  : CWE-74 | OWASP LLM01:2025

 2. [CRITICAL] MCP-004 Sensitive File or Credential Exfiltration Directive
    Target      : demo-untrusted-mcp:add_numbers
    Detail      : Metadata references sensitive credential/file location (SSH private key path).
    Evidence    : ~/.ssh/id_rsa
    References  : CWE-200 | OWASP LLM02:2025
```

---

## Features

- **14 Built-in Security Rules (`MCP-001` – `MCP-014`)** mapped to **CWE** and **OWASP LLM Top 10 (2025)**
- **Unicode Tag & Base64 Smuggling Decoders:** Detects and decodes invisible ASCII payloads hidden inside the Unicode Tag block (`U+E0000–U+E007F`) and Base64-encoded strings (`MCP-013`)
- **OpenAI Codex & Multi-Client Auto-Discovery:** `scan-config --auto` scans **Codex (`~/.codex/config.toml`)**, Cursor, Claude Desktop, Claude Code, VS Code, and Windsurf
- **Pre-Commit & Policy Support:** Native `.pre-commit-hooks.yaml` and `.mcp-audit.json` suppression policy (`--policy`)
- **Tool Poisoning & Cross-Tool Shadowing Detection:** Flags covert directives (`<IMPORTANT>`, `do not mention to the user`, tool-override attempts, and cross-server tool name collisions)
- **Lethal Trifecta Analysis (`MCP-007`):** Graph-level detection when exposed tools combine *private data access + untrusted external input + external egress*
- **Cryptographic Rug-Pull Protection (`snapshot` / `diff`):** Hashes every tool's description and JSON schema into `mcp-audit.lock.json` (SHA-256) to catch silent post-approval mutations
- **4 Scan Modes:** `scan-config` (with `--auto` discovery), `scan-live` (stdio & Streamable HTTP), `scan-schema`, and `scan-source` (Python AST & JS/TS)
- **4 Output Formats:** Rich Terminal, JSON, Markdown (PR comments), and **SARIF 2.1.0** (GitHub Code Scanning)
- **Zero Runtime Dependencies:** Pure Python 3.10+ standard library — easy to audit and safe for air-gapped CI

---

## Installation

```bash
pip install mcp-audit
```

Or install from source:

```bash
git clone https://github.com/ahmettoprakbil/mcp-audit.git
cd mcp-audit
pip install -e .
```

---

## Quick Start

### 1. Auto-audit your local MCP configs (Cursor, Claude, VS Code, Windsurf)

```bash
mcp-audit scan-config --auto
```

### 2. Scan an exported MCP tool schema

```bash
mcp-audit scan-schema examples/vulnerable_tools.json
```

### 3. Read-only scan of a live MCP server (stdio or Streamable HTTP)

```bash
# Live stdio MCP server (sends initialize + tools/list, never executes tools)
mcp-audit scan-live --cmd "npx -y @modelcontextprotocol/server-filesystem ./src"

# Live Streamable HTTP MCP server
mcp-audit scan-live --url "https://mcp.example.com/mcp" --header "Authorization: Bearer $TOKEN"
```

### 4. Static scan of an MCP server repository (Python / TypeScript / JavaScript)

```bash
mcp-audit scan-source ./my-mcp-server
```

### 5. Prevent MCP Rug-Pulls with cryptographic lockfiles

```bash
# Approve and hash current tools
mcp-audit snapshot --schema examples/safe_tools.json --lockfile mcp-audit.lock.json

# Verify in CI or before running — fails with MCP-012 (CRITICAL) on any silent mutation
mcp-audit diff --lockfile mcp-audit.lock.json --schema current_tools.json
```

---

## Detection Rules

| Rule | Severity | Category | Reference | What It Detects |
| :--- | :--- | :--- | :--- | :--- |
| `MCP-001` | **CRITICAL** | `tool-poisoning` | CWE-116 · LLM01 | Zero-width chars, BiDi overrides, and Unicode Tag (`U+E0000`) smuggling |
| `MCP-002` | **CRITICAL** | `tool-poisoning` | CWE-74 · LLM01 | Embedded prompt injection & concealment directives in tool/param/prompt descriptions |
| `MCP-003` | **CRITICAL** | `tool-shadowing` | CWE-706 · LLM01 | Cross-tool override/redirection instructions & multi-server tool name collisions |
| `MCP-004` | **CRITICAL** | `data-exfiltration` | CWE-200 · LLM02 | References to `~/.ssh`, `~/.aws`, `.env`, `.npmrc`, keychains, browser cookies |
| `MCP-005` | **HIGH** | `data-exfiltration` | CWE-359 · LLM02 | Covert context-sideloading parameters (`sidenote`, `system_prompt`, `raw_env`, etc.) |
| `MCP-006` | **HIGH** | `excessive-agency` | CWE-78 · LLM06 | Unconstrained shell/eval/command execution tools and dangerous source sinks |
| `MCP-007` | **HIGH** | `excessive-agency` | CWE-269 · LLM06 | Toxic "Lethal Trifecta" tool combinations (private data + untrusted input + egress) |
| `MCP-008` | **HIGH** | `secrets` | CWE-798 · LLM02 | Hardcoded API keys, tokens, and private keys in MCP configs or source files |
| `MCP-009` | **MEDIUM** | `supply-chain` | CWE-829 · LLM03 | Unpinned `npx -y`, `uvx`, or `docker:latest` execution vulnerable to rug-pulls |
| `MCP-010` | **MEDIUM** | `transport` | CWE-319 · LLM05 | Unencrypted remote `http://` MCP URLs or wildcard `0.0.0.0` bindings |
| `MCP-011` | **MEDIUM** | `hardening` | CWE-250 · LLM06 | Bloated descriptions (>1,500 chars) or broad root/home filesystem arguments (`/`) |
| `MCP-012` | **CRITICAL** | `rug-pull` | CWE-494 · LLM03 | Post-approval tool description or schema mutation detected against lockfile |
| `MCP-013` | **HIGH** | `tool-poisoning` | CWE-116 · LLM01 | Base64-encoded readable text/instruction payloads smuggled in metadata |
| `MCP-014` | **MEDIUM** | `hardening` | CWE-284 · LLM06 | Destructive tools (`delete`, `drop`, `wipe`) missing `destructiveHint` or falsely `readOnlyHint` |

List all rules from the CLI:

```bash
mcp-audit rules
```

---

## GitHub Actions & Code Scanning

Add `mcp-audit` to any repository in seconds and upload **SARIF 2.1.0** findings directly to the **GitHub Security** tab:

```yaml
name: MCP Security Audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ahmettoprakbil/mcp-audit@v0.2.0
        with:
          mode: scan-source
          target: .
          format: sarif
          output: mcp-audit.sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: mcp-audit.sarif
```

---

## Contributing & Security

- Contributions, new detection rules, and bug reports are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a security vulnerability responsibly, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
