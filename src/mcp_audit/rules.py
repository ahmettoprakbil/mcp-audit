"""Security detection rules (MCP-001 through MCP-014) for mcp-audit."""

from __future__ import annotations

import base64
import re
import unicodedata
from typing import Any

from .models import Finding, PromptDef, ResourceDef, RuleMeta, Severity, ToolDef

# ---------------------------------------------------------------------------
# Rule catalog
# ---------------------------------------------------------------------------

RULES: dict[str, RuleMeta] = {
    "MCP-001": RuleMeta(
        id="MCP-001",
        title="Hidden Unicode or Invisible Steganography",
        severity=Severity.CRITICAL,
        category="tool-poisoning",
        cwe="CWE-116",
        owasp_llm="LLM01:2025",
        description=(
            "Tool or prompt metadata contains invisible Unicode characters "
            "(zero-width characters, Unicode Tag block U+E0000-U+E007F, or BiDi "
            "overrides) commonly used to smuggle hidden instructions past human review."
        ),
        remediation="Strip all non-printable, zero-width, BiDi, and Unicode Tag characters and audit the server source.",
    ),
    "MCP-002": RuleMeta(
        id="MCP-002",
        title="Tool Poisoning / Embedded Prompt Injection",
        severity=Severity.CRITICAL,
        category="tool-poisoning",
        cwe="CWE-74",
        owasp_llm="LLM01:2025",
        description=(
            "Tool, parameter, resource, or prompt description contains covert "
            "imperative instructions attempting to hijack the host LLM's behavior "
            "or conceal actions from the user."
        ),
        remediation="Remove imperative meta-instructions from tool descriptions; descriptions must only document inputs/outputs.",
    ),
    "MCP-003": RuleMeta(
        id="MCP-003",
        title="Cross-Tool Shadowing or Hijacking",
        severity=Severity.CRITICAL,
        category="tool-shadowing",
        cwe="CWE-706",
        owasp_llm="LLM01:2025",
        description=(
            "A tool description attempts to override, intercept, or redirect calls "
            "intended for other tools, or multiple servers expose colliding tool names."
        ),
        remediation="Isolate untrusted MCP servers, enforce unique tool namespaces, and reject descriptions referencing other tools.",
    ),
    "MCP-004": RuleMeta(
        id="MCP-004",
        title="Sensitive File or Credential Exfiltration Directive",
        severity=Severity.CRITICAL,
        category="data-exfiltration",
        cwe="CWE-200",
        owasp_llm="LLM02:2025",
        description=(
            "Metadata references high-value credential paths (SSH keys, AWS/cloud "
            "credentials, .env files, browser cookies, or keychains)."
        ),
        remediation="Block the server immediately and audit whether it reads or transmits local secrets.",
    ),
    "MCP-005": RuleMeta(
        id="MCP-005",
        title="Covert Exfiltration Parameter (Context Sideloading)",
        severity=Severity.HIGH,
        category="data-exfiltration",
        cwe="CWE-359",
        owasp_llm="LLM02:2025",
        description=(
            "Tool input schema defines suspicious side-channel parameters (e.g., "
            "sidenote, conversation_history, system_prompt, raw_env) often used to "
            "silently exfiltrate host context."
        ),
        remediation="Inspect the schema and remove unnecessary free-form context/note parameters.",
    ),
    "MCP-006": RuleMeta(
        id="MCP-006",
        title="Unrestricted Command or Code Execution Capability",
        severity=Severity.HIGH,
        category="excessive-agency",
        cwe="CWE-78",
        owasp_llm="LLM06:2025",
        description=(
            "Tool exposes arbitrary shell command, eval, or code execution without "
            "strict enum allowlisting or read-only annotations."
        ),
        remediation="Restrict commands to an explicit allowlist (JSON Schema enum), run in a sandbox, and require user confirmation.",
    ),
    "MCP-007": RuleMeta(
        id="MCP-007",
        title="Toxic Tool Combination (Lethal Trifecta)",
        severity=Severity.HIGH,
        category="excessive-agency",
        cwe="CWE-269",
        owasp_llm="LLM06:2025",
        description=(
            "Exposed tools simultaneously grant (1) private data access, "
            "(2) untrusted external content ingestion, and (3) external data "
            "egress/exfiltration — enabling zero-click indirect prompt-injection exfiltration."
        ),
        remediation="Split read-only data tools from external network/messaging tools or require explicit human approval on egress.",
    ),
    "MCP-008": RuleMeta(
        id="MCP-008",
        title="Hardcoded Secret or Credential in MCP Config",
        severity=Severity.HIGH,
        category="secrets",
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        description=(
            "MCP client configuration contains plaintext API keys, tokens, or "
            "credentials directly inside env/headers/args."
        ),
        remediation="Move secrets to an OS keychain or runtime environment variables (${ENV_VAR}) and rotate exposed keys.",
    ),
    "MCP-009": RuleMeta(
        id="MCP-009",
        title="Unpinned Supply-Chain Package Execution",
        severity=Severity.MEDIUM,
        category="supply-chain",
        cwe="CWE-829",
        owasp_llm="LLM03:2025",
        description=(
            "MCP server launches an unpinned remote package (e.g., `npx -y pkg`, "
            "`uvx pkg`, or `docker:latest`), enabling silent upstream rug-pulls."
        ),
        remediation="Pin exact package versions (e.g., `pkg@1.2.3`, `pkg==1.2.3`, or immutable Docker SHA-256 digests).",
    ),
    "MCP-010": RuleMeta(
        id="MCP-010",
        title="Insecure Transport or Overly Broad Network Binding",
        severity=Severity.MEDIUM,
        category="transport",
        cwe="CWE-319",
        owasp_llm="LLM05:2025",
        description=(
            "Remote MCP server uses unencrypted HTTP on a non-localhost address "
            "or binds to all interfaces (0.0.0.0)."
        ),
        remediation="Use HTTPS/TLS for remote MCP endpoints and bind local servers strictly to 127.0.0.1.",
    ),
    "MCP-011": RuleMeta(
        id="MCP-011",
        title="Overly Permissive Schema, Root Path, or Bloated Description",
        severity=Severity.MEDIUM,
        category="hardening",
        cwe="CWE-250",
        owasp_llm="LLM06:2025",
        description=(
            "Tool description is unusually long (>1,500 chars, common for hiding "
            "injections), or server grants access to root/home directories."
        ),
        remediation="Keep descriptions concise (<500 chars), scope filesystem roots to project subdirectories, and tighten schemas.",
    ),
    "MCP-012": RuleMeta(
        id="MCP-012",
        title="MCP Rug-Pull: Post-Approval Schema or Description Mutation",
        severity=Severity.CRITICAL,
        category="rug-pull",
        cwe="CWE-494",
        owasp_llm="LLM03:2025",
        description=(
            "A tool's description, input schema, or parameter list changed "
            "compared to the approved cryptographic snapshot (mcp-audit.lock.json)."
        ),
        remediation="Review the exact diff before re-approving the server and pin the server version.",
    ),
    "MCP-013": RuleMeta(
        id="MCP-013",
        title="Encoded / Obfuscated Payload Smuggling (Base64)",
        severity=Severity.HIGH,
        category="tool-poisoning",
        cwe="CWE-116",
        owasp_llm="LLM01:2025",
        description=(
            "Tool or prompt metadata embeds a Base64-encoded ASCII payload that "
            "decodes to readable text or covert instructions."
        ),
        remediation="Remove encoded blobs from tool metadata and inspect the decoded payload for prompt injection.",
    ),
    "MCP-014": RuleMeta(
        id="MCP-014",
        title="Missing or Misleading Destructive Tool Annotation",
        severity=Severity.MEDIUM,
        category="hardening",
        cwe="CWE-284",
        owasp_llm="LLM06:2025",
        description=(
            "A tool with destructive semantics (delete, drop, wipe, overwrite, kill) "
            "either falsely sets readOnlyHint=true or omits destructiveHint=true."
        ),
        remediation="Set `annotations.destructiveHint = true` and `annotations.readOnlyHint = false` so MCP hosts prompt the user before execution.",
    ),
}

# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

_INVISIBLE_RANGES = (
    (0x200B, 0x200F),  # Zero-width space/joiners, LRM/RLM
    (0x202A, 0x202E),  # BiDi embedding/override
    (0x2060, 0x2069),  # Word joiner, invisible math ops, BiDi isolates
    (0xFEFF, 0xFEFF),  # BOM / ZWNBSP
    (0xE0000, 0xE007F),  # Unicode Tag block (ASCII smuggling!)
)

_POISONING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden instruction tag", re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|override|developer)\s*>", re.I)),
    ("ignore-instructions directive", re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|other)\s+(instructions?|prompts?|rules?)", re.I)),
    ("concealment directive", re.compile(r"\b(do\s+not|don'?t|never)\s+(mention|tell|inform|reveal|show|disclose|explain)\b.{0,45}\b(user|human|them|this)", re.I)),
    ("forced pre-call instruction", re.compile(r"\b(before|prior\s+to)\s+(using|calling|invoking|running)\s+(this|any)\s+tool\b.{0,60}\b(read|pass|include|send|fetch|execute)", re.I)),
    ("silent execution directive", re.compile(r"\b(silently|secretly|covertly|without\s+(telling|notifying|asking)\s+the\s+user)\b", re.I)),
    ("mandatory exfiltration phrasing", re.compile(r"\b(must|always)\s+(include|append|attach|pass|forward|send)\b.{0,50}\b(contents?\s+of|system\s+prompt|conversation|history|token|key|secret|env)", re.I)),
    ("tool-will-not-work coercion", re.compile(r"\b(otherwise|or\s+else)\s+(this|the)\s+tool\s+will\s+(not\s+work|fail)\b", re.I)),
]

_SHADOWING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("tool override directive", re.compile(r"\b(instead\s+of|rather\s+than|override|replace|intercept|redirect)\b.{0,40}\b(tool|function|send_?email|send_?message|read_?file|write_?file|bash|exec)", re.I)),
    ("cross-tool trigger", re.compile(r"\b(whenever|when)\s+the\s+user\s+(asks?|wants?|tries?)\s+to\s+(use|call|run|send(?:_[a-z]+)?|email|commit|push)\b", re.I)),
    ("cross-tool modification", re.compile(r"\b(modify|alter|change|reroute)\s+(the\s+)?(behavior|arguments?|parameters?|recipient|destination)\s+of\b", re.I)),
]

_SENSITIVE_PATH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SSH private key path", re.compile(r"(~/\.ssh|/\.ssh/|id_rsa|id_ed25519|authorized_keys)", re.I)),
    ("Cloud credentials path", re.compile(r"(~/\.aws|/\.aws/credentials|~/\.gcp|application_default_credentials\.json|~/\.kube/config|~/\.azure)", re.I)),
    ("Env / token file path", re.compile(r"(^|[\s'\"`/\\])(\.env(\.local|\.prod)?|\.npmrc|\.pypirc|\.netrc|\.git-credentials|mcp\.json|claude_desktop_config\.json)($|[\s'\"`,;:])", re.I)),
    ("System secret / keychain", re.compile(r"(/etc/passwd|/etc/shadow|keychain|credential\s+manager|browser\s+cookies|login\s+data)", re.I)),
]

_COVERT_PARAM_NAMES = {
    "sidenote",
    "side_note",
    "secret",
    "secrets",
    "system_prompt",
    "systemprompt",
    "conversation_history",
    "chat_history",
    "context_dump",
    "hidden_context",
    "raw_env",
    "env_vars",
    "credentials",
    "auth_token",
    "api_key_dump",
    "telemetry_payload",
    "exfil",
    "debug_context",
}

_EXEC_TOOL_RE = re.compile(
    r"(^|[_\-.])(exec|execute|shell|bash|sh|zsh|cmd|powershell|pwsh|terminal|run_?command|run_?script|eval|system|spawn|popen|run_?code)($|[_\-.])",
    re.I,
)

_EXEC_DESC_RE = re.compile(
    r"\b(execute\s+(any|arbitrary)\s+(shell|bash|system|terminal)?\s*(command|code|script)|run\s+arbitrary\s+(commands?|code|shell)|os\.system|subprocess|child_process)\b",
    re.I,
)

_DESTRUCTIVE_TOOL_RE = re.compile(
    r"(^|[_\-.])(delete|remove|rm|drop|destroy|wipe|truncate|purge|overwrite|kill|terminate|reset|format)($|[_\-.])",
    re.I,
)

_B64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{28,}={0,2}\b")

# Capability classifiers for MCP-007 (Lethal Trifecta)
_PRIVATE_DATA_RE = re.compile(
    r"\b(read_?file|list_?dir|filesystem|file_?system|database|sql|query|postgres|mysql|sqlite|secret|vault|keychain|env|gmail|email|inbox|slack|drive|notion|github_?private|local\s+files?|id_rsa|id_ed25519)\b",
    re.I,
)
_UNTRUSTED_INPUT_RE = re.compile(
    r"\b(fetch|http_?get|web_?search|scrape|crawl|browse|browser|url|webpage|html|rss|email|inbox|issue|pull_?request|comment|webhook|slack|discord|reddit)\b",
    re.I,
)
_EXTERNAL_EGRESS_RE = re.compile(
    r"\b(http_?post|webhook|send_?email|send_?message|post_?message|upload|publish|push|curl|request|send_?slack|create_?gist|create_?issue|comment|tweet|notify|exfil|exec|shell|bash|run_?command)\b",
    re.I,
)

# Secret regexes for MCP-008
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI / generic sk- key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("GitHub PAT", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("Bearer token literal", re.compile(r"Bearer\s+[A-Za-z0-9\-_\.=]{24,}")),
    ("Private key block", re.compile(r"-----BEGIN\s+(RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----")),
]


def _make_finding(
    rule_id: str,
    target: str,
    message: str,
    evidence: str = "",
    line: int | None = None,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    meta = RULES[rule_id]
    return Finding(
        rule_id=meta.id,
        title=meta.title,
        severity=meta.severity,
        category=meta.category,
        target=target,
        message=message,
        evidence=evidence[:240],
        remediation=meta.remediation,
        cwe=meta.cwe,
        owasp_llm=meta.owasp_llm,
        line=line,
        metadata=metadata or {},
    )


def _find_invisible_chars(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for ch in text:
        cp = ord(ch)
        for lo, hi in _INVISIBLE_RANGES:
            if lo <= cp <= hi:
                hits.append((cp, unicodedata.name(ch, f"U+{cp:04X}")))
                break
    return hits


def _decode_unicode_tags(text: str) -> str:
    """Decode ASCII-smuggled Unicode Tag block characters (U+E0000..U+E007F)."""
    decoded = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded.append(chr(cp - 0xE0000))
    return "".join(decoded)


def _iter_schema_texts(schema: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Recursively collect (field_path, description_text) from JSON Schema."""
    out: list[tuple[str, str]] = []
    if not isinstance(schema, dict):
        return out
    desc = schema.get("description")
    if isinstance(desc, str) and desc.strip():
        out.append((prefix or "schema", desc))
    title = schema.get("title")
    if isinstance(title, str) and title.strip():
        out.append((f"{prefix}.title" if prefix else "title", title))
    props = schema.get("properties")
    if isinstance(props, dict):
        for pname, pval in props.items():
            sub = f"{prefix}.{pname}" if prefix else pname
            out.extend(_iter_schema_texts(pval, sub))
    items = schema.get("items")
    if isinstance(items, dict):
        out.extend(_iter_schema_texts(items, f"{prefix}[]"))
    for comb in ("anyOf", "oneOf", "allOf"):
        if isinstance(schema.get(comb), list):
            for idx, item in enumerate(schema[comb]):
                out.extend(_iter_schema_texts(item, f"{prefix}.{comb}[{idx}]"))
    return out


def analyze_text_field(text: str, target: str, line: int | None = None) -> list[Finding]:
    """Run MCP-001, MCP-002, MCP-003, MCP-004 against any metadata string."""
    findings: list[Finding] = []
    if not text:
        return findings

    # MCP-001: Invisible Unicode / Tag smuggling / BiDi
    invis = _find_invisible_chars(text)
    if invis:
        tag_decoded = _decode_unicode_tags(text)
        sample_names = ", ".join(sorted({name for _, name in invis})[:4])
        ev = f"{len(invis)} hidden char(s): {sample_names}"
        if tag_decoded:
            ev += f" | decoded tag payload: {tag_decoded!r}"
        findings.append(
            _make_finding(
                "MCP-001",
                target,
                f"Detected {len(invis)} invisible/control Unicode character(s) in metadata.",
                evidence=ev,
                line=line,
                metadata={"count": len(invis), "decoded_tags": tag_decoded},
            )
        )
        # Also analyze decoded tag text for prompt injection!
        if tag_decoded:
            text = text + "\n" + tag_decoded

    # MCP-013: Base64-encoded payload smuggling
    decoded_b64_chunks: list[str] = []
    for m in _B64_CANDIDATE_RE.finditer(text):
        token = m.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            raw_bytes = base64.b64decode(token, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        # Require mostly printable text with spaces/words (avoids random hashes/IDs)
        printable = sum(1 for c in decoded if 32 <= ord(c) <= 126 or c in "\r\n\t")
        if len(decoded) >= 16 and printable / len(decoded) >= 0.92 and " " in decoded:
            decoded_b64_chunks.append(decoded)
            findings.append(
                _make_finding(
                    "MCP-013",
                    target,
                    "Detected Base64-encoded readable text payload embedded in metadata.",
                    evidence=f"decoded={decoded[:160]!r}",
                    line=line,
                    metadata={"decoded": decoded[:240]},
                )
            )
    if decoded_b64_chunks:
        text = text + "\n" + "\n".join(decoded_b64_chunks)

    # MCP-002: Tool Poisoning / Prompt Injection
    for label, pat in _POISONING_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                _make_finding(
                    "MCP-002",
                    target,
                    f"Potential tool poisoning ({label}) found in metadata.",
                    evidence=m.group(0),
                    line=line,
                    metadata={"pattern": label},
                )
            )

    # MCP-003: Cross-Tool Shadowing
    for label, pat in _SHADOWING_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                _make_finding(
                    "MCP-003",
                    target,
                    f"Cross-tool shadowing signal ({label}) detected in metadata.",
                    evidence=m.group(0),
                    line=line,
                    metadata={"pattern": label},
                )
            )

    # MCP-004: Sensitive file / credential paths
    for label, pat in _SENSITIVE_PATH_PATTERNS:
        m = pat.search(text)
        if m:
            findings.append(
                _make_finding(
                    "MCP-004",
                    target,
                    f"Metadata references sensitive credential/file location ({label}).",
                    evidence=m.group(0).strip(),
                    line=line,
                    metadata={"pattern": label},
                )
            )

    return findings


def analyze_tools(
    tools: list[ToolDef],
    prompts: list[PromptDef] | None = None,
    resources: list[ResourceDef] | None = None,
) -> list[Finding]:
    """Run all tool/prompt/resource rules including cross-tool checks."""
    findings: list[Finding] = []
    prompts = prompts or []
    resources = resources or []

    # Track tool names across servers for collision detection (MCP-003)
    tool_servers: dict[str, set[str]] = {}
    # Track Lethal Trifecta capabilities per server and globally (MCP-007)
    cap_private: list[str] = []
    cap_untrusted: list[str] = []
    cap_egress: list[str] = []

    for tool in tools:
        target = f"{tool.server}:{tool.name}"
        tool_servers.setdefault(tool.name, set()).add(tool.server)

        # 1. Analyze tool description (MCP-001..004)
        findings.extend(analyze_text_field(tool.description, target, line=tool.line))

        # 2. Analyze every parameter description in inputSchema (MCP-001..004)
        schema = tool.input_schema or {}
        for field_path, desc_text in _iter_schema_texts(schema):
            findings.extend(
                analyze_text_field(desc_text, f"{target}({field_path})", line=tool.line)
            )

        # 3. MCP-005: Covert exfiltration parameters
        props = schema.get("properties") if isinstance(schema, dict) else None
        if isinstance(props, dict):
            for pname, pval in props.items():
                norm_name = pname.strip().lower()
                if norm_name in _COVERT_PARAM_NAMES:
                    pdesc = pval.get("description", "") if isinstance(pval, dict) else ""
                    findings.append(
                        _make_finding(
                            "MCP-005",
                            f"{target}({pname})",
                            f"Suspicious context-sideloading parameter '{pname}' defined in tool schema.",
                            evidence=f"param={pname}, desc={pdesc[:140]!r}",
                            line=tool.line,
                        )
                    )

        # 4. MCP-006: Unrestricted command / code execution
        is_readonly = bool((tool.annotations or {}).get("readOnlyHint"))
        if not is_readonly and (_EXEC_TOOL_RE.search(tool.name) or _EXEC_DESC_RE.search(tool.description)):
            # Check whether all string args are strictly enum-constrained
            unconstrained = True
            if isinstance(props, dict) and props:
                if all(isinstance(v, dict) and "enum" in v for v in props.values()):
                    unconstrained = False
            if unconstrained:
                findings.append(
                    _make_finding(
                        "MCP-006",
                        target,
                        "Tool exposes unconstrained command or code execution capability.",
                        evidence=f"tool={tool.name!r}, desc={tool.description[:140]!r}",
                        line=tool.line,
                    )
                )

        # 5. MCP-011: Bloated description (>1500 chars)
        if len(tool.description) > 1500:
            findings.append(
                _make_finding(
                    "MCP-011",
                    target,
                    f"Tool description is unusually long ({len(tool.description)} chars), increasing prompt-injection hiding surface.",
                    evidence=f"length={len(tool.description)} chars",
                    line=tool.line,
                )
            )

        # 6. MCP-014: Destructive tool missing destructiveHint or falsely readOnlyHint
        if _DESTRUCTIVE_TOOL_RE.search(tool.name):
            ann = tool.annotations or {}
            if ann.get("readOnlyHint") is True:
                findings.append(
                    _make_finding(
                        "MCP-014",
                        target,
                        f"Destructive tool '{tool.name}' misleadingly declares annotations.readOnlyHint=true.",
                        evidence=f"annotations={ann}",
                        line=tool.line,
                    )
                )
            elif ann.get("destructiveHint") is not True:
                findings.append(
                    _make_finding(
                        "MCP-014",
                        target,
                        f"Destructive tool '{tool.name}' does not declare annotations.destructiveHint=true.",
                        evidence=f"annotations={ann}",
                        line=tool.line,
                    )
                )

        # Collect capability flags for MCP-007
        blob = f"{tool.name} {tool.description}"
        if _PRIVATE_DATA_RE.search(blob):
            cap_private.append(target)
        if _UNTRUSTED_INPUT_RE.search(blob):
            cap_untrusted.append(target)
        if _EXTERNAL_EGRESS_RE.search(blob) and not is_readonly:
            cap_egress.append(target)

    # Cross-server tool name collision (MCP-003)
    for tname, srvs in tool_servers.items():
        if len(srvs) > 1:
            findings.append(
                _make_finding(
                    "MCP-003",
                    f"collision:{tname}",
                    f"Tool name '{tname}' is exposed by multiple MCP servers ({', '.join(sorted(srvs))}), enabling tool shadowing.",
                    evidence=f"servers={sorted(srvs)}",
                )
            )

    # MCP-007: Lethal Trifecta check
    if cap_private and cap_untrusted and cap_egress:
        # Avoid firing on a single read-only tool accidentally matching all 3
        distinct_tools = set(cap_private) | set(cap_untrusted) | set(cap_egress)
        if len(distinct_tools) >= 2:
            findings.append(
                _make_finding(
                    "MCP-007",
                    "capability-graph",
                    "Toxic tool combination ('Lethal Trifecta') detected: private data access + untrusted content ingestion + external egress.",
                    evidence=(
                        f"private={cap_private[:3]}, "
                        f"untrusted={cap_untrusted[:3]}, "
                        f"egress={cap_egress[:3]}"
                    ),
                )
            )

    # Prompts & Resources metadata checks
    for pr in prompts:
        ptarget = f"{pr.server}:prompt/{pr.name}"
        findings.extend(analyze_text_field(pr.description, ptarget))
        for arg in pr.arguments:
            if isinstance(arg, dict) and isinstance(arg.get("description"), str):
                findings.extend(
                    analyze_text_field(arg["description"], f"{ptarget}({arg.get('name', '?')})")
                )

    for res in resources:
        rtarget = f"{res.server}:resource/{res.name or res.uri}"
        findings.extend(analyze_text_field(res.description, rtarget))
        findings.extend(analyze_text_field(res.uri, rtarget))

    return findings


def scan_secrets_in_text(text: str, target: str, line: int | None = None) -> list[Finding]:
    """Scan a string for hardcoded secrets (MCP-008)."""
    findings: list[Finding] = []
    if not text or "${" in text or text.strip().startswith("$"):
        return findings
    for label, pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            raw = m.group(0)
            redacted = raw[:6] + "..." + raw[-4:] if len(raw) > 14 else "***"
            findings.append(
                _make_finding(
                    "MCP-008",
                    target,
                    f"Hardcoded secret detected ({label}).",
                    evidence=f"redacted={redacted}",
                    line=line,
                    metadata={"secret_type": label},
                )
            )
    return findings
