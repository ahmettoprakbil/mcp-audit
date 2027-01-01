# Contributing to mcp-audit

Thank you for helping make the Model Context Protocol (MCP) ecosystem safer!

## Development Setup

`mcp-audit` has **zero third-party runtime dependencies** and requires Python 3.10+.

```bash
git clone https://github.com/ahmettoprakbil/mcp-audit.git
cd mcp-audit
pip install --no-build-isolation --no-deps -e .
python -m unittest discover -s tests -v
```

## Adding a New Detection Rule

1. Register the rule metadata (`RuleMeta`) in `src/mcp_audit/rules.py` under `RULES` with a unique `MCP-XXX` ID, severity, CWE, and OWASP LLM reference.
2. Keep false positives low — document the threat model and test both malicious and benign edge cases in `tests/test_mcp_audit.py`.
3. Update the detection rules table in `README.md`.
4. Ensure `python -m unittest discover -s tests -v` passes with 0 errors and zero added runtime dependencies.

## Pull Request Checklist

- [ ] Tests added/updated and passing on Python 3.10+
- [ ] Zero third-party runtime dependencies maintained
- [ ] Documentation and `CHANGELOG.md` updated if user-facing behavior changed
