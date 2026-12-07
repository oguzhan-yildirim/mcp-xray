# Security Policy

## Supported Versions

Security fixes are applied to the latest released minor version of **MCP X-Ray**:

| Version | Supported |
| :--- | :---: |
| `1.1.0` (latest) | ✅ |

## Security Posture

- **Read-only config auditing:** MCP X-Ray never mutates your agent configuration files.
- **Local-first & zero telemetry:** All config scanning, live stdio probing, token estimation, and tool-poisoning analysis happen locally on your machine.
- **Secret redaction in reports:** Environment variables and auth headers discovered in local MCP configs are never echoed in plaintext output.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via GitHub Security Advisories:

- https://github.com/oguzhan-yildirim/mcp-xray/security/advisories/new

Please include:
- A clear description of the vulnerability and potential impact.
- Minimal reproduction steps or a proof-of-concept fixture.
- Your Node.js version and host client (Claude Code, Antigravity, Cursor, Codex, or CLI).

You can expect an acknowledgement within **72 hours** and a coordinated fix + advisory once verified.
