# Changelog

All notable changes to **MCP X-Ray** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-07

### Added
- **OASIS SARIF 2.1.0 Security Export:** Run `mcp-xray audit --format=sarif` (or `--sarif` / `--sarif-out=mcp-xray.sarif`) and `audit_tool_poisoning({ format: "sarif" })` to generate standards-compliant SARIF 2.1.0 reports with deduplicated rules, `security-severity` scores, and SHA-256 `partialFingerprints` ready for GitHub Code Scanning (`github/codeql-action/upload-sarif`).
- **CI Security & Context-Budget Policy Gates:** Added `--fail-on=critical|high|medium|low|none` (exit code `2`) and `--max-tokens=<N>` (exit code `3`) so CI pipelines can block both MCP tool-poisoning alerts and context-window token regressions.
- Added unit and CLI end-to-end tests covering SARIF 2.1.0 schema compliance and policy exit codes.

## [1.0.0] - 2026-12-05

### Added
- **Multi-Agent MCP Discovery:** Automatically locates configured MCP servers across Antigravity (including plugin bundles), Claude Code, Cursor, and Codex TOML configurations.
- **Live Stdio Probing & Latency Benchmark:** Launches stdio servers cleanly to measure cold-start latency (ms), JSON schema depth, and exact tool inventory.
- **Per-Tool Context Token Tax:** Calculates exact token overhead per server and per tool before your prompt even starts.
- **Tool-Poisoning & Smuggling Audit:** Detects prompt-injection payloads inside tool descriptions, hidden Unicode tag-block (`U+E0000–U+E007F`) smuggling, and cross-server tool name collisions.
- **Context Diet Simulator & A–F Health Grade:** Interactively toggle servers off to simulate reclaimed context tokens in real time.
