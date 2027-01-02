# Changelog

All notable changes to **MCP X-Ray** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2027-01-02

### Added
- **Reusable Composite GitHub Action (`action.yml`):** Added `oguzhan-yildirim/mcp-xray@v1` (`MCP X-Ray Security & Token Audit`) with `config`, `fail-on`, `max-tokens`, `sarif-out`, `upload-sarif`, and `node-version` inputs plus `sarif-file`, `exit-code`, `health-grade`, and `total-tokens` outputs.
- **GitHub Actions Runner & Step Summary (`scripts/action-run.mjs` & `--step-summary`):** Works cleanly on fresh repository checkouts without committed `dist/`, writes rich Markdown reports to `$GITHUB_STEP_SUMMARY`, emits inline workflow annotations, and preserves `sarif-file` / `exit-code` outputs even when policy gates fail.

### Fixed & Updated
- **Deduplicated `--config` discovery:** Passing `--config=.mcp.json` inside a project containing `.mcp.json` no longer scans the same config file twice or triggers false `COLL-001` duplicate tool alerts.
- **Dependency maintenance (PR #10):** Updated `@modelcontextprotocol/ext-apps`, `@modelcontextprotocol/sdk`, `esbuild`, `lucide-react`, `@types/node`, and `@types/react` via Dependabot.

## [1.1.1] - 2026-12-20

### Added
- **Official MCP Registry manifest (`server.json` & `mcpName`):** Added `server.json` and `"mcpName": "io.github.oguzhan-yildirim/mcp-xray"` in `package.json`, validated against `https://registry.modelcontextprotocol.io` (`mcp-publisher validate`) and bundled in npm tarballs.

### Changed & Hardened
- **Strict default-deny gating for internal `app_*` UI bridge tools:** Enabled `app_scan_all`, `app_probe_server`, `app_probe_all`, and `app_simulate_diet` only when the MCP client advertises the `io.modelcontextprotocol/ui` extension capability, matches a known MCP App host (`antigravity` / `mcp-xray`), or sets `MCP_XRAY_FORCE_APP_TOOLS=1`. Headless and terminal MCP clients (Claude Code, Codex, Cursor, Windsurf, Cline, Glama, etc.) now receive only the 4 public tools (`open_mcp_xray`, `scan_mcp_configs`, `probe_mcp_server`, `audit_tool_poisoning`).
- **Polished MCP Tool Definitions (Glama TDQS):** Added explicit MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), crisp non-overlapping disambiguated tool descriptions, and parameter `.describe(...)` metadata (formats, defaults, bounds) across all public and `app_*` tools.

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
