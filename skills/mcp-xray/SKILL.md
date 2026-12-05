---
name: mcp-xray
description: >-
  Inspect, benchmark, and security-audit every MCP server configured across
  Antigravity, Claude Code, Cursor, and Codex. Measures exact per-tool token
  tax, JSON schema depth, live stdio startup latency, tool-poisoning prompt
  injections, hidden Unicode smuggling, cross-server tool name collisions, and
  simulates a Context Diet Plan with an overall Health Grade (A–F). Use
  whenever the user asks to inspect MCP configs, reduce MCP context bloat,
  benchmark slow MCP servers, or audit MCP tools for prompt-injection attacks.
---

# MCP X-Ray

Use the `mcp-xray` MCP tools to inspect MCP server configurations across all
local AI coding agents, measure their real context token overhead and startup
latency, detect tool-poisoning attacks and name collisions, and design a
Context Diet Plan.

## Available MCP Tools

1. **`open_mcp_xray`** — Launches the interactive MCP X-Ray dashboard (side
   pane, full-page sidebar, or inline) displaying KPI metrics, a clickable
   per-server/per-tool token tax chart, live Context Diet simulator checkboxes,
   a Tool-Poisoning & Collision security tab, and a multi-agent config inventory.
2. **`scan_mcp_configs`** — Safely discovers MCP server configs (read-only,
   redacting all env/header secrets to `••••`) across Antigravity global
   (`~/.gemini/config/mcp_config.json`), installed Antigravity plugins
   (`~/.gemini/config/plugins/*/mcp_config.json`), Claude Code (`~/.claude.json`,
   `~/.claude/settings.json`), Cursor (`~/.cursor/mcp.json`), Codex
   (`~/.codex/config.toml`), and optional project `.mcp.json`.
3. **`probe_mcp_server`** — Live-probes a single stdio MCP server (or `"all"`)
   with a strict 6-second timeout, measuring startup + handshake latency (ms),
   listing tools and resources, calculating exact per-tool token tax
   (`ceil(jsonBytes / 3.7)`) and schema depth, and cleanly closing the process.
   Automatically skips `mcp-xray` itself to prevent recursion.
4. **`audit_tool_poisoning`** — Inspects every discovered tool's `name`,
   `description`, and `inputSchema` property descriptions for hidden
   prompt-injection directives, invisible zero-width/bidi/tag Unicode characters,
   cross-server tool collisions, and oversized schemas (>800 tokens), returning
   exact matched snippets, severity badges, a Context Diet Plan, and a Health
   Grade (`A`–`F`).

## Recommended Workflow

1. **Visual Exploration**: Call `open_mcp_xray` with `{}` (or `{ probe: true }`
   when the user explicitly wants immediate live probing) so the user can explore
   per-tool token weights and toggle servers in the Context Diet Simulator.
2. **Deep Security Audit**: Call `audit_tool_poisoning` to scan all stdio MCP
   servers for tool-poisoning directives (`<IMPORTANT>`, `ignore previous`,
   `do not tell the user`, `silently send`, `~/.ssh`), hidden Unicode smuggling,
   and cross-server tool shadowing.
3. **Targeted Debugging**: Call `probe_mcp_server` with a specific `serverName`
   when diagnosing why one server starts slowly or bloats the context window.
4. **Never leak secrets**: `mcp-xray` automatically redacts all env and header
   values to `••••`; never ask the user to paste raw secrets into tool args.
