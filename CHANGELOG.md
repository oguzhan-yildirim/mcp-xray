# Changelog

All notable changes to **MCP X-Ray** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-05

### Added
- **Multi-Agent MCP Discovery:** Automatically locates configured MCP servers across Antigravity (including plugin bundles), Claude Code, Cursor, and Codex TOML configurations.
- **Live Stdio Probing & Latency Benchmark:** Launches stdio servers cleanly to measure cold-start latency (ms), JSON schema depth, and exact tool inventory.
- **Per-Tool Context Token Tax:** Calculates exact token overhead per server and per tool before your prompt even starts.
- **Tool-Poisoning & Smuggling Audit:** Detects prompt-injection payloads inside tool descriptions, hidden Unicode tag-block (`U+E0000–U+E007F`) smuggling, and cross-server tool name collisions.
- **Context Diet Simulator & A–F Health Grade:** Interactively toggle servers off to simulate reclaimed context tokens in real time.
