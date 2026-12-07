import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { DashboardTab, ProbedServerReport, XRaySnapshot } from "../shared/types.js";
import { buildXRaySnapshot } from "./analyzer.js";
import { XRayEngine } from "./engine.js";
import { buildReportFromRawTools, type RawMcpTool } from "./prober.js";
import { buildSarifLog } from "./sarif.js";

export const APP_URI = "ui://mcp-xray/app.html";
export const APP_MIME_TYPE = "text/html;profile=mcp-app";

const PANE_META: Record<string, unknown> = {
  ui: { resourceUri: APP_URI },
  "com.google.antigravity/ui": {
    entrypoints: [
      { type: "aux_pane", title: "MCP X-Ray" },
      { type: "global", title: "MCP X-Ray" },
    ],
  },
};

const INLINE_META: Record<string, unknown> = {
  ui: { resourceUri: APP_URI },
};

const APP_ONLY_META: Record<string, unknown> = {
  ui: { visibility: ["app"] },
};

const TabEnum = z.enum(["overview", "diet", "security", "configs"]);

export interface CreateMcpXRayServerOptions {
  dataDir?: string;
  homeDir?: string;
  projectDir?: string;
  customConfigPath?: string;
  appHtmlPath: string;
  defaultTimeoutMs?: number;
}

function loadAppHtml(appHtmlPath: string): string {
  const override = process.env.MCP_XRAY_APP_HTML;
  const resolved = override ? path.resolve(override) : appHtmlPath;
  if (fs.existsSync(resolved)) {
    return fs.readFileSync(resolved, "utf8");
  }
  return `<!doctype html><html><body style="font-family:system-ui;padding:24px;"><h2>MCP X-Ray UI not built</h2><p>Run <code>npm run build</code> to generate <code>dist/app.html</code>.</p></body></html>`;
}

export function formatSnapshotMarkdown(snapshot: XRaySnapshot): string {
  const s = snapshot.summary;
  const lines: string[] = [];

  lines.push(`### MCP X-Ray Report — Health Grade: **${s.healthGrade}** (${s.healthScore}/100)`);
  lines.push(
    `- **Context Tax**: **${s.totalEstimatedTokens.toLocaleString()} tokens/turn** (${s.contextWindow128kPct}% of 128k window · ${s.contextWindow200kPct}% of 200k window)`
  );
  lines.push(
    `- **Servers**: ${s.totalServers} discovered (${s.probedServers} probed, ${s.stdioServers} stdio, ${s.remoteServers} remote) across ${s.agentsDetected.join(", ") || "none"}`
  );
  lines.push(
    `- **Tools**: ${s.modelVisibleTools} model-visible (${s.totalTools} total, ${s.oversizedTools} oversized >800 tok)`
  );
  lines.push(
    `- **Security Alerts**: ${s.totalAlerts} total (${s.criticalAlerts} critical, ${s.highAlerts} high, ${s.mediumAlerts} medium, ${s.collisionCount} collision(s))`
  );
  if (s.avgLatencyMs !== null) {
    lines.push(`- **Startup Latency**: avg ${s.avgLatencyMs}ms (max ${s.maxLatencyMs}ms)`);
  }

  if (snapshot.servers.length > 0) {
    lines.push("");
    lines.push("#### Top MCP Servers by Token Tax");
    for (const srv of snapshot.servers.slice(0, 12)) {
      const lat = srv.latencyMs !== null ? `${srv.latencyMs}ms` : srv.probeStatus;
      const tok =
        srv.probeStatus === "ok"
          ? `${srv.estimatedTokens.toLocaleString()} tok (${srv.modelVisibleToolCount} tools)`
          : srv.probeStatus;
      lines.push(`- **${srv.displayName}** [\`${srv.agent}\`] — ${tok} · ${lat}`);
    }
  }

  if (snapshot.findings.length > 0) {
    lines.push("");
    lines.push("#### Security & Schema Findings");
    for (const f of snapshot.findings.slice(0, 12)) {
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.serverName}\` → \`${f.toolName}\` @ \`${f.fieldPath}\`)\n  Snippet: \`${f.matchedSnippet}\``
      );
    }
  }

  if (snapshot.diet.recommendations.length > 0) {
    lines.push("");
    lines.push(
      `#### Context Diet Plan (Recommended savings: **${snapshot.diet.recommendedSavingsTokens.toLocaleString()} tokens/turn**, ${snapshot.diet.recommendedSavingsPercent}%)`
    );
    for (const rec of snapshot.diet.recommendations.slice(0, 6)) {
      lines.push(
        `- **${rec.title}** (~${rec.estimatedSavingsTokens.toLocaleString()} tok/turn): ${rec.detail}`
      );
    }
  }

  return lines.join("\n");
}

function formatProbeReportMarkdown(report: ProbedServerReport): string {
  const lines: string[] = [];
  lines.push(`### MCP Probe: **${report.displayName}** (\`${report.agent}\`)`);
  lines.push(`- **Status**: \`${report.probeStatus}\`${report.probeError ? ` — ${report.probeError}` : ""}`);
  lines.push(`- **Transport**: \`${report.transport}\` · **Config**: \`${report.configPath}\``);
  if (report.latencyMs !== null) {
    lines.push(
      `- **Latency**: ${report.latencyMs}ms total${report.handshakeMs != null ? ` (${report.handshakeMs}ms handshake)` : ""}`
    );
  }
  if (report.probeStatus === "ok") {
    lines.push(
      `- **Token Tax**: **${report.estimatedTokens.toLocaleString()} est. tokens/turn** across ${report.modelVisibleToolCount} model-visible tools (${report.appOnlyToolCount} app-only, ${report.resourceCount} resources)`
    );
    if (report.tools.length > 0) {
      lines.push("");
      lines.push("#### Per-Tool Token Breakdown");
      for (const tool of report.tools.slice(0, 20)) {
        const flags: string[] = [];
        if (tool.isAppOnly) flags.push("app-only");
        if (tool.oversized) flags.push("OVERSIZED");
        if (tool.alertCount > 0) flags.push(`${tool.alertCount} alert(s)`);
        const tag = flags.length > 0 ? ` [${flags.join(", ")}]` : "";
        lines.push(
          `- \`${tool.name}\`: **${tool.estimatedTokens} tok** (${tool.jsonBytes} B · depth ${tool.schemaStats.maxDepth}, ${tool.schemaStats.propertyCount} props)${tag}`
        );
      }
    }
  }
  return lines.join("\n");
}

export function createMcpXRayServer(options: CreateMcpXRayServerOptions): {
  server: McpServer;
  engine: XRayEngine;
} {
  const engine = new XRayEngine({
    dataDir: options.dataDir,
    homeDir: options.homeDir,
    projectDir: options.projectDir,
    customConfigPath: options.customConfigPath,
    defaultTimeoutMs: options.defaultTimeoutMs,
  });

  const server = new McpServer(
    {
      name: "mcp-xray",
      version: "1.1.0",
    },
    {
      capabilities: {
        resources: {},
        tools: {},
      },
    }
  );

  // Register interactive MCP App UI resource
  server.registerResource(
    "mcp-xray-ui",
    APP_URI,
    {
      title: "MCP X-Ray Dashboard",
      description:
        "Interactive MCP context token profiler, latency benchmark, tool-poisoning auditor, and Context Diet simulator",
      mimeType: APP_MIME_TYPE,
      _meta: {
        ui: {
          prefersBorder: false,
        },
      },
    } as Record<string, unknown>,
    async () => ({
      contents: [
        {
          uri: APP_URI,
          mimeType: APP_MIME_TYPE,
          text: loadAppHtml(options.appHtmlPath),
          _meta: {
            ui: {
              prefersBorder: false,
            },
          },
        },
      ],
    })
  );

  // =========================================================================
  // MODEL TOOLS
  // =========================================================================

  // 1. Primary UI Entrypoint Tool (works with `{}` empty args)
  server.registerTool(
    "open_mcp_xray",
    {
      title: "MCP X-Ray",
      description:
        "Open the interactive MCP X-Ray dashboard to inspect MCP server configs across Antigravity, Claude Code, Cursor, and Codex, measure per-tool token tax & startup latency, audit for tool-poisoning attacks, and simulate a Context Diet.",
      inputSchema: {
        probe: z
          .boolean()
          .optional()
          .describe("Set true to live-probe all stdio MCP servers immediately before rendering (default: false for instant launch using cached probes)"),
        tab: TabEnum.optional().describe("Initial dashboard tab (overview, diet, security, configs)"),
        customConfigPath: z
          .string()
          .optional()
          .describe("Optional path to an additional JSON or TOML MCP config file"),
        projectDir: z
          .string()
          .optional()
          .describe("Optional project directory to check for a local .mcp.json"),
      },
      _meta: PANE_META,
    },
    async (args) => {
      const snapshot = await engine.scan({
        probe: args?.probe ?? false,
        activeTab: (args?.tab as DashboardTab | undefined) ?? "overview",
        customConfigPath: args?.customConfigPath,
        projectDir: args?.projectDir,
      });
      return {
        content: [{ type: "text", text: formatSnapshotMarkdown(snapshot) }],
        structuredContent: snapshot as unknown as Record<string, unknown>,
      };
    }
  );

  // 2. Multi-agent MCP config scanner
  server.registerTool(
    "scan_mcp_configs",
    {
      title: "Scan MCP Configs Across Agents",
      description:
        "Discover all MCP server configurations across Antigravity (~/.gemini/config/mcp_config.json and installed plugins), Claude Code (~/.claude.json, ~/.claude/settings.json), Cursor (~/.cursor/mcp.json), Codex (~/.codex/config.toml), and optional project .mcp.json. All env/header secrets are redacted.",
      inputSchema: {
        probe: z
          .boolean()
          .optional()
          .describe("Also live-probe eligible stdio MCP servers to measure exact token tax & latency (default: false)"),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe("Per-server probe timeout in milliseconds (default: 6000)"),
        customConfigPath: z
          .string()
          .optional()
          .describe("Optional extra JSON/TOML config file to inspect"),
        projectDir: z
          .string()
          .optional()
          .describe("Optional project directory to check for .mcp.json"),
      },
      _meta: INLINE_META,
    },
    async (args) => {
      const snapshot = await engine.scan({
        probe: args?.probe ?? false,
        timeoutMs: args?.timeoutMs,
        customConfigPath: args?.customConfigPath,
        projectDir: args?.projectDir,
        activeTab: "configs",
      });
      return {
        content: [{ type: "text", text: formatSnapshotMarkdown(snapshot) }],
        structuredContent: snapshot as unknown as Record<string, unknown>,
      };
    }
  );

  // 3. Live stdio server prober
  server.registerTool(
    "probe_mcp_server",
    {
      title: "Probe Live MCP Server",
      description:
        "Connect to a local stdio MCP server (or 'all' stdio servers) with a strict timeout, measure startup + handshake latency (ms), list its tools & resources, compute exact per-tool token tax and schema depth, and close cleanly. Automatically skips mcp-xray itself.",
      inputSchema: {
        serverName: z
          .string()
          .describe("Server name, displayName, ID, or 'all' to probe all eligible stdio MCP servers"),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe("Strict probe timeout in milliseconds (default: 6000)"),
        customConfigPath: z
          .string()
          .optional()
          .describe("Optional extra config path containing the server"),
        projectDir: z
          .string()
          .optional()
          .describe("Optional project directory containing .mcp.json"),
      },
    },
    async (args) => {
      if (args.serverName.trim().toLowerCase() === "all") {
        const snapshot = await engine.probeAll({
          timeoutMs: args.timeoutMs,
          customConfigPath: args.customConfigPath,
          projectDir: args.projectDir,
        });
        return {
          content: [{ type: "text", text: formatSnapshotMarkdown(snapshot) }],
          structuredContent: snapshot as unknown as Record<string, unknown>,
        };
      }

      const { target, snapshot } = await engine.probeServer(args.serverName, {
        timeoutMs: args.timeoutMs,
        customConfigPath: args.customConfigPath,
        projectDir: args.projectDir,
      });
      return {
        content: [{ type: "text", text: formatProbeReportMarkdown(target) }],
        structuredContent: {
          server: target,
          snapshot,
        } as unknown as Record<string, unknown>,
      };
    }
  );

  // 4. Tool-Poisoning, Collision & Context Diet Auditor
  server.registerTool(
    "audit_tool_poisoning",
    {
      title: "Audit MCP Tool-Poisoning & Context Diet",
      description:
        "Run a deep security & context-budget audit across discovered MCP servers (or supplied tool schemas) to detect hidden prompt-injection directives, invisible zero-width/bidi/tag Unicode smuggling, cross-server tool name collisions, oversized schemas (>800 tokens), Context Diet savings, and overall Health Grade (A-F).",
      inputSchema: {
        probe: z
          .boolean()
          .optional()
          .describe("Live-probe stdio MCP servers before auditing (default: true when no inline tools are supplied)"),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe("Per-server probe timeout in ms (default: 6000)"),
        customConfigPath: z
          .string()
          .optional()
          .describe("Optional custom MCP config path to include"),
        projectDir: z
          .string()
          .optional()
          .describe("Optional project directory to check for .mcp.json"),
        inlineTools: z
          .array(
            z.object({
              serverName: z.string().optional(),
              name: z.string(),
              description: z.string().optional(),
              inputSchema: z.record(z.string(), z.unknown()).optional(),
            })
          )
          .optional()
          .describe("Optional inline MCP tool definitions to audit directly without spawning servers"),
        format: z
          .enum(["markdown", "sarif"])
          .optional()
          .describe("Output format: markdown (default) or sarif (OASIS SARIF 2.1.0 JSON for GitHub Code Scanning)"),
      },
      _meta: INLINE_META,
    },
    async (args) => {
      if (args?.inlineTools && args.inlineTools.length > 0) {
        const byServer = new Map<string, RawMcpTool[]>();
        for (const item of args.inlineTools) {
          const srvName = item.serverName?.trim() || "inline-server";
          const list = byServer.get(srvName) ?? [];
          list.push({
            name: item.name,
            description: item.description ?? "",
            inputSchema: item.inputSchema ?? { type: "object", properties: {} },
          });
          byServer.set(srvName, list);
        }

        const reports: ProbedServerReport[] = [];
        const rawToolsByServer = new Map<string, RawMcpTool[]>();
        for (const [srvName, rawTools] of byServer.entries()) {
          const serverId = `custom:${srvName}`;
          rawToolsByServer.set(serverId, rawTools);
          reports.push(
            buildReportFromRawTools(
              {
                id: serverId,
                name: srvName,
                displayName: srvName,
                agent: "custom",
                configPath: "inline",
                rawConfigPath: "inline",
                transport: "stdio",
                envRedacted: {},
                headersRedacted: {},
                envKeys: [],
                disabled: false,
                isSelf: false,
              },
              rawTools,
              [],
              { latencyMs: 0 }
            )
          );
        }

        const snapshot = buildXRaySnapshot({
          reports,
          rawToolsByServer,
          scannedLocations: [],
          activeTab: "security",
        });

        if (args.format === "sarif") {
          const sarif = buildSarifLog(snapshot, "1.1.0");
          return {
            content: [{ type: "text", text: JSON.stringify(sarif, null, 2) }],
            structuredContent: sarif as unknown as Record<string, unknown>,
          };
        }

        return {
          content: [{ type: "text", text: formatSnapshotMarkdown(snapshot) }],
          structuredContent: snapshot as unknown as Record<string, unknown>,
        };
      }

      const snapshot = await engine.scan({
        probe: args?.probe ?? true,
        timeoutMs: args?.timeoutMs,
        customConfigPath: args?.customConfigPath,
        projectDir: args?.projectDir,
        activeTab: "security",
      });

      if (args?.format === "sarif") {
        const sarif = buildSarifLog(snapshot, "1.1.0");
        return {
          content: [{ type: "text", text: JSON.stringify(sarif, null, 2) }],
          structuredContent: sarif as unknown as Record<string, unknown>,
        };
      }

      return {
        content: [{ type: "text", text: formatSnapshotMarkdown(snapshot) }],
        structuredContent: snapshot as unknown as Record<string, unknown>,
      };
    }
  );

  // =========================================================================
  // APP-ONLY TOOLS (called exclusively by the interactive MCP App UI iframe)
  // =========================================================================

  server.registerTool(
    "app_scan_all",
    {
      title: "UI Scan All MCP Configs",
      description: "App-only rescan of all local agent MCP configurations with cached probe hydration",
      inputSchema: {
        customConfigPath: z.string().optional(),
        projectDir: z.string().optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      const snapshot = await engine.scan({
        probe: false,
        customConfigPath: args?.customConfigPath,
        projectDir: args?.projectDir,
      });
      return {
        content: [{ type: "text", text: `Discovered ${snapshot.summary.totalServers} MCP server(s).` }],
        structuredContent: snapshot as unknown as Record<string, unknown>,
      };
    }
  );

  server.registerTool(
    "app_probe_server",
    {
      title: "UI Probe Single Server",
      description: "App-only live probe of a single stdio MCP server",
      inputSchema: {
        serverId: z.string(),
        timeoutMs: z.number().int().min(500).max(15000).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      const { target, snapshot } = await engine.probeServer(args.serverId, {
        timeoutMs: args.timeoutMs,
      });
      return {
        content: [
          {
            type: "text",
            text: `Probed ${target.displayName}: ${target.probeStatus} (${target.estimatedTokens} tokens)`,
          },
        ],
        structuredContent: {
          server: target,
          snapshot,
        } as unknown as Record<string, unknown>,
      };
    }
  );

  server.registerTool(
    "app_probe_all",
    {
      title: "UI Probe All Stdio Servers",
      description: "App-only live probe of all eligible stdio MCP servers",
      inputSchema: {
        timeoutMs: z.number().int().min(500).max(15000).optional(),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      const snapshot = await engine.probeAll({
        timeoutMs: args?.timeoutMs,
      });
      return {
        content: [
          {
            type: "text",
            text: `Probed ${snapshot.summary.probedServers} stdio server(s). Total tax: ${snapshot.summary.totalEstimatedTokens} tokens.`,
          },
        ],
        structuredContent: snapshot as unknown as Record<string, unknown>,
      };
    }
  );

  server.registerTool(
    "app_simulate_diet",
    {
      title: "UI Simulate Context Diet",
      description: "App-only live Context Diet token savings & health-grade simulation",
      inputSchema: {
        disabledServerIds: z.array(z.string()),
      },
      _meta: APP_ONLY_META,
    },
    async (args) => {
      const snapshot = await engine.simulateDiet(args.disabledServerIds);
      return {
        content: [
          {
            type: "text",
            text: `Simulated Context Diet: saving ${snapshot.diet.savedTokens} tokens/turn (${snapshot.diet.savedPercent}%).`,
          },
        ],
        structuredContent: snapshot as unknown as Record<string, unknown>,
      };
    }
  );

  return { server, engine };
}
