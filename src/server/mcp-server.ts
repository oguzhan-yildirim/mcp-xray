import fs from "node:fs";
import path from "node:path";
import { McpServer, type RegisteredTool } from "@modelcontextprotocol/sdk/server/mcp.js";
import { getUiCapability } from "@modelcontextprotocol/ext-apps/server";
import { z } from "zod";
import type { DashboardTab, ProbedServerReport, XRaySnapshot } from "../shared/types.js";
import { buildXRaySnapshot } from "./analyzer.js";
import { XRayEngine } from "./engine.js";
import { buildReportFromRawTools, type RawMcpTool } from "./prober.js";
import { buildSarifLog } from "./sarif.js";

export const VERSION = "1.1.1";

/** Known MCP App UI hosts whose client name may predate explicit extension capability advertisement. */
const UI_CLIENTS = /\b(?:antigravity|mcp-xray)\b/i;

export const APP_URI = "ui://mcp-xray/app.html";
export const APP_MIME_TYPE = "text/html;profile=mcp-app";

export const PUBLIC_TOOLS = [
  "open_mcp_xray",
  "scan_mcp_configs",
  "probe_mcp_server",
  "audit_tool_poisoning",
] as const;

export const APP_TOOLS = [
  "app_scan_all",
  "app_probe_server",
  "app_probe_all",
  "app_simulate_diet",
] as const;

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
      version: VERSION,
    },
    {
      capabilities: {
        resources: {},
        tools: {},
      },
    }
  );

  const appTools: RegisteredTool[] = [];

  // App-only Dashboard UI bridge tools are default-deny: enabled only when the client
  // advertises MCP Apps UI support (io.modelcontextprotocol/ui), matches a known MCP App host
  // (Antigravity / mcp-xray), or sets MCP_XRAY_FORCE_APP_TOOLS=1. Headless and terminal MCP
  // clients (Claude Code, Codex, Cursor, Windsurf, Cline, Glama, etc.) receive only the 4
  // public tools — keeping tool discovery clean and minimizing per-turn schema token overhead.
  server.server.oninitialized = () => {
    if (process.env.MCP_XRAY_FORCE_APP_TOOLS === "1") return;
    const caps = server.server.getClientCapabilities();
    if (getUiCapability(caps)) return;
    const name = server.server.getClientVersion()?.name ?? "";
    if (UI_CLIENTS.test(name)) return;
    for (const t of appTools) t.disable();
  };

  const appTool = ((...args: unknown[]) => {
    const t = (server.registerTool as (...a: unknown[]) => RegisteredTool)(...args);
    appTools.push(t);
    return t;
  }) as typeof server.registerTool;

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
  // PUBLIC MODEL TOOLS (always exposed to every MCP client)
  // =========================================================================

  // 1. Primary UI Entrypoint Tool (works with `{}` empty args)
  server.registerTool(
    "open_mcp_xray",
    {
      title: "Open MCP X-Ray Dashboard",
      description:
        "Open the interactive MCP X-Ray visual dashboard (MCP App UI) displaying discovered MCP servers, per-tool token tax, latency benchmarks, tool-poisoning alerts, and the Context Diet simulator. Use when the user wants to view or interact with the visual dashboard; for headless workflows use scan_mcp_configs (config inventory), probe_mcp_server (single-server latency & schema breakdown), or audit_tool_poisoning (security & SARIF audit). Never modifies agent config files and redacts all env/header secrets.",
      inputSchema: {
        probe: z
          .boolean()
          .optional()
          .describe(
            "Set true to live-probe all eligible local stdio MCP servers before rendering the dashboard (default: false, uses cached probe metadata for instant launch)."
          ),
        tab: TabEnum.optional().describe(
          "Initial dashboard tab to focus: 'overview' (token tax & health grade), 'diet' (Context Diet simulator), 'security' (poisoning & collision alerts), or 'configs' (discovered agent configs). Default: 'overview'."
        ),
        customConfigPath: z
          .string()
          .optional()
          .describe(
            "Optional absolute or relative path to an additional JSON, JSONC, or TOML MCP config file to include alongside standard agent paths."
          ),
        projectDir: z
          .string()
          .optional()
          .describe(
            "Optional absolute path to a project directory to inspect for a local .mcp.json file (defaults to the server's configured project directory)."
          ),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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
      title: "Scan Local MCP Configurations",
      description:
        "Discover and inventory local MCP server configurations across Antigravity (~/.gemini/config/mcp_config.json and installed plugins), Claude Code (~/.claude.json, ~/.claude/settings.json), Cursor (~/.cursor/mcp.json), Codex (~/.codex/config.toml), and optional project .mcp.json with all env/header secrets redacted. Use this first for read-only discovery of server names, transports, config paths, and cached token summaries without launching the dashboard. Use probe_mcp_server to benchmark a named server, audit_tool_poisoning for prompt-injection/SARIF security auditing, or open_mcp_xray for the interactive UI.",
      inputSchema: {
        probe: z
          .boolean()
          .optional()
          .describe(
            "Set true to live-probe all eligible local stdio MCP servers during discovery to refresh exact token tax and startup latency (default: false, static config scan + cached probes)."
          ),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe(
            "Per-server stdio probe timeout in milliseconds when probe=true; integer between 500 and 15000 (default: 6000)."
          ),
        customConfigPath: z
          .string()
          .optional()
          .describe(
            "Optional absolute or relative path to an additional JSON, JSONC, or TOML MCP config file to include in discovery."
          ),
        projectDir: z
          .string()
          .optional()
          .describe(
            "Optional absolute path to a project directory to scan for a local .mcp.json file."
          ),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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
      title: "Probe Live Stdio MCP Server",
      description:
        "Launch a discovered local stdio MCP server (or 'all' eligible stdio servers) under a strict timeout, measure startup and handshake latency in milliseconds, enumerate its tools and resources, compute exact per-tool token tax and JSON schema depth, and shut it down cleanly. Automatically skips mcp-xray itself and remote HTTP/SSE servers. Use when benchmarking a specific server or inspecting its per-tool token breakdown; use scan_mcp_configs for static config discovery or audit_tool_poisoning for tool-poisoning and SARIF security audits.",
      inputSchema: {
        serverName: z
          .string()
          .min(1)
          .describe(
            "Target server name, displayName, or full server id (e.g. 'claude:github' or 'github' from scan_mcp_configs), or literal 'all' to probe every eligible local stdio server."
          ),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe(
            "Strict per-server probe timeout in milliseconds; integer between 500 and 15000 (default: 6000)."
          ),
        customConfigPath: z
          .string()
          .optional()
          .describe(
            "Optional absolute or relative path to an additional JSON, JSONC, or TOML MCP config file containing the target server."
          ),
        projectDir: z
          .string()
          .optional()
          .describe(
            "Optional absolute path to a project directory containing a local .mcp.json file."
          ),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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
        "Run a security and context-budget audit across discovered local MCP servers (or supplied inlineTools schemas without spawning servers) to detect prompt-injection directives, invisible zero-width/bidi/Unicode-tag smuggling, cross-server tool name collisions, oversized tool schemas (>800 tokens), Context Diet savings, and overall Health Grade (A-F). Supports Markdown or OASIS SARIF 2.1.0 output for GitHub Code Scanning. Use this for security/compliance auditing or inline schema checks; use scan_mcp_configs for config inventory or probe_mcp_server to benchmark one server.",
      inputSchema: {
        probe: z
          .boolean()
          .optional()
          .describe(
            "Live-probe discovered local stdio MCP servers before auditing (default: true when inlineTools is omitted; ignored when inlineTools is provided)."
          ),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe(
            "Per-server stdio probe timeout in milliseconds when probing discovered servers; integer between 500 and 15000 (default: 6000)."
          ),
        customConfigPath: z
          .string()
          .optional()
          .describe(
            "Optional absolute or relative path to an additional JSON, JSONC, or TOML MCP config file to include in the audit."
          ),
        projectDir: z
          .string()
          .optional()
          .describe(
            "Optional absolute path to a project directory to inspect for a local .mcp.json file."
          ),
        inlineTools: z
          .array(
            z.object({
              serverName: z
                .string()
                .optional()
                .describe("Logical MCP server name owning this tool (default: 'inline-server')."),
              name: z
                .string()
                .min(1)
                .describe("Tool identifier as advertised by MCP tools/list."),
              description: z
                .string()
                .optional()
                .describe(
                  "Tool description text to scan for prompt injection and hidden Unicode smuggling (default: '')."
                ),
              inputSchema: z
                .record(z.string(), z.unknown())
                .optional()
                .describe(
                  "JSON Schema object for the tool's input parameters to check for nested injections and schema bloat (default: empty object schema)."
                ),
            })
          )
          .optional()
          .describe(
            "Optional array of inline MCP tool definitions to audit directly without scanning local configs or spawning servers."
          ),
        format: z
          .enum(["markdown", "sarif"])
          .optional()
          .describe(
            "Report output format: 'markdown' (human-readable report + structured snapshot, default) or 'sarif' (OASIS SARIF 2.1.0 JSON for GitHub Code Scanning)."
          ),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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
          const sarif = buildSarifLog(snapshot, VERSION);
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
        const sarif = buildSarifLog(snapshot, VERSION);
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
  // APP-ONLY UI BRIDGE TOOLS (default-deny for headless clients; MCP App UI only)
  // =========================================================================

  appTool(
    "app_scan_all",
    {
      title: "UI Rescan All MCP Configs",
      description:
        "MCP X-Ray UI bridge only (never call from autonomous agents): rescan local agent MCP configurations and hydrate cached probe results for the interactive dashboard. Use scan_mcp_configs instead from headless workflows.",
      inputSchema: {
        customConfigPath: z
          .string()
          .optional()
          .describe("Optional path to an additional JSON, JSONC, or TOML MCP config file."),
        projectDir: z
          .string()
          .optional()
          .describe("Optional project directory path to inspect for .mcp.json."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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

  appTool(
    "app_probe_server",
    {
      title: "UI Probe Single MCP Server",
      description:
        "MCP X-Ray UI bridge only (never call from autonomous agents): live-probe a single stdio MCP server from a dashboard row action and return updated metrics. Use probe_mcp_server instead from headless workflows.",
      inputSchema: {
        serverId: z
          .string()
          .min(1)
          .describe("Discovered server id (e.g. 'claude:github') to live-probe."),
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe("Strict probe timeout in milliseconds; integer between 500 and 15000 (default: 6000)."),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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

  appTool(
    "app_probe_all",
    {
      title: "UI Probe All Stdio MCP Servers",
      description:
        "MCP X-Ray UI bridge only (never call from autonomous agents): live-probe all eligible local stdio MCP servers from the dashboard toolbar. Use probe_mcp_server with serverName='all' instead from headless workflows.",
      inputSchema: {
        timeoutMs: z
          .number()
          .int()
          .min(500)
          .max(15000)
          .optional()
          .describe(
            "Strict per-server probe timeout in milliseconds; integer between 500 and 15000 (default: 6000)."
          ),
      },
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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

  appTool(
    "app_simulate_diet",
    {
      title: "UI Simulate Context Diet",
      description:
        "MCP X-Ray UI bridge only (never call from autonomous agents): simulate disabling selected MCP servers in the dashboard's Context Diet tab to compute reclaimed tokens per turn and simulated Health Grade.",
      inputSchema: {
        disabledServerIds: z
          .array(z.string())
          .describe("Array of discovered server ids to simulate as disabled (empty array resets simulation)."),
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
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
