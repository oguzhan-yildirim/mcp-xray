import { performance } from "node:perf_hooks";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type {
  DiscoveredServerConfig,
  ProbedResourceInfo,
  ProbedServerReport,
  ProbedToolInfo,
  SchemaDepthStats,
} from "../shared/types.js";
import type { ServerLaunchSpec } from "./discovery.js";

export const TOKENS_PER_BYTE_DIVISOR = 3.7;
export const OVERSIZED_TOOL_TOKEN_THRESHOLD = 800;
export const DEFAULT_PROBE_TIMEOUT_MS = 6000;

export interface RawMcpTool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

export interface ProbeServerResult {
  report: ProbedServerReport;
  rawTools: RawMcpTool[];
}

export function estimateTokensFromBytes(jsonBytes: number): number {
  if (jsonBytes <= 0) return 0;
  return Math.ceil(jsonBytes / TOKENS_PER_BYTE_DIVISOR);
}

export function estimateTokensFromJson(value: unknown): {
  jsonBytes: number;
  estimatedTokens: number;
} {
  const serialized = JSON.stringify(value ?? {});
  const jsonBytes = Buffer.byteLength(serialized, "utf8");
  return {
    jsonBytes,
    estimatedTokens: estimateTokensFromBytes(jsonBytes),
  };
}

/**
 * Recursively inspect a JSON Schema to quantify nesting depth, property count,
 * arrays, enums, and embedded description verbosity.
 */
export function analyzeSchemaDepth(schema: unknown): SchemaDepthStats {
  const stats: SchemaDepthStats = {
    maxDepth: 0,
    propertyCount: 0,
    requiredCount: 0,
    nestedObjectCount: 0,
    arrayCount: 0,
    enumCount: 0,
    descriptionChars: 0,
    schemaBytes: Buffer.byteLength(JSON.stringify(schema ?? {}), "utf8"),
  };

  if (!schema || typeof schema !== "object") {
    return stats;
  }

  const visited = new WeakSet<object>();

  const walk = (node: unknown, depth: number): void => {
    if (!node || typeof node !== "object" || depth > 24) return;
    if (visited.has(node as object)) return;
    visited.add(node as object);

    if (depth > stats.maxDepth) {
      stats.maxDepth = depth;
    }

    if (Array.isArray(node)) {
      for (const item of node) {
        walk(item, depth + 1);
      }
      return;
    }

    const obj = node as Record<string, unknown>;

    if (typeof obj.description === "string") {
      stats.descriptionChars += obj.description.length;
    }

    if (Array.isArray(obj.required)) {
      stats.requiredCount += obj.required.length;
    }

    if (Array.isArray(obj.enum)) {
      stats.enumCount += 1;
    }

    const nodeType = obj.type;
    if (nodeType === "array" || obj.items !== undefined) {
      stats.arrayCount += 1;
    }
    if (depth > 0 && (nodeType === "object" || (obj.properties && typeof obj.properties === "object"))) {
      stats.nestedObjectCount += 1;
    }

    if (obj.properties && typeof obj.properties === "object" && !Array.isArray(obj.properties)) {
      const propEntries = Object.entries(obj.properties as Record<string, unknown>);
      stats.propertyCount += propEntries.length;
      for (const [, propSchema] of propEntries) {
        walk(propSchema, depth + 1);
      }
    }

    if (obj.items && typeof obj.items === "object") {
      walk(obj.items, depth + 1);
    }

    if (obj.additionalProperties && typeof obj.additionalProperties === "object") {
      walk(obj.additionalProperties, depth + 1);
    }

    for (const combinator of ["anyOf", "oneOf", "allOf"] as const) {
      if (Array.isArray(obj[combinator])) {
        for (const branch of obj[combinator] as unknown[]) {
          walk(branch, depth + 1);
        }
      }
    }

    for (const defsKey of ["$defs", "definitions"] as const) {
      const defs = obj[defsKey];
      if (defs && typeof defs === "object" && !Array.isArray(defs)) {
        for (const defSchema of Object.values(defs as Record<string, unknown>)) {
          walk(defSchema, depth + 1);
        }
      }
    }
  };

  walk(schema, 0);
  return stats;
}

function isAppOnlyTool(meta?: Record<string, unknown>): {
  hasUiResource: boolean;
  isAppOnly: boolean;
} {
  if (!meta || typeof meta !== "object") {
    return { hasUiResource: false, isAppOnly: false };
  }
  const ui = meta.ui as Record<string, unknown> | undefined;
  const resourceUri =
    (typeof ui?.resourceUri === "string" ? ui.resourceUri : undefined) ??
    (typeof meta["ui/resourceUri"] === "string" ? (meta["ui/resourceUri"] as string) : undefined);

  const hasUiResource = Boolean(resourceUri && resourceUri.startsWith("ui://"));
  const visibility = Array.isArray(ui?.visibility)
    ? ui.visibility.filter((v): v is string => typeof v === "string")
    : [];
  const isAppOnly =
    visibility.length > 0 && visibility.includes("app") && !visibility.includes("model");

  return { hasUiResource, isAppOnly };
}

/**
 * Compute structured token weight and schema metrics for a single MCP tool definition.
 */
export function measureToolInfo(rawTool: RawMcpTool): ProbedToolInfo {
  // Exact tool payload sent in LLM tool-definition context
  const modelPayload = {
    name: rawTool.name,
    ...(rawTool.title ? { title: rawTool.title } : {}),
    description: rawTool.description ?? "",
    inputSchema: rawTool.inputSchema ?? { type: "object", properties: {} },
  };

  const { jsonBytes, estimatedTokens } = estimateTokensFromJson(modelPayload);
  const descriptionText = rawTool.description ?? "";
  const descriptionTokens = estimateTokensFromBytes(Buffer.byteLength(descriptionText, "utf8"));
  const schemaStats = analyzeSchemaDepth(rawTool.inputSchema);
  const schemaTokens = estimateTokensFromBytes(schemaStats.schemaBytes);
  const { hasUiResource, isAppOnly } = isAppOnlyTool(rawTool._meta);

  const truncatedDescription =
    descriptionText.length > 420
      ? descriptionText.slice(0, 417).trimEnd() + "…"
      : descriptionText;

  return {
    name: rawTool.name,
    title: rawTool.title,
    description: truncatedDescription,
    jsonBytes,
    estimatedTokens,
    descriptionTokens,
    schemaTokens,
    schemaStats,
    hasUiResource,
    isAppOnly,
    oversized: estimatedTokens > OVERSIZED_TOOL_TOKEN_THRESHOLD,
    alertCount: 0,
  };
}

/**
 * Build an instant static/unprobed report for config-only inventory mode.
 */
export function createStaticServerReport(config: DiscoveredServerConfig): ProbedServerReport {
  let probeStatus: ProbedServerReport["probeStatus"] = "unprobed";
  if (config.isSelf) {
    probeStatus = "skipped-self";
  } else if (config.disabled) {
    probeStatus = "disabled";
  } else if (config.transport !== "stdio") {
    probeStatus = "skipped-remote";
  }

  return {
    ...config,
    probeStatus,
    latencyMs: null,
    handshakeMs: null,
    tools: [],
    resources: [],
    toolCount: 0,
    modelVisibleToolCount: 0,
    appOnlyToolCount: 0,
    resourceCount: 0,
    totalJsonBytes: 0,
    estimatedTokens: 0,
    allToolsTokens: 0,
    oversizedToolCount: 0,
  };
}

export function buildReportFromRawTools(
  config: DiscoveredServerConfig,
  rawTools: RawMcpTool[],
  resources: ProbedResourceInfo[],
  meta: {
    latencyMs: number | null;
    handshakeMs?: number | null;
    serverVersion?: { name: string; version: string };
    probedAt?: string;
  }
): ProbedServerReport {
  const measuredTools = rawTools
    .map(measureToolInfo)
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens);

  let totalJsonBytes = 0;
  let estimatedTokens = 0;
  let allToolsTokens = 0;
  let modelVisibleToolCount = 0;
  let appOnlyToolCount = 0;
  let oversizedToolCount = 0;

  for (const tool of measuredTools) {
    allToolsTokens += tool.estimatedTokens;
    if (tool.isAppOnly) {
      appOnlyToolCount++;
    } else {
      modelVisibleToolCount++;
      estimatedTokens += tool.estimatedTokens;
      totalJsonBytes += tool.jsonBytes;
    }
    if (tool.oversized) {
      oversizedToolCount++;
    }
  }

  return {
    ...config,
    probeStatus: "ok",
    probedAt: meta.probedAt ?? new Date().toISOString(),
    latencyMs: meta.latencyMs,
    handshakeMs: meta.handshakeMs ?? null,
    serverVersion: meta.serverVersion,
    tools: measuredTools,
    resources,
    toolCount: measuredTools.length,
    modelVisibleToolCount,
    appOnlyToolCount,
    resourceCount: resources.length,
    totalJsonBytes,
    estimatedTokens,
    allToolsTokens,
    oversizedToolCount,
  };
}

function buildSafeChildEnv(extraEnv?: Record<string, string>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (typeof v === "string") {
      env[k] = v;
    }
  }
  if (extraEnv) {
    for (const [k, v] of Object.entries(extraEnv)) {
      env[k] = v;
    }
  }
  return env;
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  onTimeout: () => void
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => {
          onTimeout();
          reject(new Error(`Timed out after ${timeoutMs}ms`));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Connect to a stdio MCP server, measure startup + handshake latency,
 * collect `listTools()` and `listResources()`, compute per-tool token tax, and close cleanly.
 */
export async function probeStdioServer(
  config: DiscoveredServerConfig,
  launchSpec: ServerLaunchSpec | undefined,
  timeoutMs = DEFAULT_PROBE_TIMEOUT_MS
): Promise<ProbeServerResult> {
  if (config.isSelf) {
    return {
      report: {
        ...createStaticServerReport(config),
        probeStatus: "skipped-self",
        probeError: "Skipped self-probe to prevent recursion",
      },
      rawTools: [],
    };
  }

  if (config.disabled) {
    return {
      report: {
        ...createStaticServerReport(config),
        probeStatus: "disabled",
      },
      rawTools: [],
    };
  }

  if (config.transport !== "stdio" || !launchSpec?.command) {
    return {
      report: {
        ...createStaticServerReport(config),
        probeStatus: "skipped-remote",
      },
      rawTools: [],
    };
  }

  const startTime = performance.now();
  let timedOut = false;
  let stderrTail = "";

  const transport = new StdioClientTransport({
    command: launchSpec.command,
    args: launchSpec.args ?? [],
    env: buildSafeChildEnv(launchSpec.env),
    cwd: launchSpec.cwd,
    stderr: "pipe",
  });

  if (transport.stderr) {
    transport.stderr.on("data", (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      stderrTail = (stderrTail + text).slice(-600);
    });
  }

  const client = new Client(
    { name: "mcp-xray-prober", version: "1.0.0" },
    { capabilities: {} }
  );

  const safeClose = async (): Promise<void> => {
    try {
      await Promise.race([
        client.close(),
        new Promise<void>((resolve) => setTimeout(resolve, 600)),
      ]);
    } catch {
      // ignore close errors
    }
    try {
      await Promise.race([
        transport.close(),
        new Promise<void>((resolve) => setTimeout(resolve, 400)),
      ]);
    } catch {
      // ignore transport close errors
    }
  };

  try {
    const result = await withTimeout(
      (async () => {
        await client.connect(transport);
        const handshakeMs = Math.round(performance.now() - startTime);

        const toolsResponse = await client.listTools();
        const latencyMs = Math.round(performance.now() - startTime);

        let resources: ProbedResourceInfo[] = [];
        try {
          const resResponse = await client.listResources();
          resources = (resResponse.resources ?? []).map((r) => ({
            uri: r.uri,
            name: r.name,
            mimeType: r.mimeType,
            description: r.description,
          }));
        } catch {
          // Many MCP servers do not implement resources/list — treat gracefully as empty
          resources = [];
        }

        const serverVersionInfo = client.getServerVersion();
        const serverVersion = serverVersionInfo
          ? { name: serverVersionInfo.name, version: serverVersionInfo.version }
          : undefined;

        const rawTools: RawMcpTool[] = (toolsResponse.tools ?? []).map((t) => ({
          name: t.name,
          title: (t as { title?: string }).title,
          description: t.description ?? "",
          inputSchema: (t.inputSchema as Record<string, unknown> | undefined) ?? {
            type: "object",
            properties: {},
          },
          _meta: (t as { _meta?: Record<string, unknown> })._meta,
        }));

        const report = buildReportFromRawTools(config, rawTools, resources, {
          latencyMs,
          handshakeMs,
          serverVersion,
        });

        return { report, rawTools };
      })(),
      timeoutMs,
      () => {
        timedOut = true;
        void safeClose();
      }
    );

    return result;
  } catch (err) {
    const elapsedMs = Math.round(performance.now() - startTime);
    const errMsg = err instanceof Error ? err.message : String(err);
    const cleanStderr = stderrTail.trim().split(/\r?\n/).slice(-2).join(" | ");
    const combinedError =
      !timedOut && cleanStderr && !errMsg.includes(cleanStderr)
        ? `${errMsg} (${cleanStderr})`
        : errMsg;

    return {
      report: {
        ...createStaticServerReport(config),
        probeStatus: timedOut ? "timeout" : "error",
        probeError: combinedError.slice(0, 320),
        probedAt: new Date().toISOString(),
        latencyMs: elapsedMs,
      },
      rawTools: [],
    };
  } finally {
    await safeClose();
  }
}

export interface ProbeAllOptions {
  timeoutMs?: number;
  concurrency?: number;
}

/**
 * Probe all discovered stdio MCP servers with bounded concurrency.
 */
export async function probeAllStdioServers(
  configs: DiscoveredServerConfig[],
  launchSpecs: Map<string, ServerLaunchSpec>,
  options: ProbeAllOptions = {}
): Promise<{
  reports: ProbedServerReport[];
  rawToolsByServer: Map<string, RawMcpTool[]>;
}> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const concurrency = Math.max(1, Math.min(8, options.concurrency ?? 4));
  const reports: ProbedServerReport[] = new Array(configs.length);
  const rawToolsByServer = new Map<string, RawMcpTool[]>();

  let nextIdx = 0;

  const worker = async (): Promise<void> => {
    while (nextIdx < configs.length) {
      const idx = nextIdx++;
      const cfg = configs[idx];
      const spec = launchSpecs.get(cfg.id);
      const { report, rawTools } = await probeStdioServer(cfg, spec, timeoutMs);
      reports[idx] = report;
      if (rawTools.length > 0) {
        rawToolsByServer.set(cfg.id, rawTools);
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, configs.length) }, () => worker()));
  return { reports, rawToolsByServer };
}
