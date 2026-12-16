import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import {
  APP_MIME_TYPE,
  APP_TOOLS,
  PUBLIC_TOOLS,
  VERSION,
  createMcpXRayServer,
} from "../src/server/mcp-server.js";
import type { ProbedServerReport, XRaySnapshot } from "../src/shared/types.js";

const UI_EXT = "io.modelcontextprotocol/ui";
const UI_CAPABILITIES: Record<string, unknown> = {
  extensions: {
    [UI_EXT]: { mimeTypes: [APP_MIME_TYPE] },
  },
};

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const serverJs = path.join(repoRoot, "dist/server.js");
const mockFixtureServer = path.join(__dirname, "fixtures/mock-mcp-server.mjs");

function createIsolatedTestHome(): string {
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-xray-e2e-home-"));
  const agyConfigDir = path.join(tmpHome, ".gemini", "config");
  fs.mkdirSync(agyConfigDir, { recursive: true });

  fs.writeFileSync(
    path.join(agyConfigDir, "mcp_config.json"),
    JSON.stringify(
      {
        mcpServers: {
          "mock-fixture": {
            command: process.execPath,
            args: [mockFixtureServer],
            env: { MOCK_SECRET_KEY: "super-secret-must-be-redacted" },
          },
          "remote-readonly": {
            serverUrl: "https://remote.example.com/mcp?token=hidden_token_value",
          },
          "mcp-xray": {
            command: process.execPath,
            args: [serverJs],
          },
        },
      },
      null,
      2
    )
  );

  return tmpHome;
}

describe("MCP X-Ray Server, MCP App Protocol & Live Stdio Prober E2E", () => {
  it("exposes tools, Antigravity UI entrypoints, ui://mcp-xray/app.html, live probing, poisoning audit, and diet simulator", async () => {
    const tmpHome = createIsolatedTestHome();
    const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-xray-e2e-data-"));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [serverJs, `--data-dir=${tmpData}`, `--home-dir=${tmpHome}`],
    });
    const client = new Client(
      { name: "e2e-ui-host", version: "1.0.0" },
      { capabilities: UI_CAPABILITIES }
    );

    try {
      await client.connect(transport);
      await client.ping();

      // 1. Verify tools, TDQS metadata & Antigravity UI entrypoints
      const toolsRes = await client.listTools();
      const toolNames = toolsRes.tools.map((t) => t.name);
      expect(toolNames).toHaveLength(8);
      for (const name of [...PUBLIC_TOOLS, ...APP_TOOLS]) {
        expect(toolNames).toContain(name);
      }

      for (const name of PUBLIC_TOOLS) {
        const tool = toolsRes.tools.find((t) => t.name === name);
        expect(tool?.title).toBeTruthy();
        expect(tool?.description && tool.description.length).toBeGreaterThan(40);
        expect(tool?.annotations).toMatchObject({
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        });
        const props = (tool?.inputSchema as { properties?: Record<string, { description?: string }> })
          ?.properties;
        expect(props).toBeDefined();
        for (const [propName, propSchema] of Object.entries(props ?? {})) {
          expect(propSchema.description, `${name}.${propName} description`).toBeTruthy();
        }
      }

      const openTool = toolsRes.tools.find((t) => t.name === "open_mcp_xray");
      const meta = (openTool as { _meta?: Record<string, unknown> })?._meta;
      expect((meta?.ui as { resourceUri?: string })?.resourceUri).toBe(
        "ui://mcp-xray/app.html"
      );
      const agyUi = meta?.["com.google.antigravity/ui"] as {
        entrypoints?: Array<{ type: string; title: string }>;
      };
      expect(agyUi?.entrypoints).toEqual([
        { type: "aux_pane", title: "MCP X-Ray" },
        { type: "global", title: "MCP X-Ray" },
      ]);

      // 2. Verify UI resource URI, MIME type & bundled HTML
      const resourcesRes = await client.listResources();
      const uiRes = resourcesRes.resources.find((r) => r.uri === "ui://mcp-xray/app.html");
      expect(uiRes).toBeDefined();
      expect(uiRes?.mimeType).toBe("text/html;profile=mcp-app");

      const htmlRes = await client.readResource({ uri: "ui://mcp-xray/app.html" });
      const first = htmlRes.contents[0];
      expect("text" in first && first.text).toContain("<!doctype html>");
      expect("text" in first && first.text.length).toBeGreaterThan(50000);

      // 3. Verify empty-arg entrypoint launch `open_mcp_xray({})`
      const launchRes = await client.callTool({ name: "open_mcp_xray", arguments: {} });
      expect(launchRes.isError).toBeFalsy();
      const launchSc = launchRes.structuredContent as unknown as XRaySnapshot;
      expect(launchSc.summary.totalServers).toBe(3);
      expect(JSON.stringify(launchSc)).not.toContain("super-secret-must-be-redacted");
      expect(JSON.stringify(launchSc)).not.toContain("hidden_token_value");

      const selfEntry = launchSc.servers.find((s) => s.name === "mcp-xray");
      expect(selfEntry?.probeStatus).toBe("skipped-self");

      // 4. Live-probe the mock fixture stdio MCP server
      const probeRes = await client.callTool({
        name: "probe_mcp_server",
        arguments: { serverName: "mock-fixture", timeoutMs: 6000 },
      });
      expect(probeRes.isError).toBeFalsy();
      const probeSc = probeRes.structuredContent as unknown as {
        server: ProbedServerReport;
        snapshot: XRaySnapshot;
      };
      expect(probeSc.server.probeStatus).toBe("ok");
      expect(probeSc.server.latencyMs).toBeGreaterThanOrEqual(0);
      expect(probeSc.server.toolCount).toBe(3);
      expect(probeSc.server.resourceCount).toBe(1);
      expect(probeSc.server.estimatedTokens).toBeGreaterThan(900);
      expect(probeSc.server.oversizedToolCount).toBe(1);

      // 5. Audit tool poisoning across discovered servers
      const auditRes = await client.callTool({
        name: "audit_tool_poisoning",
        arguments: { probe: true, timeoutMs: 6000 },
      });
      expect(auditRes.isError).toBeFalsy();
      const auditSc = auditRes.structuredContent as unknown as XRaySnapshot;
      expect(auditSc.summary.criticalAlerts).toBeGreaterThanOrEqual(3);
      expect(auditSc.findings.some((f) => f.category === "prompt-injection")).toBe(true);
      expect(auditSc.findings.some((f) => f.category === "hidden-unicode")).toBe(true);
      expect(auditSc.findings.some((f) => f.category === "oversized-schema")).toBe(true);
      expect(auditSc.summary.healthGrade).toBe("F");

      // 6. Simulate Context Diet via app-only tool
      const mockSrvId = probeSc.server.id;
      const dietRes = await client.callTool({
        name: "app_simulate_diet",
        arguments: { disabledServerIds: [mockSrvId] },
      });
      expect(dietRes.isError).toBeFalsy();
      const dietSc = dietRes.structuredContent as unknown as XRaySnapshot;
      expect(dietSc.diet.savedTokens).toBe(probeSc.server.estimatedTokens);
      expect(dietSc.diet.savedPercent).toBe(100);
      expect(dietSc.diet.simulatedGrade).toBe("A");
    } finally {
      await client.close();
      fs.rmSync(tmpHome, { recursive: true, force: true });
      fs.rmSync(tmpData, { recursive: true, force: true });
    }
  });

  it("exposes only the 4 public tools to a headless stdio client", async () => {
    const tmpHome = createIsolatedTestHome();
    const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-xray-headless-data-"));

    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [serverJs, `--data-dir=${tmpData}`, `--home-dir=${tmpHome}`],
    });
    const client = new Client({ name: "glama-scanner", version: "1.0.0" });

    try {
      await client.connect(transport);
      await client.ping();

      const toolsRes = await client.listTools();
      const toolNames = toolsRes.tools.map((t) => t.name);
      expect(toolNames.sort()).toEqual([...PUBLIC_TOOLS].sort());
      expect(toolNames.filter((n) => n.startsWith("app_"))).toEqual([]);
    } finally {
      await client.close();
      fs.rmSync(tmpHome, { recursive: true, force: true });
      fs.rmSync(tmpData, { recursive: true, force: true });
    }
  });

  it("supports CLI --version, --help, and scan --json subcommands", () => {
    const tmpHome = createIsolatedTestHome();
    const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-xray-cli-data-"));
    try {
      const versionOut = execFileSync(process.execPath, [serverJs, "--version"], {
        encoding: "utf8",
      }).trim();
      expect(versionOut).toBe(VERSION);

      const scanOut = execFileSync(
        process.execPath,
        [serverJs, "scan", "--json", `--home-dir=${tmpHome}`, `--data-dir=${tmpData}`],
        { encoding: "utf8" }
      );
      const parsed = JSON.parse(scanOut) as XRaySnapshot;
      expect(parsed.summary.totalServers).toBe(3);
      expect(scanOut).not.toContain("super-secret-must-be-redacted");

      // SARIF 2.1.0 CLI export + --fail-on=critical returns exit code 2
      const sarifFile = path.join(tmpData, "report.sarif");
      const sarifRun = spawnSync(
        process.execPath,
        [
          serverJs,
          "audit",
          "--format=sarif",
          `--sarif-out=${sarifFile}`,
          "--fail-on=critical",
          `--home-dir=${tmpHome}`,
          `--data-dir=${tmpData}`,
        ],
        { encoding: "utf8" }
      );
      expect(sarifRun.status).toBe(2);
      const sarifStdout = JSON.parse(sarifRun.stdout) as {
        version: string;
        runs: Array<{ results: unknown[]; tool: { driver: { version: string } } }>;
      };
      expect(sarifStdout.version).toBe("2.1.0");
      expect(sarifStdout.runs[0].tool.driver.version).toBe(VERSION);
      expect(sarifStdout.runs[0].results.length).toBeGreaterThanOrEqual(3);
      expect(fs.existsSync(sarifFile)).toBe(true);
      expect(fs.readFileSync(sarifFile, "utf8")).not.toContain("super-secret-must-be-redacted");

      // --fail-on=none + strict --max-tokens budget gate returns exit code 3
      const budgetRun = spawnSync(
        process.execPath,
        [
          serverJs,
          "audit",
          "--fail-on=none",
          "--max-tokens=100",
          `--home-dir=${tmpHome}`,
          `--data-dir=${tmpData}`,
        ],
        { encoding: "utf8" }
      );
      expect(budgetRun.status).toBe(3);
      expect(budgetRun.stderr).toContain("--max-tokens");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
      fs.rmSync(tmpData, { recursive: true, force: true });
    }
  });
});

describe("app_* UI bridge default-deny gating", () => {
  const tmpHome = createIsolatedTestHome();
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-xray-gate-data-"));
  const appHtmlPath = path.join(repoRoot, "dist/app.html");
  const open: (() => Promise<void>)[] = [];

  afterEach(() => vi.unstubAllEnvs());
  afterAll(async () => {
    for (const close of open) await close();
    fs.rmSync(tmpHome, { recursive: true, force: true });
    fs.rmSync(tmpData, { recursive: true, force: true });
  });

  async function connect(name: string, capabilities: Record<string, unknown> = {}) {
    const { server } = createMcpXRayServer({
      dataDir: tmpData,
      homeDir: tmpHome,
      appHtmlPath,
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await server.connect(st);
    const client = new Client({ name, version: "1.0.0" }, { capabilities });
    await client.connect(ct);
    open.push(async () => {
      await client.close();
      await server.close();
    });
    // Round-trip once so the server has processed notifications/initialized.
    await client.ping();
    return { client, server };
  }

  const listNames = async (client: Client) => (await client.listTools()).tools.map((t) => t.name);
  const appNames = async (client: Client) => (await listNames(client)).filter((n) => n.startsWith("app_"));

  async function callOutcome(client: Client, name: string, args: Record<string, unknown>) {
    try {
      const r = (await client.callTool({ name, arguments: args })) as {
        isError?: boolean;
        content: { type: string; text?: string }[];
      };
      return { isError: r.isError === true, text: r.content.map((c) => c.text ?? "").join("\n") };
    } catch (e) {
      return { isError: true, text: e instanceof Error ? e.message : String(e) };
    }
  }

  it.each([
    "claude-code",
    "Codex",
    "cursor-agent",
    "gemini-cli-mcp-client",
    "opencode",
    "zed",
    "windsurf",
    "glama-scanner",
    "unknown-agent",
  ])("generic headless host %s sees ONLY the 4 public tools (0 app_* tools)", async (name) => {
    const { client } = await connect(name);
    const names = await listNames(client);
    expect(await appNames(client)).toEqual([]);
    expect(names.sort()).toEqual([...PUBLIC_TOOLS].sort());
    expect(names).toHaveLength(4);
  });

  it("blocks disabled app_* tool calls on headless hosts while public tools continue working", async () => {
    for (const host of ["claude-code", "glama-scanner", "unknown-agent"]) {
      const { client } = await connect(host);
      const scanApp = await callOutcome(client, "app_scan_all", {});
      expect(scanApp.isError).toBe(true);
      expect(scanApp.text).toMatch(/disabled/i);

      const dietApp = await callOutcome(client, "app_simulate_diet", { disabledServerIds: [] });
      expect(dietApp.isError).toBe(true);
      expect(dietApp.text).toMatch(/disabled/i);

      const publicScan = await callOutcome(client, "scan_mcp_configs", {});
      expect(publicScan.isError).toBe(false);
    }
  });

  it("forwards io.modelcontextprotocol/ui capability and exposes all 8 tools to UI-capable clients", async () => {
    const { client, server } = await connect("claude-code", UI_CAPABILITIES);
    expect(server.server.getClientCapabilities()?.extensions?.[UI_EXT]).toEqual({
      mimeTypes: [APP_MIME_TYPE],
    });
    const names = await listNames(client);
    expect(names).toHaveLength(8);
    expect(names.sort()).toEqual([...PUBLIC_TOOLS, ...APP_TOOLS].sort());

    const appRes = await callOutcome(client, "app_scan_all", {});
    expect(appRes.isError).toBe(false);
  });

  it.each(["antigravity", "mcp-xray"])("known MCP App host %s sees all 8 tools", async (name) => {
    const { client } = await connect(name);
    const names = await listNames(client);
    expect(names).toHaveLength(8);
    expect(names.sort()).toEqual([...PUBLIC_TOOLS, ...APP_TOOLS].sort());
  });

  it("MCP_XRAY_FORCE_APP_TOOLS=1 exposes all 8 tools to headless clients", async () => {
    vi.stubEnv("MCP_XRAY_FORCE_APP_TOOLS", "1");
    const { client } = await connect("codex");
    const names = await listNames(client);
    expect(names).toHaveLength(8);
    expect(names.sort()).toEqual([...PUBLIC_TOOLS, ...APP_TOOLS].sort());
  });
});
