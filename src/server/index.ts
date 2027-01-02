import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { XRayEngine } from "./engine.js";
import { VERSION, createMcpXRayServer, formatSnapshotMarkdown } from "./mcp-server.js";
import { buildSarifLog, evaluateAuditPolicy, parseFailOnThreshold } from "./sarif.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function parseCliFlags(argv: string[]): {
  command?: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
} {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (
          next &&
          !next.startsWith("-") &&
          [
            "data-dir",
            "data_dir",
            "app-html",
            "config",
            "project",
            "home-dir",
            "timeout",
            "format",
            "sarif-out",
            "fail-on",
            "max-tokens",
          ].includes(key)
        ) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === "-h") {
      flags.help = true;
    } else if (arg === "-v") {
      flags.version = true;
    } else {
      positionals.push(arg);
    }
  }

  return {
    command: positionals[0],
    positionals: positionals.slice(1),
    flags,
  };
}

function printHelp(): void {
  console.log(
    `
mcp-xray v${VERSION} — MCP Context Token Profiler, Latency Benchmark & Tool-Poisoning Auditor

Usage:
  mcp-xray                              Start MCP stdio server (Antigravity, Claude Code, Cursor, Codex)
  mcp-xray scan [--probe]               Discover MCP configs across all local AI coding agents
  mcp-xray probe <serverName|all>       Live-probe a stdio MCP server (latency, tools & per-tool token tax)
  mcp-xray audit [--no-probe]           Run Tool-Poisoning, Collision & Context Diet audit (Health Grade A–F)

Options:
  --probe              Live-probe eligible stdio MCP servers during 'scan'
  --no-probe           Audit using cached/static metadata without spawning stdio servers
  --timeout=<ms>       Strict per-server probe timeout in ms (default: 6000)
  --config=<path>      Additional JSON/JSONC or TOML MCP config file to inspect
  --project=<dir>      Project directory to inspect for .mcp.json (default: cwd)
  --home-dir=<dir>     Override home directory (useful for isolated audits/tests)
  --data-dir=<path>    Persistent cache/state directory (default: ~/.mcp-xray)
  --app-html=<path>    Custom path to built MCP App HTML
  --json               Print structured JSON output (for CI/scripting)
  --format=<fmt>       Audit output format: markdown | json | sarif (OASIS SARIF 2.1.0)
  --sarif              Shorthand for --format=sarif
  --sarif-out=<path>   Write SARIF 2.1.0 report to disk (compatible with GitHub Code Scanning)
  --fail-on=<sev>      CI exit code 2 threshold: critical | high | medium | low | none (default: critical)
  --max-tokens=<N>     CI context-budget gate: exit code 3 if total MCP token tax exceeds N
  --step-summary[=p]   Append Markdown audit summary to $GITHUB_STEP_SUMMARY (or path p)
  -h, --help           Show help
  -v, --version        Show version
`.trim()
  );
}

function getStringFlag(flags: Record<string, string | boolean>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const val = flags[key];
    if (typeof val === "string" && val.trim().length > 0) return val;
  }
  return undefined;
}

async function runCli(
  command: string,
  positionals: string[],
  flags: Record<string, string | boolean>,
  engine: XRayEngine
): Promise<void> {
  const asJson = flags.json === true;
  const timeoutRaw = getStringFlag(flags, "timeout");
  const timeoutMs = timeoutRaw ? Math.max(500, Math.min(15000, Number(timeoutRaw) || 6000)) : undefined;

  switch (command) {
    case "scan": {
      const snapshot = await engine.scan({
        probe: flags.probe === true,
        timeoutMs,
      });
      if (asJson) {
        console.log(JSON.stringify(snapshot, null, 2));
        return;
      }
      console.log("");
      console.log(formatSnapshotMarkdown(snapshot));
      console.log("");
      return;
    }

    case "probe": {
      const target = positionals[0];
      if (!target) {
        console.error("Usage: mcp-xray probe <serverName|all> [--timeout=6000] [--json]");
        process.exit(1);
      }

      if (target.toLowerCase() === "all") {
        const snapshot = await engine.probeAll({ timeoutMs });
        if (asJson) {
          console.log(JSON.stringify(snapshot, null, 2));
          return;
        }
        console.log("");
        console.log(formatSnapshotMarkdown(snapshot));
        console.log("");
        return;
      }

      const { target: report } = await engine.probeServer(target, { timeoutMs });
      if (asJson) {
        console.log(JSON.stringify(report, null, 2));
        return;
      }

      console.log(`\nMCP Server: ${report.displayName} [${report.agent}]`);
      console.log(`Config:     ${report.configPath}`);
      console.log(`Transport:  ${report.transport}`);
      console.log(`Status:     ${report.probeStatus}${report.probeError ? ` (${report.probeError})` : ""}`);
      if (report.latencyMs !== null) {
        console.log(
          `Latency:    ${report.latencyMs}ms${report.handshakeMs != null ? ` (handshake ${report.handshakeMs}ms)` : ""}`
        );
      }
      console.log(
        `Token Tax:  ${report.estimatedTokens.toLocaleString()} est. tokens/turn (${report.modelVisibleToolCount} visible tools, ${report.resourceCount} resources)`
      );
      if (report.tools.length > 0) {
        console.log("\nTools (heaviest first):");
        for (const t of report.tools) {
          const flagsList: string[] = [];
          if (t.isAppOnly) flagsList.push("app-only");
          if (t.oversized) flagsList.push("OVERSIZED");
          if (t.alertCount > 0) flagsList.push(`${t.alertCount} alert(s)`);
          const extra = flagsList.length > 0 ? `  [${flagsList.join(", ")}]` : "";
          console.log(
            `  ${String(t.estimatedTokens).padStart(5)} tok  ${t.name}  (depth ${t.schemaStats.maxDepth}, ${t.schemaStats.propertyCount} props)${extra}`
          );
        }
      }
      console.log("");
      return;
    }

    case "audit": {
      const shouldProbe = flags["no-probe"] !== true;
      const formatRaw = getStringFlag(flags, "format")?.toLowerCase();
      const outputFormat =
        flags.sarif === true
          ? "sarif"
          : formatRaw ?? (asJson ? "json" : "markdown");
      if (!["markdown", "json", "sarif"].includes(outputFormat)) {
        console.error(
          `Invalid --format value '${outputFormat}'. Expected one of: markdown, json, sarif.`
        );
        process.exit(1);
      }

      const failOn = parseFailOnThreshold(getStringFlag(flags, "fail-on"));
      const maxTokensRaw = getStringFlag(flags, "max-tokens");
      let maxTokens: number | undefined;
      if (maxTokensRaw !== undefined) {
        const parsedMax = Number(maxTokensRaw);
        if (!Number.isFinite(parsedMax) || parsedMax < 0) {
          console.error(`Invalid --max-tokens value '${maxTokensRaw}'. Expected a non-negative integer.`);
          process.exit(1);
        }
        maxTokens = Math.floor(parsedMax);
      }

      const snapshot = await engine.scan({
        probe: shouldProbe,
        timeoutMs,
        activeTab: "security",
      });

      const sarifOut = getStringFlag(flags, "sarif-out");
      const sarifLog =
        outputFormat === "sarif" || sarifOut ? buildSarifLog(snapshot, VERSION) : undefined;

      if (sarifOut && sarifLog) {
        const resolvedOut = path.resolve(sarifOut);
        fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
        fs.writeFileSync(resolvedOut, JSON.stringify(sarifLog, null, 2) + "\n", "utf8");
      }

      if (outputFormat === "sarif" && sarifLog) {
        console.log(JSON.stringify(sarifLog, null, 2));
      } else if (outputFormat === "json") {
        console.log(JSON.stringify(snapshot, null, 2));
      } else {
        console.log("");
        console.log(formatSnapshotMarkdown(snapshot));
        if (sarifOut) {
          console.log(`\nSARIF 2.1.0 report written to: ${path.resolve(sarifOut)}`);
        }
        console.log("");
      }

      const policy = evaluateAuditPolicy(snapshot, { failOn, maxTokens });

      const stepSummaryFlag = flags["step-summary"];
      const stepSummaryPath =
        typeof stepSummaryFlag === "string" && stepSummaryFlag.trim().length > 0
          ? stepSummaryFlag.trim()
          : stepSummaryFlag === true
            ? process.env.GITHUB_STEP_SUMMARY
            : undefined;
      if (stepSummaryPath) {
        const resolvedSummary = path.resolve(stepSummaryPath);
        fs.mkdirSync(path.dirname(resolvedSummary), { recursive: true });
        const statusLine = policy.passed
          ? `\n> **Policy Gate: PASS** (\`fail-on=${failOn}\`${maxTokens !== undefined ? `, max-tokens=${maxTokens.toLocaleString()}` : ""})\n`
          : `\n> **Policy Gate: FAIL** (exit code \`${policy.exitCode}\`) — ${policy.reasons.join("; ")}\n`;
        const sarifLine = sarifOut ? `\n- **SARIF 2.1.0 Report**: \`${sarifOut}\`\n` : "";
        fs.appendFileSync(
          resolvedSummary,
          `${formatSnapshotMarkdown(snapshot)}${sarifLine}${statusLine}\n`,
          "utf8"
        );
      }

      if (!policy.passed) {
        if (outputFormat === "markdown") {
          for (const reason of policy.reasons) {
            console.error(`[mcp-xray policy] FAIL: ${reason}`);
          }
        }
        process.exitCode = policy.exitCode;
      }
      return;
    }

    default:
      console.error(`Unknown command: ${command}`);
      printHelp();
      process.exit(1);
  }
}

async function main(): Promise<void> {
  const { command, positionals, flags } = parseCliFlags(process.argv.slice(2));

  if (flags.help) {
    printHelp();
    return;
  }
  if (flags.version) {
    console.log(VERSION);
    return;
  }

  const dataDir = getStringFlag(flags, "data-dir", "data_dir");
  const homeDir = getStringFlag(flags, "home-dir");
  const projectDir = getStringFlag(flags, "project");
  const customConfigPath = getStringFlag(flags, "config");

  if (command && command !== "serve") {
    const engine = new XRayEngine({
      dataDir,
      homeDir,
      projectDir: projectDir ?? process.cwd(),
      customConfigPath,
    });
    await runCli(command, positionals, flags, engine);
    return;
  }

  // Default: MCP stdio server mode
  const appHtmlPath =
    getStringFlag(flags, "app-html")
      ? path.resolve(getStringFlag(flags, "app-html")!)
      : path.resolve(__dirname, "app.html");

  const { server } = createMcpXRayServer({
    dataDir,
    homeDir,
    projectDir,
    customConfigPath,
    appHtmlPath,
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("[mcp-xray] Fatal error:", err instanceof Error ? err.message : err);
  process.exit(1);
});
