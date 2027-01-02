#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ACTION_ROOT = path.resolve(__dirname, "..");

const VALID_FAIL_ON = new Set(["critical", "high", "medium", "low", "none"]);

function readActionPackageMeta() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(ACTION_ROOT, "package.json"), "utf8"));
    return {
      name: typeof pkg.name === "string" ? pkg.name : "@oguzhan-yildirim/mcp-xray",
      version: typeof pkg.version === "string" ? pkg.version : "latest",
    };
  } catch {
    return { name: "@oguzhan-yildirim/mcp-xray", version: "latest" };
  }
}

function escapeGitHubAnnotation(text) {
  return String(text ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function escapeMarkdownCell(text) {
  return String(text ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

function writeGitHubOutput(outputs) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const lines = [];
  for (const [key, value] of Object.entries(outputs)) {
    const safeVal = String(value ?? "").replace(/[\r\n]+/g, " ");
    lines.push(`${key}=${safeVal}`);
  }
  fs.appendFileSync(outputPath, lines.join("\n") + "\n", "utf8");
}

function writeStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  fs.mkdirSync(path.dirname(path.resolve(summaryPath)), { recursive: true });
  fs.appendFileSync(summaryPath, markdown.trimEnd() + "\n\n", "utf8");
}

export function renderActionStepSummary(snapshot, meta) {
  const s = snapshot?.summary;
  const passed = meta.exitCode === 0;
  const statusBadge = passed ? "PASS" : `FAIL (exit code ${meta.exitCode})`;
  const lines = [];

  lines.push(`## MCP X-Ray Security & Token Audit — ${statusBadge}`);
  lines.push("");

  if (!s) {
    lines.push(`- **Status**: ${statusBadge}`);
    if (meta.sarifFile) lines.push(`- **SARIF 2.1.0 Report**: \`${meta.sarifFile}\``);
    if (meta.stderr) {
      lines.push("");
      lines.push("```text");
      lines.push(meta.stderr.trim());
      lines.push("```");
    }
    return lines.join("\n");
  }

  lines.push("| Metric | Value |");
  lines.push("| :--- | :--- |");
  lines.push(`| **Health Grade** | **${s.healthGrade}** (${s.healthScore}/100) |`);
  lines.push(
    `| **Context Token Tax** | **${s.totalEstimatedTokens.toLocaleString()} tok/turn** (${s.contextWindow128kPct}% of 128k · ${s.contextWindow200kPct}% of 200k) |`
  );
  lines.push(
    `| **Servers** | ${s.totalServers} discovered (${s.probedServers} probed · ${s.stdioServers} stdio · ${s.remoteServers} remote) |`
  );
  lines.push(
    `| **Tools** | ${s.modelVisibleTools} model-visible (${s.totalTools} total · ${s.oversizedTools} oversized >800 tok) |`
  );
  lines.push(
    `| **Security Alerts** | ${s.totalAlerts} total (${s.criticalAlerts} critical · ${s.highAlerts} high · ${s.mediumAlerts} medium · ${s.collisionCount} collision(s)) |`
  );
  lines.push(
    `| **Policy Gate** | \`fail-on=${meta.failOn}\`${meta.maxTokens !== undefined ? ` · \`max-tokens=${meta.maxTokens.toLocaleString()}\`` : ""} → **${statusBadge}** |`
  );
  if (meta.sarifFile) {
    lines.push(`| **SARIF 2.1.0 Report** | \`${meta.sarifFile}\` |`);
  }

  if (Array.isArray(snapshot.servers) && snapshot.servers.length > 0) {
    lines.push("");
    lines.push("### MCP Servers");
    lines.push("");
    lines.push("| Server | Source | Status | Token Tax | Tools | Latency |");
    lines.push("| :--- | :--- | :--- | ---: | ---: | ---: |");
    for (const srv of snapshot.servers.slice(0, 12)) {
      const tok = srv.probeStatus === "ok" ? `${srv.estimatedTokens.toLocaleString()} tok` : "—";
      const lat = srv.latencyMs !== null && srv.latencyMs !== undefined ? `${srv.latencyMs}ms` : "—";
      lines.push(
        `| \`${escapeMarkdownCell(srv.displayName)}\` | \`${escapeMarkdownCell(srv.agent)}\` | \`${escapeMarkdownCell(srv.probeStatus)}\` | ${tok} | ${srv.modelVisibleToolCount} | ${lat} |`
      );
    }
  }

  if (Array.isArray(snapshot.findings) && snapshot.findings.length > 0) {
    lines.push("");
    lines.push("### Security & Schema Findings");
    lines.push("");
    lines.push("| Severity | Rule | Server | Tool | Summary |");
    lines.push("| :--- | :--- | :--- | :--- | :--- |");
    for (const f of snapshot.findings.slice(0, 15)) {
      lines.push(
        `| **${String(f.severity).toUpperCase()}** | \`${escapeMarkdownCell(f.ruleId)}\` | \`${escapeMarkdownCell(f.serverName)}\` | \`${escapeMarkdownCell(f.toolName)}\` | ${escapeMarkdownCell(f.title)} |`
      );
    }
    if (snapshot.findings.length > 15) {
      lines.push("");
      lines.push(`_…and ${snapshot.findings.length - 15} more finding(s). Inspect the SARIF report for full details._`);
    }
  }

  if (snapshot.diet && snapshot.diet.recommendedSavingsTokens > 0) {
    lines.push("");
    lines.push(
      `> **Context Diet Opportunity:** Reclaim up to **${snapshot.diet.recommendedSavingsTokens.toLocaleString()} tokens/turn** (${snapshot.diet.recommendedSavingsPercent}%) by trimming oversized or high-risk MCP servers.`
    );
  }

  return lines.join("\n");
}

function tryParseJson(raw) {
  if (!raw || !raw.trim()) return null;
  try {
    return JSON.parse(raw);
  } catch {
    const start = raw.indexOf("{");
    const end = raw.lastIndexOf("}");
    if (start !== -1 && end > start) {
      try {
        return JSON.parse(raw.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

function runCliInvocation(cliArgs) {
  const spawnOpts = {
    encoding: "utf8",
    maxBuffer: 25 * 1024 * 1024,
    env: process.env,
  };

  // Tier 1: Explicit override or pre-built dist/server.js inside action checkout
  const overrideCli = process.env.MCP_XRAY_CLI?.trim();
  const bundledCli = path.join(ACTION_ROOT, "dist", "server.js");
  const localCli = overrideCli || (fs.existsSync(bundledCli) ? bundledCli : null);

  if (localCli) {
    return spawnSync(process.execPath, [localCli, ...cliArgs], spawnOpts);
  }

  // Tier 2: Fast pinned npx execution on fresh GitHub Actions checkout (dist/ is gitignored)
  const { name, version } = readActionPackageMeta();
  const npxCmd = process.platform === "win32" ? "npx.cmd" : "npx";
  const npxResult = spawnSync(npxCmd, ["--yes", `${name}@${version}`, ...cliArgs], spawnOpts);

  const isPolicyOrSuccess =
    npxResult.status === 0 || npxResult.status === 2 || npxResult.status === 3;
  if (isPolicyOrSuccess && tryParseJson(npxResult.stdout)) {
    return npxResult;
  }

  // Tier 3: Fallback build from source (supports unreleased branch/PR testing before npm publish)
  if (fs.existsSync(path.join(ACTION_ROOT, "src", "server", "index.ts"))) {
    console.log(
      `[mcp-xray-action] Falling back to building ${name}@${version} from action source checkout...`
    );
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const installRes = spawnSync(npmCmd, ["ci", "--no-audit", "--no-fund"], {
      cwd: ACTION_ROOT,
      encoding: "utf8",
      maxBuffer: 25 * 1024 * 1024,
    });
    if (installRes.status !== 0) {
      return installRes;
    }
    const buildRes = spawnSync(npmCmd, ["run", "build:server"], {
      cwd: ACTION_ROOT,
      encoding: "utf8",
      maxBuffer: 25 * 1024 * 1024,
    });
    if (buildRes.status !== 0) {
      return buildRes;
    }
    if (fs.existsSync(bundledCli)) {
      return spawnSync(process.execPath, [bundledCli, ...cliArgs], spawnOpts);
    }
  }

  return npxResult;
}

export function main() {
  const configPath = (process.env.INPUT_CONFIG ?? "").trim();
  const failOn = (process.env.INPUT_FAIL_ON ?? "high").trim().toLowerCase() || "high";
  const maxTokensRaw = (process.env.INPUT_MAX_TOKENS ?? "").trim();
  const rawSarifOut = process.env.INPUT_SARIF_OUT;
  const sarifOut = rawSarifOut === undefined ? "mcp-xray.sarif" : rawSarifOut.trim();
  const deferExit = process.env.MCP_XRAY_DEFER_EXIT === "1";

  if (!VALID_FAIL_ON.has(failOn)) {
    console.error(
      `[mcp-xray-action] Invalid 'fail-on' input '${failOn}'. Expected one of: critical, high, medium, low, none.`
    );
    writeGitHubOutput({ "sarif-file": "", "exit-code": "1", "health-grade": "", "total-tokens": "" });
    process.exitCode = 1;
    return;
  }

  let maxTokens;
  if (maxTokensRaw.length > 0) {
    const parsed = Number(maxTokensRaw);
    if (!Number.isFinite(parsed) || parsed < 0) {
      console.error(
        `[mcp-xray-action] Invalid 'max-tokens' input '${maxTokensRaw}'. Expected a non-negative integer.`
      );
      writeGitHubOutput({ "sarif-file": "", "exit-code": "1", "health-grade": "", "total-tokens": "" });
      process.exitCode = 1;
      return;
    }
    maxTokens = Math.floor(parsed);
  }

  if (configPath && !fs.existsSync(path.resolve(configPath))) {
    console.error(`[mcp-xray-action] Configured MCP config file not found: ${configPath}`);
    writeGitHubOutput({ "sarif-file": "", "exit-code": "1", "health-grade": "", "total-tokens": "" });
    process.exitCode = 1;
    return;
  }

  const cliArgs = ["audit", "--format=json", `--fail-on=${failOn}`];
  if (configPath) cliArgs.push(`--config=${configPath}`);
  if (maxTokens !== undefined) cliArgs.push(`--max-tokens=${maxTokens}`);
  if (sarifOut) cliArgs.push(`--sarif-out=${sarifOut}`);
  if (process.env.MCP_XRAY_HOME_DIR?.trim()) {
    cliArgs.push(`--home-dir=${process.env.MCP_XRAY_HOME_DIR.trim()}`);
  }
  if (process.env.MCP_XRAY_DATA_DIR?.trim()) {
    cliArgs.push(`--data-dir=${process.env.MCP_XRAY_DATA_DIR.trim()}`);
  }
  if (process.env.MCP_XRAY_PROJECT_DIR?.trim()) {
    cliArgs.push(`--project=${process.env.MCP_XRAY_PROJECT_DIR.trim()}`);
  }
  if (process.env.MCP_XRAY_TIMEOUT_MS?.trim()) {
    cliArgs.push(`--timeout=${process.env.MCP_XRAY_TIMEOUT_MS.trim()}`);
  }

  const res = runCliInvocation(cliArgs);
  const exitCode = typeof res.status === "number" ? res.status : 1;
  const snapshot = tryParseJson(res.stdout);
  const sarifGenerated = Boolean(sarifOut && fs.existsSync(path.resolve(sarifOut)));
  const reportedSarifFile = sarifGenerated ? sarifOut : "";

  const summaryMarkdown = renderActionStepSummary(snapshot, {
    exitCode,
    failOn,
    maxTokens,
    sarifFile: reportedSarifFile,
    stderr: res.stderr ?? "",
  });
  writeStepSummary(summaryMarkdown);

  writeGitHubOutput({
    "sarif-file": reportedSarifFile,
    "exit-code": String(exitCode),
    "health-grade": snapshot?.summary?.healthGrade ?? "",
    "total-tokens":
      snapshot?.summary?.totalEstimatedTokens !== undefined
        ? String(snapshot.summary.totalEstimatedTokens)
        : "",
  });

  if (snapshot?.summary) {
    const s = snapshot.summary;
    console.log(
      `MCP X-Ray Audit — Grade ${s.healthGrade} (${s.healthScore}/100) | ${s.totalEstimatedTokens.toLocaleString()} tok/turn | ${s.totalServers} server(s) (${s.probedServers} probed) | ${s.totalAlerts} alert(s) (${s.criticalAlerts} critical, ${s.highAlerts} high, ${s.mediumAlerts} medium)`
    );
    if (reportedSarifFile) {
      console.log(`SARIF 2.1.0 report written to: ${reportedSarifFile}`);
    }

    if (process.env.GITHUB_ACTIONS === "true" && Array.isArray(snapshot.findings)) {
      for (const f of snapshot.findings.slice(0, 20)) {
        const level = f.severity === "critical" || f.severity === "high" ? "error" : "warning";
        const title = escapeGitHubAnnotation(`MCP X-Ray [${f.ruleId}] ${f.title}`);
        const msg = escapeGitHubAnnotation(
          `${f.serverName} -> ${f.toolName} (${f.fieldPath}): ${f.detail}`
        );
        console.log(`::${level} title=${title}::${msg}`);
      }
    }
  } else if (res.stdout?.trim()) {
    console.log(res.stdout.trim());
  }

  if (res.stderr?.trim()) {
    console.error(res.stderr.trim());
  }

  if (exitCode === 2) {
    console.error(
      `[mcp-xray-action] Policy FAIL (exit code 2): security finding(s) met or exceeded fail-on='${failOn}'.`
    );
  } else if (exitCode === 3) {
    console.error(
      `[mcp-xray-action] Policy FAIL (exit code 3): MCP context token tax exceeded max-tokens=${maxTokens}.`
    );
  } else if (exitCode !== 0) {
    console.error(`[mcp-xray-action] Audit failed with unexpected exit code ${exitCode}.`);
  }

  const isKnownPolicyExit = exitCode === 0 || exitCode === 2 || exitCode === 3;
  process.exitCode = deferExit && isKnownPolicyExit ? 0 : exitCode;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main();
}
