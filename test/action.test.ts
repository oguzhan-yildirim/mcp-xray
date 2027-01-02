import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { discoverMcpConfigs } from "../src/server/discovery.js";
import { VERSION } from "../src/server/mcp-server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const actionYmlPath = path.join(repoRoot, "action.yml");
const actionRunScript = path.join(repoRoot, "scripts/action-run.mjs");
const serverJs = path.join(repoRoot, "dist/server.js");
const mockFixtureServer = path.join(__dirname, "fixtures/mock-mcp-server.mjs");

function parseGitHubOutput(filePath: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!fs.existsSync(filePath)) return out;
  for (const line of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    const eq = line.indexOf("=");
    if (eq !== -1) {
      out[line.slice(0, eq)] = line.slice(eq + 1);
    }
  }
  return out;
}

function makeProjectFixture(): {
  root: string;
  homeDir: string;
  dataDir: string;
  projectDir: string;
  configPath: string;
} {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-xray-action-"));
  const homeDir = path.join(root, "home");
  const dataDir = path.join(root, "data");
  const projectDir = path.join(root, "project");
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(projectDir, { recursive: true });

  const configPath = path.join(projectDir, ".mcp.json");
  fs.writeFileSync(
    configPath,
    JSON.stringify(
      {
        mcpServers: {
          "mock-fixture": {
            command: process.execPath,
            args: [mockFixtureServer],
            env: { CI_SECRET_TOKEN: "must-stay-redacted-in-ci" },
          },
        },
      },
      null,
      2
    ),
    "utf8"
  );

  return { root, homeDir, dataDir, projectDir, configPath };
}

describe("MCP X-Ray Composite GitHub Action (action.yml & scripts/action-run.mjs)", () => {
  it("declares valid composite action.yml metadata, inputs, outputs, and safe env bindings", () => {
    const raw = fs.readFileSync(actionYmlPath, "utf8");

    expect(raw).toContain("name: 'MCP X-Ray Security & Token Audit'");
    expect(raw).toContain("using: 'composite'");
    expect(raw).toContain("scripts/action-run.mjs");

    // Required inputs & defaults
    for (const inputKey of [
      "config:",
      "fail-on:",
      "max-tokens:",
      "sarif-out:",
      "upload-sarif:",
      "node-version:",
    ]) {
      expect(raw).toContain(inputKey);
    }
    expect(raw).toContain("default: 'high'");
    expect(raw).toContain("default: 'mcp-xray.sarif'");
    expect(raw).toContain("default: 'false'");
    expect(raw).toContain("default: '22'");

    // Required outputs
    expect(raw).toContain("sarif-file:");
    expect(raw).toContain("exit-code:");
    expect(raw).toContain("steps.audit.outputs.sarif-file");
    expect(raw).toContain("steps.audit.outputs.exit-code");

    // Every composite run step must specify shell: bash and avoid direct ${{ inputs.* }} interpolation
    const runLines = raw.split(/\r?\n/).filter((l) => /^\s+run:/.test(l));
    expect(runLines.length).toBeGreaterThanOrEqual(2);
    for (const line of runLines) {
      expect(line).not.toContain("${{ inputs.");
    }
    expect(raw.match(/shell:\s*bash/g)?.length ?? 0).toBe(runLines.length);
  });

  it("deduplicates --config=.mcp.json against project .mcp.json (no double counting or false collisions)", () => {
    const fx = makeProjectFixture();
    try {
      const discovery = discoverMcpConfigs({
        homeDir: fx.homeDir,
        projectDir: fx.projectDir,
        customConfigPath: fx.configPath,
      });
      expect(discovery.servers).toHaveLength(1);
      expect(discovery.servers[0].name).toBe("mock-fixture");
    } finally {
      fs.rmSync(fx.root, { recursive: true, force: true });
    }
  });

  it("runs action-run.mjs with --config, --fail-on, SARIF 2.1.0 export, GITHUB_OUTPUT & GITHUB_STEP_SUMMARY", () => {
    const fx = makeProjectFixture();
    try {
      const ghOutput = path.join(fx.root, "github_output.txt");
      const ghSummary = path.join(fx.root, "github_summary.md");
      const sarifOut = path.join(fx.root, "out", "mcp-xray.sarif");

      // 1. Default fail-on=high breaches on poisoned mock-fixture -> exit code 2
      const failRun = spawnSync(process.execPath, [actionRunScript], {
        cwd: fx.projectDir,
        encoding: "utf8",
        env: {
          ...process.env,
          INPUT_CONFIG: fx.configPath,
          INPUT_FAIL_ON: "high",
          INPUT_MAX_TOKENS: "",
          INPUT_SARIF_OUT: sarifOut,
          GITHUB_OUTPUT: ghOutput,
          GITHUB_STEP_SUMMARY: ghSummary,
          GITHUB_ACTIONS: "true",
          MCP_XRAY_HOME_DIR: fx.homeDir,
          MCP_XRAY_DATA_DIR: fx.dataDir,
          MCP_XRAY_PROJECT_DIR: fx.projectDir,
          MCP_XRAY_CLI: serverJs,
        },
      });

      expect(failRun.status).toBe(2);
      expect(fs.existsSync(sarifOut)).toBe(true);
      const sarifJson = JSON.parse(fs.readFileSync(sarifOut, "utf8")) as {
        version: string;
        runs: Array<{ tool: { driver: { version: string } }; results: unknown[] }>;
      };
      expect(sarifJson.version).toBe("2.1.0");
      expect(sarifJson.runs[0].tool.driver.version).toBe(VERSION);
      expect(sarifJson.runs[0].results.length).toBeGreaterThanOrEqual(3);
      expect(fs.readFileSync(sarifOut, "utf8")).not.toContain("must-stay-redacted-in-ci");

      const outputs = parseGitHubOutput(ghOutput);
      expect(outputs["exit-code"]).toBe("2");
      expect(outputs["sarif-file"]).toBe(sarifOut);
      expect(outputs["health-grade"]).toBe("F");
      expect(Number(outputs["total-tokens"])).toBeGreaterThan(900);

      const summary = fs.readFileSync(ghSummary, "utf8");
      expect(summary).toContain("MCP X-Ray Security & Token Audit — FAIL (exit code 2)");
      expect(summary).toContain("mock-fixture");
      expect(summary).toContain("Security & Schema Findings");
      expect(summary).not.toContain("must-stay-redacted-in-ci");
      expect(failRun.stdout).toContain("::error title=MCP X-Ray");

      // 2. fail-on=none + strict max-tokens -> exit code 3
      const ghOutputBudget = path.join(fx.root, "github_output_budget.txt");
      const ghSummaryBudget = path.join(fx.root, "github_summary_budget.md");
      const budgetRun = spawnSync(process.execPath, [actionRunScript], {
        cwd: fx.projectDir,
        encoding: "utf8",
        env: {
          ...process.env,
          INPUT_CONFIG: fx.configPath,
          INPUT_FAIL_ON: "none",
          INPUT_MAX_TOKENS: "100",
          INPUT_SARIF_OUT: sarifOut,
          GITHUB_OUTPUT: ghOutputBudget,
          GITHUB_STEP_SUMMARY: ghSummaryBudget,
          MCP_XRAY_HOME_DIR: fx.homeDir,
          MCP_XRAY_DATA_DIR: fx.dataDir,
          MCP_XRAY_PROJECT_DIR: fx.projectDir,
          MCP_XRAY_CLI: serverJs,
        },
      });
      expect(budgetRun.status).toBe(3);
      expect(parseGitHubOutput(ghOutputBudget)["exit-code"]).toBe("3");
      expect(fs.readFileSync(ghSummaryBudget, "utf8")).toContain("FAIL (exit code 3)");

      // 3. fail-on=none + generous max-tokens -> exit code 0 (PASS)
      const ghOutputPass = path.join(fx.root, "github_output_pass.txt");
      const ghSummaryPass = path.join(fx.root, "github_summary_pass.md");
      const passRun = spawnSync(process.execPath, [actionRunScript], {
        cwd: fx.projectDir,
        encoding: "utf8",
        env: {
          ...process.env,
          INPUT_CONFIG: fx.configPath,
          INPUT_FAIL_ON: "none",
          INPUT_MAX_TOKENS: "50000",
          INPUT_SARIF_OUT: sarifOut,
          GITHUB_OUTPUT: ghOutputPass,
          GITHUB_STEP_SUMMARY: ghSummaryPass,
          MCP_XRAY_HOME_DIR: fx.homeDir,
          MCP_XRAY_DATA_DIR: fx.dataDir,
          MCP_XRAY_PROJECT_DIR: fx.projectDir,
          MCP_XRAY_CLI: serverJs,
        },
      });
      expect(passRun.status).toBe(0);
      expect(parseGitHubOutput(ghOutputPass)["exit-code"]).toBe("0");
      expect(fs.readFileSync(ghSummaryPass, "utf8")).toContain("PASS");

      // 4. Deferred exit mode (used by action.yml so upload-sarif runs before failing)
      const ghOutputDefer = path.join(fx.root, "github_output_defer.txt");
      const deferRun = spawnSync(process.execPath, [actionRunScript], {
        cwd: fx.projectDir,
        encoding: "utf8",
        env: {
          ...process.env,
          INPUT_CONFIG: fx.configPath,
          INPUT_FAIL_ON: "high",
          INPUT_SARIF_OUT: sarifOut,
          GITHUB_OUTPUT: ghOutputDefer,
          MCP_XRAY_DEFER_EXIT: "1",
          MCP_XRAY_HOME_DIR: fx.homeDir,
          MCP_XRAY_DATA_DIR: fx.dataDir,
          MCP_XRAY_PROJECT_DIR: fx.projectDir,
          MCP_XRAY_CLI: serverJs,
        },
      });
      expect(deferRun.status).toBe(0);
      expect(parseGitHubOutput(ghOutputDefer)["exit-code"]).toBe("2");
      expect(parseGitHubOutput(ghOutputDefer)["sarif-file"]).toBe(sarifOut);
    } finally {
      fs.rmSync(fx.root, { recursive: true, force: true });
    }
  });

  it("supports CLI --step-summary directly via mcp-xray audit", () => {
    const fx = makeProjectFixture();
    try {
      const summaryFile = path.join(fx.root, "cli_summary.md");
      const run = spawnSync(
        process.execPath,
        [
          serverJs,
          "audit",
          `--config=${fx.configPath}`,
          "--fail-on=none",
          "--step-summary",
          `--home-dir=${fx.homeDir}`,
          `--data-dir=${fx.dataDir}`,
          `--project=${fx.projectDir}`,
        ],
        {
          encoding: "utf8",
          env: { ...process.env, GITHUB_STEP_SUMMARY: summaryFile },
        }
      );

      expect(run.status).toBe(0);
      expect(fs.existsSync(summaryFile)).toBe(true);
      const md = fs.readFileSync(summaryFile, "utf8");
      expect(md).toContain("MCP X-Ray Report");
      expect(md).toContain("Policy Gate: PASS");
    } finally {
      fs.rmSync(fx.root, { recursive: true, force: true });
    }
  });
});
