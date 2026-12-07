import crypto from "node:crypto";
import type { SecurityFinding, Severity, XRaySnapshot } from "../shared/types.js";

export type FailOnThreshold = Severity | "none";

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

const SECURITY_SEVERITY_SCORE: Record<Severity, string> = {
  critical: "9.5",
  high: "7.5",
  medium: "5.0",
  low: "2.5",
};

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string; markdown?: string };
  defaultConfiguration: { level: "error" | "warning" | "note" };
  properties: {
    tags: string[];
    precision: "high" | "medium";
    "security-severity": string;
  };
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
    };
    logicalLocations: Array<{
      name: string;
      fullyQualifiedName: string;
      kind: string;
    }>;
  }>;
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  properties: {
    severity: Severity;
    category: SecurityFinding["category"];
    serverName: string;
    agent: string;
    toolName: string;
    fieldPath: string;
    matchedSnippet: string;
  };
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
    properties: {
      healthGrade: string;
      healthScore: number;
      totalEstimatedTokens: number;
      totalServers: number;
      probedServers: number;
      generatedAt: string;
    };
  }>;
}

function toRuleName(ruleId: string, title: string): string {
  const cleaned = title.replace(/[^A-Za-z0-9]+/g, " ").trim();
  const pascal = cleaned
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");
  return pascal || ruleId.replace(/[^A-Za-z0-9]/g, "");
}

function normalizeArtifactUri(rawPath: string | undefined): string {
  if (!rawPath || rawPath === "inline") return "mcp-config.json";
  return rawPath
    .replace(/^~[\\/]/, "")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "");
}

function computeFingerprint(finding: SecurityFinding): string {
  const payload = [
    finding.ruleId,
    finding.serverName,
    finding.agent,
    finding.toolName,
    finding.fieldPath,
    finding.matchedSnippet,
  ].join("|");
  return crypto.createHash("sha256").update(payload).digest("hex").slice(0, 32);
}

/**
 * Convert an XRaySnapshot into a standards-compliant OASIS SARIF 2.1.0 log
 * suitable for GitHub Code Scanning (`github/codeql-action/upload-sarif`)
 * and enterprise security pipelines.
 */
export function buildSarifLog(snapshot: XRaySnapshot, version = "1.1.0"): SarifLog {
  const serverPathById = new Map<string, string>();
  for (const srv of snapshot.servers) {
    serverPathById.set(srv.id, srv.configPath);
  }

  const rulesMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of snapshot.findings) {
    if (!rulesMap.has(finding.ruleId)) {
      rulesMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: toRuleName(finding.ruleId, finding.title),
        shortDescription: { text: finding.title },
        fullDescription: { text: finding.detail },
        help: {
          text: finding.remediation,
          markdown: `**${finding.title}** (\`${finding.ruleId}\`)\n\n${finding.detail}\n\n**Remediation:** ${finding.remediation}`,
        },
        defaultConfiguration: {
          level: SARIF_LEVEL[finding.severity],
        },
        properties: {
          tags: ["security", "mcp", finding.category],
          precision: finding.category === "oversized-schema" ? "medium" : "high",
          "security-severity": SECURITY_SEVERITY_SCORE[finding.severity],
        },
      });
    }

    const artifactUri = normalizeArtifactUri(serverPathById.get(finding.serverId));
    const fqn = `${finding.agent}/${finding.serverName}/${finding.toolName}#${finding.fieldPath}`;

    results.push({
      ruleId: finding.ruleId,
      level: SARIF_LEVEL[finding.severity],
      message: {
        text: `[${finding.severity.toUpperCase()}] ${finding.title} in MCP server '${finding.serverName}' tool '${finding.toolName}' (${finding.fieldPath}): ${finding.detail} Snippet: ${finding.matchedSnippet}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: artifactUri },
          },
          logicalLocations: [
            {
              name: finding.toolName,
              fullyQualifiedName: fqn,
              kind: "function",
            },
          ],
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: computeFingerprint(finding),
      },
      properties: {
        severity: finding.severity,
        category: finding.category,
        serverName: finding.serverName,
        agent: finding.agent,
        toolName: finding.toolName,
        fieldPath: finding.fieldPath,
        matchedSnippet: finding.matchedSnippet,
      },
    });
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "MCP X-Ray",
            version,
            informationUri: "https://github.com/oguzhan-yildirim/mcp-xray",
            rules: [...rulesMap.values()],
          },
        },
        results,
        properties: {
          healthGrade: snapshot.summary.healthGrade,
          healthScore: snapshot.summary.healthScore,
          totalEstimatedTokens: snapshot.summary.totalEstimatedTokens,
          totalServers: snapshot.summary.totalServers,
          probedServers: snapshot.summary.probedServers,
          generatedAt: snapshot.generatedAt,
        },
      },
    ],
  };
}

export interface AuditPolicyOptions {
  failOn?: FailOnThreshold;
  maxTokens?: number;
}

export interface AuditPolicyResult {
  passed: boolean;
  exitCode: 0 | 2 | 3;
  reasons: string[];
  breachingFindings: SecurityFinding[];
  tokenBudgetExceeded: boolean;
}

export function parseFailOnThreshold(raw: string | undefined): FailOnThreshold {
  if (!raw) return "critical";
  const normalized = raw.trim().toLowerCase();
  if (
    normalized === "critical" ||
    normalized === "high" ||
    normalized === "medium" ||
    normalized === "low" ||
    normalized === "none"
  ) {
    return normalized;
  }
  throw new Error(
    `Invalid --fail-on value '${raw}'. Expected one of: critical, high, medium, low, none.`
  );
}

/**
 * Evaluate CI severity and token-budget policy gates against an XRaySnapshot.
 * Exit code 2 = security finding gate failed; exit code 3 = token budget exceeded.
 */
export function evaluateAuditPolicy(
  snapshot: XRaySnapshot,
  options: AuditPolicyOptions = {}
): AuditPolicyResult {
  const failOn = options.failOn ?? "critical";
  const reasons: string[] = [];

  let breachingFindings: SecurityFinding[] = [];
  if (failOn !== "none") {
    const minRank = SEVERITY_ORDER[failOn];
    breachingFindings = snapshot.findings.filter(
      (f) => SEVERITY_ORDER[f.severity] >= minRank
    );
    if (breachingFindings.length > 0) {
      reasons.push(
        `${breachingFindings.length} finding(s) at or above '${failOn}' severity threshold`
      );
    }
  }

  let tokenBudgetExceeded = false;
  if (
    typeof options.maxTokens === "number" &&
    Number.isFinite(options.maxTokens) &&
    options.maxTokens >= 0
  ) {
    if (snapshot.summary.totalEstimatedTokens > options.maxTokens) {
      tokenBudgetExceeded = true;
      reasons.push(
        `Context token tax (${snapshot.summary.totalEstimatedTokens.toLocaleString()} tok/turn) exceeds --max-tokens budget (${options.maxTokens.toLocaleString()})`
      );
    }
  }

  let exitCode: 0 | 2 | 3 = 0;
  if (breachingFindings.length > 0) {
    exitCode = 2;
  } else if (tokenBudgetExceeded) {
    exitCode = 3;
  }

  return {
    passed: exitCode === 0,
    exitCode,
    reasons,
    breachingFindings,
    tokenBudgetExceeded,
  };
}
