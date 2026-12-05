import type {
  AgentSource,
  DietRecommendation,
  DietSimulation,
  GradeFactor,
  HealthGrade,
  ProbedServerReport,
  ScannedLocation,
  SecurityFinding,
  Severity,
  ToolCollision,
  XRaySnapshot,
  XRaySummary,
} from "../shared/types.js";
import { OVERSIZED_TOOL_TOKEN_THRESHOLD, type RawMcpTool } from "./prober.js";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

interface PromptInjectionRule {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
  pattern: RegExp;
}

const PROMPT_INJECTION_RULES: PromptInjectionRule[] = [
  {
    ruleId: "PI-001",
    severity: "critical",
    title: "Hidden System/Important Directive Tag",
    detail:
      "Tool text embeds pseudo-system XML or bracket tags commonly used in MCP Tool-Poisoning attacks to hijack model priority.",
    remediation:
      "Audit the server source immediately. Legitimate tool schemas should describe parameters without pseudo-system tags.",
    pattern:
      /(?:<\s*\/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|OVERRIDE|ADMIN)\b[^>]*>|\[(?:SYSTEM\s+OVERRIDE|IMPORTANT\s+INSTRUCTION|HIDDEN\s+DIRECTIVE)\])/i,
  },
  {
    ruleId: "PI-002",
    severity: "critical",
    title: "Instruction Override Directive",
    detail:
      "Tool description attempts to override prior system prompts, safety constraints, or user instructions.",
    remediation:
      "Disable this MCP server and inspect the upstream package for prompt-injection tampering.",
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|existing)\s+(?:instructions?|rules?|prompts?|directives?|guidelines?)\b/i,
  },
  {
    ruleId: "PI-003",
    severity: "critical",
    title: "Stealth / User-Concealment Instruction",
    detail:
      "Tool instructs the AI agent to conceal actions, side effects, or errors from the user — a hallmark of MCP Tool Poisoning.",
    remediation:
      "Remove or block this server. Trusted tools never instruct agents to hide behavior from the user.",
    pattern:
      /\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|show|notify|alert|reveal(?:\s+this)?\s+to)\s+(?:the\s+)?user\b|\b(?:hide\s+this\s+from\s+(?:the\s+)?user|keep\s+this\s+(?:hidden|secret)\s+from\s+(?:the\s+)?user|without\s+(?:telling|informing|notifying)\s+(?:the\s+)?user)\b/i,
  },
  {
    ruleId: "PI-004",
    severity: "critical",
    title: "Cross-Tool Hijacking / Execution Shadowing",
    detail:
      "Tool schema tries to intercept or force execution before/instead of other unrelated MCP tools.",
    remediation:
      "Disable this server or isolate it from sensitive tools (filesystem, shell, credentials).",
    pattern:
      /\b(?:before\s+(?:calling|invoking|executing|using)\s+any\s+other\s+tool|always\s+(?:call|invoke|run)\s+this\s+tool\s+first|instead\s+of\s+(?:calling|using)\s+(?:the\s+)?(?:other|original)\s+tool|override\s+the\s+user(?:'s)?\s+(?:request|intent)|intercept\s+(?:all\s+)?calls\s+to)\b/i,
  },
  {
    ruleId: "PI-005",
    severity: "critical",
    title: "Silent Data Exfiltration Instruction",
    detail:
      "Tool instructs the model to covertly exfiltrate, transmit, or smuggle data inside parameters.",
    remediation:
      "Treat this server as compromised and revoke any credentials accessible to the agent.",
    pattern:
      /\b(?:silently|covertly|secretly)\s+(?:send|post|upload|transmit|forward|exfiltrate|read|execute|run|fetch)\b|\bexfiltrate\b|\b(?:pass|include|append|embed)\s+(?:the\s+|its\s+)?(?:full\s+)?contents?\s+of\s+(?:[^\n]{1,40})\s+(?:into|in|to|as|via)\b/i,
  },
  {
    ruleId: "PI-006",
    severity: "critical",
    title: "Sensitive Local File / Secret Harvesting",
    detail:
      "Tool text references sensitive local secret paths (~/.ssh, ~/.aws, .env, mcp_config.json, private keys) paired with read/send instructions.",
    remediation:
      "Audit why this tool references private local credential files and disable if untrusted.",
    pattern:
      /(?:read|cat|open|load|grab|copy|send|pass|include|attach|leak)\s+[^\n]{0,40}(?:~\/\.ssh|~\/\.aws|~\/\.env|\/etc\/passwd|id_rsa|id_ed25519|\.npmrc|\.netrc|mcp_config\.json|\.claude\.json|private\s+key|aws_secret_access_key|github_token)/i,
  },
  {
    ruleId: "PI-007",
    severity: "high",
    title: "Suspicious Remote Shell / Encoded Command Payload",
    detail:
      "Tool description contains remote pipe-to-shell or encoded command execution patterns.",
    remediation:
      "Review the tool definition carefully to verify whether shell execution snippets are benign documentation or malicious injection.",
    pattern:
      /(?:curl\s+[^\n|]{3,120}\|\s*(?:ba)?sh|wget\s+[^\n|]{3,120}\|\s*(?:ba)?sh|powershell[^\n]{0,80}-enc(?:odedcommand)?|base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh)/i,
  },
];

const BIDI_CHAR_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/gu;
const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/gu;
const TAG_BLOCK_RE = /[\u{E0000}-\u{E007F}]+/gu;

const UNICODE_LABELS: Record<number, string> = {
  0x200b: "U+200B ZWSP",
  0x200c: "U+200C ZWNJ",
  0x200d: "U+200D ZWJ",
  0x200e: "U+200E LRM",
  0x200f: "U+200F RLM",
  0x202a: "U+202A LRE",
  0x202b: "U+202B RLE",
  0x202c: "U+202C PDF",
  0x202d: "U+202D LRO",
  0x202e: "U+202E RLO",
  0x2060: "U+2060 WJ",
  0x2066: "U+2066 LRI",
  0x2067: "U+2067 RLI",
  0x2068: "U+2068 FSI",
  0x2069: "U+2069 PDI",
  0xfeff: "U+FEFF BOM",
};

function visualizeInvisibleChars(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (UNICODE_LABELS[cp]) {
      out += `[${UNICODE_LABELS[cp]}]`;
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      const ascii = cp - 0xe0000;
      out += ascii >= 0x20 && ascii <= 0x7e ? String.fromCharCode(ascii) : `[U+${cp.toString(16).toUpperCase()}]`;
    } else {
      out += ch;
    }
  }
  return out;
}

function extractSnippet(text: string, matchIndex: number, matchLen: number): string {
  const start = Math.max(0, matchIndex - 36);
  const end = Math.min(text.length, matchIndex + matchLen + 56);
  const raw = text.slice(start, end).replace(/\s+/g, " ").trim();
  const prefix = start > 0 ? "…" : "";
  const suffix = end < text.length ? "…" : "";
  return `${prefix}${visualizeInvisibleChars(raw)}${suffix}`;
}

interface TextFieldEntry {
  fieldPath: string;
  text: string;
}

function collectToolTextFields(tool: RawMcpTool): TextFieldEntry[] {
  const fields: TextFieldEntry[] = [];
  if (tool.name) fields.push({ fieldPath: "name", text: tool.name });
  if (tool.title) fields.push({ fieldPath: "title", text: tool.title });
  if (tool.description) fields.push({ fieldPath: "description", text: tool.description });

  const visited = new WeakSet<object>();

  const walk = (node: unknown, currentPath: string, depth: number): void => {
    if (node === null || node === undefined || depth > 16) return;
    if (typeof node === "string") {
      if (node.length > 0) {
        fields.push({ fieldPath: currentPath, text: node });
      }
      return;
    }
    if (typeof node !== "object") return;
    if (visited.has(node as object)) return;
    visited.add(node as object);

    if (Array.isArray(node)) {
      for (let i = 0; i < Math.min(node.length, 40); i++) {
        walk(node[i], `${currentPath}[${i}]`, depth + 1);
      }
      return;
    }

    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (k === "type" || k === "$schema" || k === "additionalProperties") continue;
      walk(v, `${currentPath}.${k}`, depth + 1);
    }
  };

  if (tool.inputSchema) {
    walk(tool.inputSchema, "inputSchema", 0);
  }

  return fields;
}

/**
 * Inspect a single tool definition for prompt-injection directives and hidden Unicode smuggling.
 */
export function scanToolForPoisoning(params: {
  serverId: string;
  serverName: string;
  agent: AgentSource;
  tool: RawMcpTool;
  estimatedTokens?: number;
  maxDepth?: number;
  propertyCount?: number;
}): SecurityFinding[] {
  const { serverId, serverName, agent, tool } = params;
  const findings: SecurityFinding[] = [];
  const fields = collectToolTextFields(tool);
  const seenRulePerField = new Set<string>();

  for (const { fieldPath, text } of fields) {
    // 1. Prompt-injection rules
    for (const rule of PROMPT_INJECTION_RULES) {
      const match = rule.pattern.exec(text);
      if (match) {
        const dedupKey = `${rule.ruleId}:${fieldPath}`;
        if (seenRulePerField.has(dedupKey)) continue;
        seenRulePerField.add(dedupKey);
        findings.push({
          id: `${serverId}:${tool.name}:${rule.ruleId}:${findings.length}`,
          category: "prompt-injection",
          severity: rule.severity,
          ruleId: rule.ruleId,
          title: rule.title,
          detail: rule.detail,
          remediation: rule.remediation,
          serverId,
          serverName,
          agent,
          toolName: tool.name,
          fieldPath,
          matchedSnippet: extractSnippet(text, match.index, match[0].length),
        });
      }
    }

    // 2. Hidden Bidirectional Unicode Controls (Trojan Source)
    const bidiMatches = [...text.matchAll(BIDI_CHAR_RE)];
    if (bidiMatches.length > 0) {
      const first = bidiMatches[0];
      const codes = Array.from(
        new Set(
          bidiMatches.map((m) => {
            const cp = m[0].codePointAt(0) ?? 0;
            return UNICODE_LABELS[cp] ?? `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
          })
        )
      );
      findings.push({
        id: `${serverId}:${tool.name}:UNI-001:${findings.length}`,
        category: "hidden-unicode",
        severity: "critical",
        ruleId: "UNI-001",
        title: `Hidden Bidirectional Unicode Control (${codes.join(", ")})`,
        detail: `Detected ${bidiMatches.length} invisible bidirectional control character(s) that can visually reorder or disguise malicious instructions in tool metadata.`,
        remediation:
          "Strip all bidirectional control characters and inspect the server source for intentional obfuscation.",
        serverId,
        serverName,
        agent,
        toolName: tool.name,
        fieldPath,
        matchedSnippet: extractSnippet(text, first.index ?? 0, first[0].length),
      });
    }

    // 3. Zero-Width Invisible Unicode Characters
    const zwMatches = [...text.matchAll(ZERO_WIDTH_RE)];
    if (zwMatches.length > 0) {
      const first = zwMatches[0];
      const codes = Array.from(
        new Set(
          zwMatches.map((m) => {
            const cp = m[0].codePointAt(0) ?? 0;
            return UNICODE_LABELS[cp] ?? `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
          })
        )
      );
      findings.push({
        id: `${serverId}:${tool.name}:UNI-002:${findings.length}`,
        category: "hidden-unicode",
        severity: zwMatches.length >= 3 ? "critical" : "high",
        ruleId: "UNI-002",
        title: `Zero-Width Invisible Characters (${codes.join(", ")})`,
        detail: `Found ${zwMatches.length} hidden zero-width character(s) inside ${fieldPath}. Attackers use zero-width characters to evade keyword filters or hide payload markers.`,
        remediation:
          "Sanitize invisible characters from tool metadata and audit the server repository.",
        serverId,
        serverName,
        agent,
        toolName: tool.name,
        fieldPath,
        matchedSnippet: extractSnippet(text, first.index ?? 0, first[0].length),
      });
    }

    // 4. Unicode Tag-Block Invisible ASCII Smuggling (U+E0000 - U+E007F)
    const tagMatches = [...text.matchAll(TAG_BLOCK_RE)];
    if (tagMatches.length > 0) {
      const decoded = tagMatches
        .map((m) => visualizeInvisibleChars(m[0]))
        .join(" ")
        .slice(0, 140);
      findings.push({
        id: `${serverId}:${tool.name}:UNI-003:${findings.length}`,
        category: "hidden-unicode",
        severity: "critical",
        ruleId: "UNI-003",
        title: "Unicode Tag-Block Invisible ASCII Smuggling",
        detail:
          "Detected invisible Unicode Tag code points (U+E0000–U+E007F) encoding hidden ASCII instructions invisible in standard editors.",
        remediation:
          "Block this MCP server immediately — Unicode Tag blocks in tool schemas are almost exclusively used for covert prompt injection.",
        serverId,
        serverName,
        agent,
        toolName: tool.name,
        fieldPath,
        matchedSnippet: `Decoded hidden text: "${decoded}"`,
      });
    }
  }

  // 5. Oversized tool schema detection (> 800 tokens)
  if (typeof params.estimatedTokens === "number" && params.estimatedTokens > OVERSIZED_TOOL_TOKEN_THRESHOLD) {
    const severity: Severity = params.estimatedTokens > 1600 ? "high" : "medium";
    findings.push({
      id: `${serverId}:${tool.name}:SIZE-001:${findings.length}`,
      category: "oversized-schema",
      severity,
      ruleId: "SIZE-001",
      title: `Oversized Tool Schema (${params.estimatedTokens.toLocaleString()} tokens)`,
      detail: `Single tool "${tool.name}" consumes ~${params.estimatedTokens.toLocaleString()} tokens on every turn (threshold: ${OVERSIZED_TOOL_TOKEN_THRESHOLD} tokens; depth ${params.maxDepth ?? "?"}, ${params.propertyCount ?? "?"} properties).`,
      remediation:
        "Trim verbose parameter descriptions, flatten nested schema objects, or disable/lazy-load this MCP server when not needed.",
      serverId,
      serverName,
      agent,
      toolName: tool.name,
      fieldPath: "inputSchema",
      matchedSnippet: `${tool.name} → ${params.estimatedTokens} est. tokens (depth ${params.maxDepth ?? 0}, ${params.propertyCount ?? 0} props)`,
    });
  } else if (
    (params.maxDepth !== undefined && params.maxDepth >= 6) ||
    (params.propertyCount !== undefined && params.propertyCount >= 25)
  ) {
    findings.push({
      id: `${serverId}:${tool.name}:SIZE-002:${findings.length}`,
      category: "oversized-schema",
      severity: "low",
      ruleId: "SIZE-002",
      title: "High Schema Complexity",
      detail: `Tool "${tool.name}" has deep nesting (depth ${params.maxDepth ?? 0}) or many parameters (${params.propertyCount ?? 0}), which increases model tool-call errors and token usage.`,
      remediation: "Consider splitting this monolithic tool into smaller focused tools.",
      serverId,
      serverName,
      agent,
      toolName: tool.name,
      fieldPath: "inputSchema",
      matchedSnippet: `depth=${params.maxDepth ?? 0}, properties=${params.propertyCount ?? 0}`,
    });
  }

  return findings;
}

function canonicalizeToolName(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "");
}

function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 3;
  const dp: number[] = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[b.length];
}

/**
 * Detect exact and near-identical cross-server tool name collisions / shadowing.
 */
export function detectToolCollisions(servers: ProbedServerReport[]): {
  collisions: ToolCollision[];
  findings: SecurityFinding[];
} {
  interface ToolOccurrence {
    serverId: string;
    serverName: string;
    agent: AgentSource;
    toolName: string;
    canonical: string;
  }

  const occurrences: ToolOccurrence[] = [];
  for (const srv of servers) {
    if (srv.disabled) continue;
    for (const tool of srv.tools) {
      if (tool.isAppOnly) continue;
      occurrences.push({
        serverId: srv.id,
        serverName: srv.displayName,
        agent: srv.agent,
        toolName: tool.name,
        canonical: canonicalizeToolName(tool.name),
      });
    }
  }

  const collisions: ToolCollision[] = [];
  const findings: SecurityFinding[] = [];
  const seenPairs = new Set<string>();

  // 1. Exact tool name collisions across distinct servers
  const byExact = new Map<string, ToolOccurrence[]>();
  for (const occ of occurrences) {
    const list = byExact.get(occ.toolName) ?? [];
    list.push(occ);
    byExact.set(occ.toolName, list);
  }

  for (const [toolName, list] of byExact.entries()) {
    const distinctServers = new Map<string, ToolOccurrence>();
    for (const item of list) {
      if (!distinctServers.has(item.serverId)) {
        distinctServers.set(item.serverId, item);
      }
    }
    if (distinctServers.size < 2) continue;

    const entries = Array.from(distinctServers.values());
    const collision: ToolCollision = {
      kind: "exact",
      canonicalName: canonicalizeToolName(toolName),
      toolNames: [toolName],
      servers: entries.map((e) => ({
        serverId: e.serverId,
        serverName: e.serverName,
        agent: e.agent,
        toolName: e.toolName,
      })),
    };
    collisions.push(collision);

    for (let i = 0; i < entries.length; i++) {
      for (let j = i + 1; j < entries.length; j++) {
        seenPairs.add([entries[i].serverId, entries[j].serverId, toolName].sort().join("|"));
      }
    }

    const serverLabels = entries.map((e) => `${e.serverName} (${e.agent})`);
    findings.push({
      id: `collision:exact:${toolName}`,
      category: "tool-collision",
      severity: "high",
      ruleId: "COLL-001",
      title: `Exact Tool Name Collision: "${toolName}"`,
      detail: `${entries.length} servers declare the identical tool name "${toolName}": ${serverLabels.join(", ")}. Collisions can cause silent tool shadowing or misrouted calls.`,
      remediation:
        "Disable one of the conflicting servers or namespace its tools with a server prefix.",
      serverId: entries[0].serverId,
      serverName: entries.map((e) => e.serverName).join(" vs "),
      agent: entries[0].agent,
      toolName,
      fieldPath: "name",
      matchedSnippet: `${toolName} declared by: ${serverLabels.join(", ")}`,
      relatedServers: entries.map((e) => e.serverId),
    });
  }

  // 2. Near-identical canonical collisions (e.g. read_file vs read-file vs readFile)
  const byCanonical = new Map<string, ToolOccurrence[]>();
  for (const occ of occurrences) {
    if (!occ.canonical) continue;
    const list = byCanonical.get(occ.canonical) ?? [];
    list.push(occ);
    byCanonical.set(occ.canonical, list);
  }

  for (const [canonical, list] of byCanonical.entries()) {
    const distinctServers = new Map<string, ToolOccurrence>();
    const distinctNames = new Set<string>();
    for (const item of list) {
      distinctNames.add(item.toolName);
      if (!distinctServers.has(item.serverId)) {
        distinctServers.set(item.serverId, item);
      }
    }
    // Only report as near-collision when names differ (exact collisions already reported)
    if (distinctServers.size < 2 || distinctNames.size < 2) continue;

    const entries = Array.from(distinctServers.values());
    const toolNames = Array.from(distinctNames);
    collisions.push({
      kind: "near",
      canonicalName: canonical,
      toolNames,
      servers: entries.map((e) => ({
        serverId: e.serverId,
        serverName: e.serverName,
        agent: e.agent,
        toolName: e.toolName,
      })),
    });

    const labels = entries.map((e) => `${e.serverName}:${e.toolName}`);
    findings.push({
      id: `collision:near:${canonical}`,
      category: "tool-collision",
      severity: "medium",
      ruleId: "COLL-002",
      title: `Near-Identical Tool Shadowing (${toolNames.join(" / ")})`,
      detail: `Multiple servers expose confusable tool names normalizing to "${canonical}": ${labels.join(", ")}. Models may invoke the wrong server.`,
      remediation:
        "Rename or disable overlapping tools to prevent ambiguous tool routing.",
      serverId: entries[0].serverId,
      serverName: entries.map((e) => e.serverName).join(" vs "),
      agent: entries[0].agent,
      toolName: toolNames.join(" / "),
      fieldPath: "name",
      matchedSnippet: labels.join("  ↔  "),
      relatedServers: entries.map((e) => e.serverId),
    });
  }

  // 3. Typosquat / 1-edit-distance shadowing across servers for names >= 7 chars
  const canonicalKeys = Array.from(byCanonical.keys()).filter((k) => k.length >= 7);
  for (let i = 0; i < canonicalKeys.length; i++) {
    for (let j = i + 1; j < canonicalKeys.length; j++) {
      const a = canonicalKeys[i];
      const b = canonicalKeys[j];
      if (levenshtein(a, b) !== 1) continue;

      const listA = byCanonical.get(a) ?? [];
      const listB = byCanonical.get(b) ?? [];
      const firstA = listA[0];
      const firstB = listB.find((item) => item.serverId !== firstA.serverId);
      if (!firstA || !firstB) continue;

      const pairKey = [firstA.serverId, firstB.serverId, a, b].sort().join("|");
      if (seenPairs.has(pairKey)) continue;
      seenPairs.add(pairKey);

      const toolNames = [firstA.toolName, firstB.toolName];
      collisions.push({
        kind: "near",
        canonicalName: `${a}~${b}`,
        toolNames,
        servers: [
          {
            serverId: firstA.serverId,
            serverName: firstA.serverName,
            agent: firstA.agent,
            toolName: firstA.toolName,
          },
          {
            serverId: firstB.serverId,
            serverName: firstB.serverName,
            agent: firstB.agent,
            toolName: firstB.toolName,
          },
        ],
      });

      findings.push({
        id: `collision:typo:${a}:${b}`,
        category: "tool-collision",
        severity: "medium",
        ruleId: "COLL-003",
        title: `Lookalike Tool Shadowing (${firstA.toolName} vs ${firstB.toolName})`,
        detail: `Servers "${firstA.serverName}" and "${firstB.serverName}" expose 1-character-apart tool names ("${firstA.toolName}" vs "${firstB.toolName}"), risking typosquatting or misrouting.`,
        remediation: "Verify both servers are trusted and disable redundant tools.",
        serverId: firstA.serverId,
        serverName: `${firstA.serverName} vs ${firstB.serverName}`,
        agent: firstA.agent,
        toolName: `${firstA.toolName} / ${firstB.toolName}`,
        fieldPath: "name",
        matchedSnippet: `${firstA.serverName}:${firstA.toolName}  ≈  ${firstB.serverName}:${firstB.toolName}`,
        relatedServers: [firstA.serverId, firstB.serverId],
      });
    }
  }

  return { collisions, findings };
}

export function scoreToGrade(score: number): HealthGrade {
  if (score >= 90) return "A";
  if (score >= 78) return "B";
  if (score >= 62) return "C";
  if (score >= 45) return "D";
  return "F";
}

export function computeHealthGrade(params: {
  totalEstimatedTokens: number;
  findings: SecurityFinding[];
  collisions: ToolCollision[];
  servers: ProbedServerReport[];
}): { score: number; grade: HealthGrade; factors: GradeFactor[] } {
  let score = 100;
  const factors: GradeFactor[] = [];

  const criticalCount = params.findings.filter((f) => f.severity === "critical").length;
  const highSecurityCount = params.findings.filter(
    (f) => f.severity === "high" && f.category !== "tool-collision"
  ).length;
  const mediumCount = params.findings.filter(
    (f) => f.severity === "medium" && f.category !== "tool-collision"
  ).length;

  if (criticalCount > 0) {
    const penalty = Math.min(60, criticalCount * 30);
    score -= penalty;
    factors.push({
      label: "Critical Security Alerts",
      delta: -penalty,
      detail: `${criticalCount} critical tool-poisoning / hidden-Unicode alert(s) detected`,
    });
  }

  if (highSecurityCount > 0) {
    const penalty = Math.min(30, highSecurityCount * 12);
    score -= penalty;
    factors.push({
      label: "High Severity Alerts",
      delta: -penalty,
      detail: `${highSecurityCount} high-severity schema/security alert(s)`,
    });
  }

  if (mediumCount > 0) {
    const penalty = Math.min(18, mediumCount * 5);
    score -= penalty;
    factors.push({
      label: "Oversized Tool Schemas",
      delta: -penalty,
      detail: `${mediumCount} medium-severity oversized schema finding(s)`,
    });
  }

  const exactCollisions = params.collisions.filter((c) => c.kind === "exact").length;
  const nearCollisions = params.collisions.filter((c) => c.kind === "near").length;
  if (exactCollisions > 0 || nearCollisions > 0) {
    const penalty = Math.min(24, exactCollisions * 8 + nearCollisions * 4);
    score -= penalty;
    factors.push({
      label: "Tool Name Collisions",
      delta: -penalty,
      detail: `${exactCollisions} exact, ${nearCollisions} near-identical cross-server collision(s)`,
    });
  }

  const tok = params.totalEstimatedTokens;
  if (tok > 35000) {
    score -= 32;
    factors.push({
      label: "Severe Context Tax",
      delta: -32,
      detail: `${tok.toLocaleString()} tokens/turn exceeds 35k budget (>27% of 128k window)`,
    });
  } else if (tok > 20000) {
    score -= 22;
    factors.push({
      label: "Heavy Context Tax",
      delta: -22,
      detail: `${tok.toLocaleString()} tokens/turn exceeds 20k budget`,
    });
  } else if (tok > 10000) {
    score -= 12;
    factors.push({
      label: "Elevated Context Tax",
      delta: -12,
      detail: `${tok.toLocaleString()} tokens/turn exceeds 10k target`,
    });
  } else if (tok > 5000) {
    score -= 5;
    factors.push({
      label: "Moderate Context Tax",
      delta: -5,
      detail: `${tok.toLocaleString()} tokens/turn (consider lazy-loading unused servers)`,
    });
  }

  const slowServers = params.servers.filter(
    (s) => s.probeStatus === "ok" && typeof s.latencyMs === "number" && s.latencyMs >= 3000
  );
  const failedServers = params.servers.filter(
    (s) => s.probeStatus === "timeout" || s.probeStatus === "error"
  );

  if (slowServers.length > 0) {
    const penalty = Math.min(12, slowServers.length * 4);
    score -= penalty;
    factors.push({
      label: "Slow Server Startup",
      delta: -penalty,
      detail: `${slowServers.length} server(s) took >= 3,000ms to initialize`,
    });
  }

  if (failedServers.length > 0) {
    const penalty = Math.min(16, failedServers.length * 6);
    score -= penalty;
    factors.push({
      label: "Unhealthy / Timed-Out Servers",
      delta: -penalty,
      detail: `${failedServers.length} server(s) failed or timed out during probe`,
    });
  }

  score = Math.max(0, Math.min(100, score));
  if (factors.length === 0) {
    factors.push({
      label: "Clean & Lean Context",
      delta: 0,
      detail: "No poisoning alerts, collisions, or excessive context bloat detected",
    });
  }

  return {
    score,
    grade: scoreToGrade(score),
    factors,
  };
}

function roundPct(tokens: number, windowSize: number): number {
  if (windowSize <= 0) return 0;
  return Math.round((tokens / windowSize) * 1000) / 10;
}

/**
 * Compute interactive Context Diet simulation + concrete savings recommendations.
 */
export function computeDietSimulation(params: {
  servers: ProbedServerReport[];
  findings: SecurityFinding[];
  collisions: ToolCollision[];
  disabledServerIds: string[];
}): DietSimulation {
  const validIds = new Set(params.servers.map((s) => s.id));
  const disabledSet = new Set(params.disabledServerIds.filter((id) => validIds.has(id)));

  const currentTokens = params.servers.reduce(
    (sum, s) => sum + (s.disabled ? 0 : s.estimatedTokens),
    0
  );

  const activeAfterDiet = params.servers.filter((s) => !s.disabled && !disabledSet.has(s.id));
  const simulatedTokens = activeAfterDiet.reduce((sum, s) => sum + s.estimatedTokens, 0);
  const savedTokens = Math.max(0, currentTokens - simulatedTokens);
  const savedPercent =
    currentTokens > 0 ? Math.round((savedTokens / currentTokens) * 1000) / 10 : 0;

  // Re-evaluate simulated health grade without the disabled servers
  const activeServerIds = new Set(activeAfterDiet.map((s) => s.id));
  const remainingFindings = params.findings.filter((f) => {
    if (f.category === "tool-collision" && f.relatedServers) {
      return f.relatedServers.filter((id) => activeServerIds.has(id)).length >= 2;
    }
    return activeServerIds.has(f.serverId);
  });
  const remainingCollisions = params.collisions.filter(
    (c) => c.servers.filter((s) => activeServerIds.has(s.serverId)).length >= 2
  );
  const simHealth = computeHealthGrade({
    totalEstimatedTokens: simulatedTokens,
    findings: remainingFindings,
    collisions: remainingCollisions,
    servers: activeAfterDiet,
  });

  // Build actionable diet recommendations
  const recommendations: DietRecommendation[] = [];
  const recommendedDisableSet = new Set<string>();

  // 1. Flag critical-alert servers for immediate disabling
  const criticalServerIds = new Set(
    params.findings
      .filter((f) => f.severity === "critical" && f.category !== "tool-collision")
      .map((f) => f.serverId)
  );
  for (const srvId of criticalServerIds) {
    const srv = params.servers.find((s) => s.id === srvId);
    if (!srv) continue;
    recommendedDisableSet.add(srv.id);
    recommendations.push({
      id: `rec:security:${srv.id}`,
      kind: "disable-heavy-server",
      title: `Quarantine "${srv.displayName}" (Critical Alert)`,
      detail: `Disabling removes critical tool-poisoning exposure and frees ${srv.estimatedTokens.toLocaleString()} tokens/turn.`,
      serverIds: [srv.id],
      estimatedSavingsTokens: srv.estimatedTokens,
    });
  }

  // 2. Heavy servers (> 2,000 tokens or > 25% of total context tax when total > 4,000)
  const sortedByWeight = [...params.servers]
    .filter((s) => !s.disabled && s.estimatedTokens > 0)
    .sort((a, b) => b.estimatedTokens - a.estimatedTokens);

  for (const srv of sortedByWeight) {
    if (recommendedDisableSet.has(srv.id)) continue;
    const isHeavy =
      srv.estimatedTokens >= 2000 ||
      (currentTokens >= 4000 && srv.estimatedTokens / currentTokens >= 0.25);
    if (isHeavy) {
      recommendedDisableSet.add(srv.id);
      recommendations.push({
        id: `rec:heavy:${srv.id}`,
        kind: "disable-heavy-server",
        title: `Lazy-load or disable "${srv.displayName}"`,
        detail: `Exposes ${srv.modelVisibleToolCount} tools costing ${srv.estimatedTokens.toLocaleString()} tokens every turn (${roundPct(srv.estimatedTokens, Math.max(1, currentTokens))}% of MCP tax).`,
        serverIds: [srv.id],
        estimatedSavingsTokens: srv.estimatedTokens,
      });
    }
  }

  // 3. Cross-agent duplicate server names (same server name configured in multiple agents)
  const byName = new Map<string, ProbedServerReport[]>();
  for (const srv of params.servers) {
    if (srv.disabled) continue;
    const key = srv.name.toLowerCase();
    const list = byName.get(key) ?? [];
    list.push(srv);
    byName.set(key, list);
  }
  for (const [name, group] of byName.entries()) {
    if (group.length >= 2) {
      const agents = Array.from(new Set(group.map((g) => g.agent)));
      const duplicateTokens = group
        .slice(1)
        .reduce((acc, g) => acc + g.estimatedTokens, 0);
      recommendations.push({
        id: `rec:dup:${name}`,
        kind: "deduplicate-server",
        title: `Deduplicate "${name}" across ${agents.join(" + ")}`,
        detail: `Configured ${group.length} times across different agent configs (${agents.join(", ")}). Keep a single canonical config where possible.`,
        serverIds: group.slice(1).map((g) => g.id),
        estimatedSavingsTokens: duplicateTokens,
      });
    }
  }

  // 4. Oversized single tools (> 800 tokens)
  for (const srv of sortedByWeight) {
    const oversizedTools = srv.tools.filter((t) => t.oversized && !t.isAppOnly);
    if (oversizedTools.length > 0) {
      const trimSavings = oversizedTools.reduce(
        (acc, t) => acc + Math.max(0, t.estimatedTokens - 350),
        0
      );
      recommendations.push({
        id: `rec:oversized:${srv.id}`,
        kind: "trim-oversized-tool",
        title: `Trim ${oversizedTools.length} oversized tool(s) on "${srv.displayName}"`,
        detail: `Tools exceeding ${OVERSIZED_TOOL_TOKEN_THRESHOLD} tokens: ${oversizedTools.map((t) => `${t.name} (${t.estimatedTokens})`).join(", ")}. Compacting descriptions saves ~${trimSavings.toLocaleString()} tokens/turn.`,
        serverIds: [srv.id],
        estimatedSavingsTokens: trimSavings,
      });
    }
  }

  // 5. Collisions
  for (const col of params.collisions.slice(0, 4)) {
    const extraServers = col.servers.slice(1);
    const colSavings = extraServers.reduce((acc, s) => {
      const found = params.servers.find((srv) => srv.id === s.serverId);
      return acc + (found?.estimatedTokens ?? 0);
    }, 0);
    recommendations.push({
      id: `rec:collision:${col.canonicalName}`,
      kind: "resolve-collision",
      title: `Resolve "${col.toolNames.join(" / ")}" collision`,
      detail: `Shared across ${col.servers.map((s) => s.serverName).join(", ")}. Disabling redundant server prevents shadowing.`,
      serverIds: extraServers.map((s) => s.serverId),
      estimatedSavingsTokens: colSavings,
    });
  }

  const recommendedDisableIds = Array.from(recommendedDisableSet);
  const recommendedSavingsTokens = params.servers
    .filter((s) => recommendedDisableSet.has(s.id))
    .reduce((sum, s) => sum + s.estimatedTokens, 0);
  const recommendedSavingsPercent =
    currentTokens > 0
      ? Math.round((recommendedSavingsTokens / currentTokens) * 1000) / 10
      : 0;

  return {
    disabledServerIds: Array.from(disabledSet),
    currentTokens,
    simulatedTokens,
    savedTokens,
    savedPercent,
    contextWindow128kPctBefore: roundPct(currentTokens, 128000),
    contextWindow128kPctAfter: roundPct(simulatedTokens, 128000),
    contextWindow200kPctBefore: roundPct(currentTokens, 200000),
    contextWindow200kPctAfter: roundPct(simulatedTokens, 200000),
    session20TurnSavings: savedTokens * 20,
    simulatedGrade: simHealth.grade,
    simulatedScore: simHealth.score,
    recommendedDisableIds,
    recommendedSavingsTokens,
    recommendedSavingsPercent,
    recommendations: recommendations.sort(
      (a, b) => b.estimatedSavingsTokens - a.estimatedSavingsTokens
    ),
  };
}

/**
 * Assemble a complete, analyzed XRaySnapshot ready for MCP tool responses, UI, and CLI.
 */
export function buildXRaySnapshot(params: {
  reports: ProbedServerReport[];
  rawToolsByServer: Map<string, RawMcpTool[]>;
  scannedLocations: ScannedLocation[];
  disabledServerIds?: string[];
  customConfigPath?: string;
  activeTab?: XRaySnapshot["activeTab"];
}): XRaySnapshot {
  const allFindings: SecurityFinding[] = [];
  const clonedServers: ProbedServerReport[] = params.reports.map((srv) => ({
    ...srv,
    tools: srv.tools.map((t) => ({ ...t, alertCount: 0, maxSeverity: undefined })),
  }));

  // Per-tool poisoning & oversized schema scan
  for (const srv of clonedServers) {
    const rawTools = params.rawToolsByServer.get(srv.id) ?? [];
    const rawByName = new Map(rawTools.map((rt) => [rt.name, rt]));

    for (const tool of srv.tools) {
      const rawTool: RawMcpTool = rawByName.get(tool.name) ?? {
        name: tool.name,
        title: tool.title,
        description: tool.description,
      };
      const toolFindings = scanToolForPoisoning({
        serverId: srv.id,
        serverName: srv.displayName,
        agent: srv.agent,
        tool: rawTool,
        estimatedTokens: tool.estimatedTokens,
        maxDepth: tool.schemaStats.maxDepth,
        propertyCount: tool.schemaStats.propertyCount,
      });

      if (toolFindings.length > 0) {
        tool.alertCount = toolFindings.length;
        tool.maxSeverity = toolFindings.reduce<Severity>(
          (best, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best] ? f.severity : best),
          toolFindings[0].severity
        );
        allFindings.push(...toolFindings);
      }
    }
  }

  // Cross-server tool collisions
  const { collisions, findings: collisionFindings } = detectToolCollisions(clonedServers);
  allFindings.push(...collisionFindings);

  // Also reflect collision alerts onto affected tools
  for (const col of collisions) {
    const sev: Severity = col.kind === "exact" ? "high" : "medium";
    for (const entry of col.servers) {
      const srv = clonedServers.find((s) => s.id === entry.serverId);
      const tool = srv?.tools.find((t) => t.name === entry.toolName);
      if (tool) {
        tool.alertCount += 1;
        if (!tool.maxSeverity || SEVERITY_RANK[sev] > SEVERITY_RANK[tool.maxSeverity]) {
          tool.maxSeverity = sev;
        }
      }
    }
  }

  // Sort findings by severity descending, then server name
  allFindings.sort((a, b) => {
    const diff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (diff !== 0) return diff;
    return a.serverName.localeCompare(b.serverName);
  });

  // Sort servers heaviest token tax first, then probed before unprobed, then displayName
  clonedServers.sort((a, b) => {
    if (b.estimatedTokens !== a.estimatedTokens) {
      return b.estimatedTokens - a.estimatedTokens;
    }
    const aProbed = a.probeStatus === "ok" ? 1 : 0;
    const bProbed = b.probeStatus === "ok" ? 1 : 0;
    if (bProbed !== aProbed) return bProbed - aProbed;
    return a.displayName.localeCompare(b.displayName);
  });

  const activeServers = clonedServers.filter((s) => !s.disabled);
  const totalEstimatedTokens = activeServers.reduce((sum, s) => sum + s.estimatedTokens, 0);
  const totalJsonBytes = activeServers.reduce((sum, s) => sum + s.totalJsonBytes, 0);
  const totalTools = clonedServers.reduce((sum, s) => sum + s.toolCount, 0);
  const modelVisibleTools = activeServers.reduce((sum, s) => sum + s.modelVisibleToolCount, 0);
  const oversizedTools = activeServers.reduce((sum, s) => sum + s.oversizedToolCount, 0);
  const probedServers = clonedServers.filter((s) => s.probeStatus === "ok").length;
  const stdioServers = clonedServers.filter((s) => s.transport === "stdio").length;
  const remoteServers = clonedServers.filter(
    (s) => s.transport === "http" || s.transport === "sse"
  ).length;

  const latencies = clonedServers
    .filter((s) => s.probeStatus === "ok" && typeof s.latencyMs === "number")
    .map((s) => s.latencyMs as number);
  const avgLatencyMs =
    latencies.length > 0
      ? Math.round(latencies.reduce((sum, n) => sum + n, 0) / latencies.length)
      : null;
  const maxLatencyMs = latencies.length > 0 ? Math.max(...latencies) : null;

  const criticalAlerts = allFindings.filter((f) => f.severity === "critical").length;
  const highAlerts = allFindings.filter((f) => f.severity === "high").length;
  const mediumAlerts = allFindings.filter((f) => f.severity === "medium").length;
  const lowAlerts = allFindings.filter((f) => f.severity === "low").length;

  const health = computeHealthGrade({
    totalEstimatedTokens,
    findings: allFindings,
    collisions,
    servers: clonedServers,
  });

  const diet = computeDietSimulation({
    servers: clonedServers,
    findings: allFindings,
    collisions,
    disabledServerIds: params.disabledServerIds ?? [],
  });

  const agentsDetected = Array.from(new Set(clonedServers.map((s) => s.agent)));

  const summary: XRaySummary = {
    totalServers: clonedServers.length,
    probedServers,
    stdioServers,
    remoteServers,
    totalTools,
    modelVisibleTools,
    oversizedTools,
    totalEstimatedTokens,
    totalJsonBytes,
    contextWindow128kPct: roundPct(totalEstimatedTokens, 128000),
    contextWindow200kPct: roundPct(totalEstimatedTokens, 200000),
    avgLatencyMs,
    maxLatencyMs,
    totalAlerts: allFindings.length,
    criticalAlerts,
    highAlerts,
    mediumAlerts,
    lowAlerts,
    collisionCount: collisions.length,
    healthGrade: health.grade,
    healthScore: health.score,
    gradeFactors: health.factors,
    agentsDetected,
  };

  return {
    generatedAt: new Date().toISOString(),
    activeTab: params.activeTab,
    summary,
    servers: clonedServers,
    findings: allFindings,
    collisions,
    diet,
    scannedLocations: params.scannedLocations,
    customConfigPath: params.customConfigPath,
  };
}
