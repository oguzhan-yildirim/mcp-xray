import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type {
  AgentSource,
  DiscoveredServerConfig,
  ScannedLocation,
  ServerTransportKind,
} from "../shared/types.js";

export const REDACTED_VALUE = "••••";

/**
 * Internal launch configuration kept strictly server-side for live probing.
 * Never serialized into MCP tool outputs, UI payloads, or CLI reports.
 */
export interface ServerLaunchSpec {
  id: string;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
}

export interface DiscoveryOptions {
  homeDir?: string;
  projectDir?: string;
  customConfigPath?: string;
}

export interface DiscoveryResult {
  servers: DiscoveredServerConfig[];
  launchSpecs: Map<string, ServerLaunchSpec>;
  scannedLocations: ScannedLocation[];
}

interface RawServerEntry {
  command?: unknown;
  args?: unknown;
  env?: unknown;
  url?: unknown;
  serverUrl?: unknown;
  httpUrl?: unknown;
  sseUrl?: unknown;
  headers?: unknown;
  http_headers?: unknown;
  env_http_headers?: unknown;
  disabled?: unknown;
  enabled?: unknown;
  type?: unknown;
  transport?: unknown;
  cwd?: unknown;
}

const SECRET_FLAG_RE =
  /^(--?(?:api[-_]?key|token|secret|password|passwd|auth|bearer|pat|access[-_]?key|client[-_]?secret)[=:])(.+)$/i;
const SENSITIVE_QUERY_KEY_RE =
  /^(api[-_]?key|key|token|access[-_]?token|secret|auth|password|sig|signature|bearer)$/i;

export function shortenHomePath(absPath: string, homeDir = os.homedir()): string {
  const normalizedHome = path.resolve(homeDir);
  const normalizedPath = path.resolve(absPath);
  if (normalizedPath === normalizedHome) return "~";
  if (normalizedPath.startsWith(normalizedHome + path.sep)) {
    return "~" + normalizedPath.slice(normalizedHome.length);
  }
  return normalizedPath;
}

/**
 * Redact all values in an env or headers map so secrets can never leak.
 */
export function redactRecord(obj: unknown): Record<string, string> {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return {};
  const result: Record<string, string> = {};
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    result[key] = REDACTED_VALUE;
  }
  return result;
}

export function extractStringRecord(obj: unknown): Record<string, string> {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return {};
  const result: Record<string, string> = {};
  for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
    if (typeof val === "string") {
      result[key] = val;
    } else if (typeof val === "number" || typeof val === "boolean") {
      result[key] = String(val);
    }
  }
  return result;
}

/**
 * Redact inline credentials or token query parameters in remote MCP URLs.
 */
export function redactUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = REDACTED_VALUE;
      parsed.password = "";
    }
    for (const [k] of parsed.searchParams) {
      if (SENSITIVE_QUERY_KEY_RE.test(k)) {
        parsed.searchParams.set(k, REDACTED_VALUE);
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl.replace(/([?&](?:api_?key|token|secret|key|auth)=)[^&#]+/gi, `$1${REDACTED_VALUE}`);
  }
}

/**
 * Redact secret-looking CLI arguments while keeping normal paths/flags readable.
 */
export function redactArgs(args: string[]): string[] {
  const out: string[] = [];
  let redactNext = false;
  for (const arg of args) {
    if (redactNext) {
      out.push(REDACTED_VALUE);
      redactNext = false;
      continue;
    }
    if (/^--?(?:api[-_]?key|token|secret|password|auth|bearer|pat|client[-_]?secret)$/i.test(arg)) {
      out.push(arg);
      redactNext = true;
      continue;
    }
    const flagMatch = arg.match(SECRET_FLAG_RE);
    if (flagMatch) {
      out.push(`${flagMatch[1]}${REDACTED_VALUE}`);
      continue;
    }
    if (/^(ghp_|gho_|github_pat_|sk-|xox[baprs]-|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{20,})/.test(arg)) {
      out.push(REDACTED_VALUE);
      continue;
    }
    out.push(arg);
  }
  return out;
}

/**
 * Expand ${PLUGIN_ROOT} and ${PLUGIN_DATA} variables in Antigravity plugin configs.
 */
export function expandPluginVars(
  value: string,
  pluginRoot?: string,
  pluginData?: string
): string {
  let out = value;
  if (pluginRoot) {
    out = out.replace(/\$\{PLUGIN_ROOT\}/g, pluginRoot);
  }
  if (pluginData) {
    out = out.replace(/\$\{PLUGIN_DATA\}/g, pluginData);
  }
  return out;
}

/**
 * Strip single-line //, block /* *\/ comments, and trailing commas for safe JSONC parsing.
 */
export function stripJsonComments(input: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (inLineComment) {
      if (ch === "\n" || ch === "\r") {
        inLineComment = false;
        out += ch;
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      } else if (ch === "\n") {
        out += "\n";
      }
      continue;
    }

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }

    out += ch;
  }

  // Strip trailing commas before ] or }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

export function parseJsonc(raw: string): unknown {
  return JSON.parse(stripJsonComments(raw));
}

/**
 * Lightweight, spec-faithful TOML parser focused on extracting Codex `[mcp_servers.<name>]`
 * and `[mcp_servers.<name>.env]` / `[mcp_servers.<name>.http_headers]` sections.
 */
function stripTomlInlineComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitTopLevel(input: string, delimiter: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  let depthBracket = 0;
  let depthBrace = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inDouble) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") inSingle = false;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
    } else if (ch === "'") {
      inSingle = true;
      current += ch;
    } else if (ch === "[") {
      depthBracket++;
      current += ch;
    } else if (ch === "]") {
      depthBracket = Math.max(0, depthBracket - 1);
      current += ch;
    } else if (ch === "{") {
      depthBrace++;
      current += ch;
    } else if (ch === "}") {
      depthBrace = Math.max(0, depthBrace - 1);
      current += ch;
    } else if (ch === delimiter && depthBracket === 0 && depthBrace === 0) {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.length > 0) parts.push(current);
  return parts;
}

function unquoteTomlKey(segment: string): string {
  const trimmed = segment.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) {
    try {
      return JSON.parse(trimmed) as string;
    } catch {
      return trimmed.slice(1, -1);
    }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function splitTomlPath(header: string): string[] {
  return splitTopLevel(header, ".")
    .map(unquoteTomlKey)
    .filter((s) => s.length > 0);
}

function parseTomlValue(rawVal: string): unknown {
  const val = rawVal.trim();
  if (val.length === 0) return "";
  if (val === "true") return true;
  if (val === "false") return false;
  if (/^[+-]?\d+(?:\.\d+)?$/.test(val)) return Number(val);

  if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
    try {
      return JSON.parse(val);
    } catch {
      return val.slice(1, -1);
    }
  }
  if (val.startsWith("'") && val.endsWith("'") && val.length >= 2) {
    return val.slice(1, -1);
  }

  if (val.startsWith("[") && val.endsWith("]")) {
    const inner = val.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ",")
      .map((item) => item.trim())
      .filter((item) => item.length > 0)
      .map((item) => parseTomlValue(item));
  }

  if (val.startsWith("{") && val.endsWith("}")) {
    const inner = val.slice(1, -1).trim();
    const obj: Record<string, unknown> = {};
    if (!inner) return obj;
    for (const pair of splitTopLevel(inner, ",")) {
      const trimmed = pair.trim();
      if (!trimmed) continue;
      const eqIdx = trimmed.indexOf("=");
      if (eqIdx === -1) continue;
      const k = unquoteTomlKey(trimmed.slice(0, eqIdx));
      const v = parseTomlValue(trimmed.slice(eqIdx + 1));
      obj[k] = v;
    }
    return obj;
  }

  return val;
}

export function parseCodexToml(tomlContent: string): Record<string, RawServerEntry> {
  const servers: Record<string, RawServerEntry> = {};
  const rawLines = tomlContent.split(/\r?\n/);

  // Rejoin multi-line arrays / inline tables cleanly
  const logicalLines: string[] = [];
  let accumulator = "";
  let openBrackets = 0;
  let openBraces = 0;

  const countDelims = (text: string): { brackets: number; braces: number } => {
    let b = 0;
    let br = 0;
    let inDouble = false;
    let inSingle = false;
    let escaped = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inDouble) {
        if (escaped) escaped = false;
        else if (ch === "\\") escaped = true;
        else if (ch === '"') inDouble = false;
      } else if (inSingle) {
        if (ch === "'") inSingle = false;
      } else if (ch === '"') {
        inDouble = true;
      } else if (ch === "'") {
        inSingle = true;
      } else if (ch === "[") {
        b++;
      } else if (ch === "]") {
        b--;
      } else if (ch === "{") {
        br++;
      } else if (ch === "}") {
        br--;
      }
    }
    return { brackets: b, braces: br };
  };

  for (const rawLine of rawLines) {
    const cleaned = stripTomlInlineComment(rawLine).trim();
    if (!cleaned) {
      if (openBrackets === 0 && openBraces === 0) continue;
      continue;
    }

    if (openBrackets > 0 || openBraces > 0) {
      accumulator += " " + cleaned;
      const d = countDelims(cleaned);
      openBrackets += d.brackets;
      openBraces += d.braces;
      if (openBrackets <= 0 && openBraces <= 0) {
        logicalLines.push(accumulator);
        accumulator = "";
        openBrackets = 0;
        openBraces = 0;
      }
      continue;
    }

    // Section headers like [mcp_servers.foo] shouldn't trigger array multiline tracking
    if (cleaned.startsWith("[") && cleaned.endsWith("]") && !cleaned.includes("=")) {
      logicalLines.push(cleaned);
      continue;
    }

    const d = countDelims(cleaned);
    if (d.brackets > 0 || d.braces > 0) {
      accumulator = cleaned;
      openBrackets = d.brackets;
      openBraces = d.braces;
    } else {
      logicalLines.push(cleaned);
    }
  }
  if (accumulator.trim()) {
    logicalLines.push(accumulator.trim());
  }

  let currentPath: string[] = [];

  for (const line of logicalLines) {
    if (line.startsWith("[") && line.endsWith("]") && !line.startsWith("[[")) {
      const inner = line.slice(1, -1).trim();
      currentPath = splitTomlPath(inner);
      if (currentPath[0] === "mcp_servers" && currentPath[1]) {
        const srvName = currentPath[1];
        if (!servers[srvName]) servers[srvName] = {};
      }
      continue;
    }

    if (line.startsWith("[[")) {
      currentPath = [];
      continue;
    }

    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;

    const rawKey = line.slice(0, eqIdx).trim();
    const rawVal = line.slice(eqIdx + 1).trim();
    const keyParts = splitTomlPath(rawKey);
    const fullPath = [...currentPath, ...keyParts];

    if (fullPath[0] !== "mcp_servers" || fullPath.length < 3) continue;

    const srvName = fullPath[1];
    if (!servers[srvName]) servers[srvName] = {};
    const entry = servers[srvName];
    const parsedVal = parseTomlValue(rawVal);

    if (fullPath.length === 3) {
      const field = fullPath[2];
      (entry as Record<string, unknown>)[field] = parsedVal;
    } else if (fullPath.length >= 4) {
      const subTable = fullPath[2];
      const subKey = fullPath.slice(3).join(".");
      const existing = (entry as Record<string, unknown>)[subTable];
      const mapObj: Record<string, unknown> =
        existing && typeof existing === "object" && !Array.isArray(existing)
          ? (existing as Record<string, unknown>)
          : {};
      mapObj[subKey] = parsedVal;
      (entry as Record<string, unknown>)[subTable] = mapObj;
    }
  }

  return servers;
}

function detectTransport(entry: RawServerEntry): {
  transport: ServerTransportKind;
  rawUrl?: string;
} {
  const urlCandidate =
    typeof entry.serverUrl === "string"
      ? entry.serverUrl
      : typeof entry.url === "string"
        ? entry.url
        : typeof entry.httpUrl === "string"
          ? entry.httpUrl
          : typeof entry.sseUrl === "string"
            ? entry.sseUrl
            : undefined;

  if (typeof entry.command === "string" && entry.command.trim().length > 0) {
    return { transport: "stdio" };
  }

  if (urlCandidate && urlCandidate.trim().length > 0) {
    const lowerType = String(entry.type ?? entry.transport ?? "").toLowerCase();
    if (lowerType === "sse" || typeof entry.sseUrl === "string" || /\/sse(\?|$)/i.test(urlCandidate)) {
      return { transport: "sse", rawUrl: urlCandidate };
    }
    return { transport: "http", rawUrl: urlCandidate };
  }

  return { transport: "unknown" };
}

export function isSelfServer(params: {
  name: string;
  displayName: string;
  pluginName?: string;
  command?: string;
  args?: string[];
}): boolean {
  const exactSelfName = /^mcp[-_]?xray$/i;
  if (params.pluginName && exactSelfName.test(params.pluginName.trim())) return true;
  if (exactSelfName.test(params.name.trim())) return true;
  if (/^mcp[-_]?xray(?:_|$)/i.test(params.displayName.trim())) return true;

  if (params.command) {
    const base = path.basename(params.command).toLowerCase();
    if (/^mcp[-_]?xray(?:\.(?:js|mjs|cjs|sh|cmd|exe))?$/.test(base)) return true;
  }

  if (params.args) {
    for (const arg of params.args) {
      const trimmed = arg.trim();
      if (!trimmed || trimmed.startsWith("-")) continue;
      // Match package specifiers (mcp-xray, github:owner/mcp-xray, @scope/mcp-xray)
      if (/^(?:github:[^/\s]+\/)?(?:@[^/\s]+\/)?mcp[-_]?xray(?:@[^\s]+)?$/i.test(trimmed)) {
        return true;
      }
      // Match binary or built dist/server.js entrypoints for mcp-xray
      const normalized = trimmed.replace(/\\/g, "/");
      if (/(?:^|\/)bin\/mcp[-_]?xray$/i.test(normalized)) return true;
      if (/(?:^|\/)mcp[-_]?xray\/dist\/server\.js$/i.test(normalized)) return true;
    }
  }

  return false;
}

function normalizeServerEntry(params: {
  name: string;
  entry: RawServerEntry;
  agent: AgentSource;
  rawConfigPath: string;
  homeDir: string;
  pluginName?: string;
  pluginRoot?: string;
  pluginData?: string;
  pluginDisabled?: boolean;
  projectScope?: string;
  usedIds: Set<string>;
}): { config: DiscoveredServerConfig; launchSpec: ServerLaunchSpec } {
  const { name, entry, agent, rawConfigPath, homeDir, pluginName, pluginRoot, pluginData } = params;

  const displayName = pluginName ? `${pluginName}_${name}` : name;
  const baseId = `${agent}:${params.projectScope ? path.basename(params.projectScope) + ":" : ""}${displayName}`;
  let id = baseId;
  let suffix = 2;
  while (params.usedIds.has(id)) {
    id = `${baseId}#${suffix++}`;
  }
  params.usedIds.add(id);

  const { transport, rawUrl } = detectTransport(entry);

  const resolvedCommand =
    typeof entry.command === "string"
      ? expandPluginVars(entry.command, pluginRoot, pluginData)
      : undefined;

  const rawArgs = Array.isArray(entry.args)
    ? entry.args
        .filter((a): a is string | number | boolean => typeof a === "string" || typeof a === "number" || typeof a === "boolean")
        .map((a) => expandPluginVars(String(a), pluginRoot, pluginData))
    : [];

  const rawEnv = extractStringRecord(entry.env);
  const expandedEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawEnv)) {
    expandedEnv[k] = expandPluginVars(v, pluginRoot, pluginData);
  }

  const mergedHeadersObj: Record<string, unknown> = {
    ...(entry.headers && typeof entry.headers === "object" ? (entry.headers as Record<string, unknown>) : {}),
    ...(entry.http_headers && typeof entry.http_headers === "object"
      ? (entry.http_headers as Record<string, unknown>)
      : {}),
    ...(entry.env_http_headers && typeof entry.env_http_headers === "object"
      ? (entry.env_http_headers as Record<string, unknown>)
      : {}),
  };

  const disabled =
    Boolean(params.pluginDisabled) ||
    entry.disabled === true ||
    entry.enabled === false;

  const self = isSelfServer({
    name,
    displayName,
    pluginName,
    command: resolvedCommand,
    args: rawArgs,
  });

  const config: DiscoveredServerConfig = {
    id,
    name,
    displayName,
    agent,
    pluginName,
    projectScope: params.projectScope ? shortenHomePath(params.projectScope, homeDir) : undefined,
    configPath: shortenHomePath(rawConfigPath, homeDir),
    rawConfigPath,
    transport,
    command: resolvedCommand,
    args: rawArgs.length > 0 ? redactArgs(rawArgs) : undefined,
    url: rawUrl ? redactUrl(rawUrl) : undefined,
    envRedacted: redactRecord(expandedEnv),
    headersRedacted: redactRecord(mergedHeadersObj),
    envKeys: Object.keys(expandedEnv),
    disabled,
    isSelf: self,
  };

  const launchSpec: ServerLaunchSpec = {
    id,
    command: resolvedCommand,
    args: rawArgs,
    env: Object.keys(expandedEnv).length > 0 ? expandedEnv : undefined,
    cwd: typeof entry.cwd === "string" ? expandPluginVars(entry.cwd, pluginRoot, pluginData) : pluginRoot,
  };

  return { config, launchSpec };
}

function readJsonMcpFile(
  filePath: string,
  agent: AgentSource,
  homeDir: string,
  usedIds: Set<string>,
  servers: DiscoveredServerConfig[],
  launchSpecs: Map<string, ServerLaunchSpec>,
  scannedLocations: ScannedLocation[],
  extra?: {
    pluginName?: string;
    pluginRoot?: string;
    pluginData?: string;
    pluginDisabled?: boolean;
    includeClaudeProjects?: boolean;
  }
): void {
  const displayPath = shortenHomePath(filePath, homeDir);
  if (!fs.existsSync(filePath)) {
    scannedLocations.push({
      agent,
      path: filePath,
      displayPath,
      exists: false,
      serverCount: 0,
    });
    return;
  }

  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = parseJsonc(raw) as Record<string, unknown> | null;
    if (!parsed || typeof parsed !== "object") {
      scannedLocations.push({
        agent,
        path: filePath,
        displayPath,
        exists: true,
        serverCount: 0,
      });
      return;
    }

    let foundCount = 0;

    const mcpServers =
      (parsed.mcpServers as Record<string, RawServerEntry> | undefined) ??
      (parsed.mcp_servers as Record<string, RawServerEntry> | undefined);

    if (mcpServers && typeof mcpServers === "object" && !Array.isArray(mcpServers)) {
      for (const [name, entry] of Object.entries(mcpServers)) {
        if (!entry || typeof entry !== "object") continue;
        const { config, launchSpec } = normalizeServerEntry({
          name,
          entry,
          agent,
          rawConfigPath: filePath,
          homeDir,
          pluginName: extra?.pluginName,
          pluginRoot: extra?.pluginRoot,
          pluginData: extra?.pluginData,
          pluginDisabled: extra?.pluginDisabled,
          usedIds,
        });
        servers.push(config);
        launchSpecs.set(config.id, launchSpec);
        foundCount++;
      }
    }

    // Claude Code stores project-scoped MCP servers inside ~/.claude.json -> projects[dir].mcpServers
    if (
      extra?.includeClaudeProjects &&
      parsed.projects &&
      typeof parsed.projects === "object" &&
      !Array.isArray(parsed.projects)
    ) {
      for (const [projPath, projObj] of Object.entries(parsed.projects as Record<string, unknown>)) {
        if (!projObj || typeof projObj !== "object") continue;
        const projMcp = (projObj as Record<string, unknown>).mcpServers;
        if (!projMcp || typeof projMcp !== "object" || Array.isArray(projMcp)) continue;
        for (const [name, entry] of Object.entries(projMcp as Record<string, RawServerEntry>)) {
          if (!entry || typeof entry !== "object") continue;
          const { config, launchSpec } = normalizeServerEntry({
            name,
            entry,
            agent,
            rawConfigPath: filePath,
            homeDir,
            projectScope: projPath,
            usedIds,
          });
          servers.push(config);
          launchSpecs.set(config.id, launchSpec);
          foundCount++;
        }
      }
    }

    scannedLocations.push({
      agent,
      path: filePath,
      displayPath,
      exists: true,
      serverCount: foundCount,
    });
  } catch (err) {
    scannedLocations.push({
      agent,
      path: filePath,
      displayPath,
      exists: true,
      serverCount: 0,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

function readTomlMcpFile(
  filePath: string,
  agent: AgentSource,
  homeDir: string,
  usedIds: Set<string>,
  servers: DiscoveredServerConfig[],
  launchSpecs: Map<string, ServerLaunchSpec>,
  scannedLocations: ScannedLocation[]
): void {
  const displayPath = shortenHomePath(filePath, homeDir);
  if (!fs.existsSync(filePath)) {
    scannedLocations.push({
      agent,
      path: filePath,
      displayPath,
      exists: false,
      serverCount: 0,
    });
    return;
  }

  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsedServers = parseCodexToml(raw);
    let foundCount = 0;

    for (const [name, entry] of Object.entries(parsedServers)) {
      const { config, launchSpec } = normalizeServerEntry({
        name,
        entry,
        agent,
        rawConfigPath: filePath,
        homeDir,
        usedIds,
      });
      servers.push(config);
      launchSpecs.set(config.id, launchSpec);
      foundCount++;
    }

    scannedLocations.push({
      agent,
      path: filePath,
      displayPath,
      exists: true,
      serverCount: foundCount,
    });
  } catch (err) {
    scannedLocations.push({
      agent,
      path: filePath,
      displayPath,
      exists: true,
      serverCount: 0,
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

function canonicalFilePath(filePath: string): string {
  const resolved = path.resolve(filePath);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

/**
 * Safely discover all MCP server configurations across Antigravity (global + plugins),
 * Claude Code, Cursor, Codex, optional project `.mcp.json`, and optional custom config path.
 */
export function discoverMcpConfigs(options: DiscoveryOptions = {}): DiscoveryResult {
  const homeDir = path.resolve(options.homeDir ?? os.homedir());
  const projectDir = options.projectDir ? path.resolve(options.projectDir) : undefined;
  const customCanonical = options.customConfigPath
    ? canonicalFilePath(options.customConfigPath)
    : undefined;
  const servers: DiscoveredServerConfig[] = [];
  const launchSpecs = new Map<string, ServerLaunchSpec>();
  const scannedLocations: ScannedLocation[] = [];
  const usedIds = new Set<string>();

  // 1. Antigravity global config (~/.gemini/config/mcp_config.json)
  readJsonMcpFile(
    path.join(homeDir, ".gemini", "config", "mcp_config.json"),
    "antigravity",
    homeDir,
    usedIds,
    servers,
    launchSpecs,
    scannedLocations
  );

  // 2. Antigravity installed plugin configs (~/.gemini/config/plugins/*/mcp_config.json)
  const pluginsRoot = path.join(homeDir, ".gemini", "config", "plugins");
  if (fs.existsSync(pluginsRoot)) {
    try {
      const entries = fs.readdirSync(pluginsRoot, { withFileTypes: true });
      for (const dirent of entries) {
        if (!dirent.isDirectory() && !dirent.isSymbolicLink()) continue;
        const pluginDir = path.join(pluginsRoot, dirent.name);
        const mcpConfigPath = path.join(pluginDir, "mcp_config.json");
        if (!fs.existsSync(mcpConfigPath)) continue;

        let pluginName = dirent.name;
        let pluginDisabled = false;
        const pluginJsonPath = path.join(pluginDir, "plugin.json");
        if (fs.existsSync(pluginJsonPath)) {
          try {
            const pJson = parseJsonc(fs.readFileSync(pluginJsonPath, "utf8")) as Record<
              string,
              unknown
            >;
            if (typeof pJson?.name === "string" && pJson.name.trim()) {
              pluginName = pJson.name.trim();
            }
            if (pJson?.disabled === true) {
              pluginDisabled = true;
            }
          } catch {
            // Fall back to directory name if plugin.json is invalid
          }
        }

        const pluginData = path.join(homeDir, ".gemini", "config", "plugin_data", dirent.name);
        readJsonMcpFile(
          mcpConfigPath,
          "antigravity-plugin",
          homeDir,
          usedIds,
          servers,
          launchSpecs,
          scannedLocations,
          {
            pluginName,
            pluginRoot: pluginDir,
            pluginData,
            pluginDisabled,
          }
        );
      }
    } catch {
      // Ignore unreadable plugin root
    }
  }

  // 3. Claude Code (~/.claude.json + ~/.claude/settings.json)
  readJsonMcpFile(
    path.join(homeDir, ".claude.json"),
    "claude",
    homeDir,
    usedIds,
    servers,
    launchSpecs,
    scannedLocations,
    { includeClaudeProjects: true }
  );

  readJsonMcpFile(
    path.join(homeDir, ".claude", "settings.json"),
    "claude",
    homeDir,
    usedIds,
    servers,
    launchSpecs,
    scannedLocations
  );

  // 4. Cursor (~/.cursor/mcp.json)
  readJsonMcpFile(
    path.join(homeDir, ".cursor", "mcp.json"),
    "cursor",
    homeDir,
    usedIds,
    servers,
    launchSpecs,
    scannedLocations
  );

  // 5. Codex (~/.codex/config.toml)
  readTomlMcpFile(
    path.join(homeDir, ".codex", "config.toml"),
    "codex",
    homeDir,
    usedIds,
    servers,
    launchSpecs,
    scannedLocations
  );

  // 6. Optional project-level .mcp.json (skip if identical to explicit customConfigPath)
  if (projectDir) {
    const projMcp = path.join(projectDir, ".mcp.json");
    if (fs.existsSync(projMcp)) {
      const projCanonical = canonicalFilePath(projMcp);
      if (!customCanonical || projCanonical !== customCanonical) {
        readJsonMcpFile(
          projMcp,
          "project",
          homeDir,
          usedIds,
          servers,
          launchSpecs,
          scannedLocations
        );
      }
    }
  }

  // 7. Optional custom config path (JSON/JSONC or TOML; deduplicated against already-scanned files)
  if (options.customConfigPath) {
    const resolvedCustom = path.resolve(options.customConfigPath);
    const alreadyScanned = scannedLocations.some(
      (loc) => loc.exists && canonicalFilePath(loc.path) === customCanonical
    );
    if (!alreadyScanned) {
      if (resolvedCustom.endsWith(".toml")) {
        readTomlMcpFile(
          resolvedCustom,
          "custom",
          homeDir,
          usedIds,
          servers,
          launchSpecs,
          scannedLocations
        );
      } else {
        readJsonMcpFile(
          resolvedCustom,
          "custom",
          homeDir,
          usedIds,
          servers,
          launchSpecs,
          scannedLocations
        );
      }
    }
  }

  return { servers, launchSpecs, scannedLocations };
}
