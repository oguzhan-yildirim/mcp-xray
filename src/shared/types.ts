export type AgentSource =
  | "antigravity"
  | "antigravity-plugin"
  | "claude"
  | "cursor"
  | "codex"
  | "project"
  | "custom";

export type ServerTransportKind = "stdio" | "http" | "sse" | "unknown";

export type ProbeStatus =
  | "unprobed"
  | "ok"
  | "timeout"
  | "error"
  | "skipped-self"
  | "skipped-remote"
  | "disabled";

export type Severity = "critical" | "high" | "medium" | "low";

export type AlertCategory =
  | "prompt-injection"
  | "hidden-unicode"
  | "tool-collision"
  | "oversized-schema";

export type HealthGrade = "A" | "B" | "C" | "D" | "F";

export type DashboardTab = "overview" | "diet" | "security" | "configs";

export interface ScannedLocation {
  agent: AgentSource;
  path: string;
  displayPath: string;
  exists: boolean;
  serverCount: number;
  error?: string;
}

export interface DiscoveredServerConfig {
  id: string;
  name: string;
  displayName: string;
  agent: AgentSource;
  pluginName?: string;
  projectScope?: string;
  configPath: string;
  rawConfigPath: string;
  transport: ServerTransportKind;
  command?: string;
  args?: string[];
  url?: string;
  envRedacted: Record<string, string>;
  headersRedacted: Record<string, string>;
  envKeys: string[];
  disabled: boolean;
  isSelf: boolean;
}

export interface SchemaDepthStats {
  maxDepth: number;
  propertyCount: number;
  requiredCount: number;
  nestedObjectCount: number;
  arrayCount: number;
  enumCount: number;
  descriptionChars: number;
  schemaBytes: number;
}

export interface ProbedToolInfo {
  name: string;
  title?: string;
  description: string;
  jsonBytes: number;
  estimatedTokens: number;
  descriptionTokens: number;
  schemaTokens: number;
  schemaStats: SchemaDepthStats;
  hasUiResource: boolean;
  isAppOnly: boolean;
  oversized: boolean;
  alertCount: number;
  maxSeverity?: Severity;
}

export interface ProbedResourceInfo {
  uri: string;
  name: string;
  mimeType?: string;
  description?: string;
}

export interface ProbedServerReport extends DiscoveredServerConfig {
  probeStatus: ProbeStatus;
  probeError?: string;
  probedAt?: string;
  latencyMs: number | null;
  handshakeMs?: number | null;
  serverVersion?: {
    name: string;
    version: string;
  };
  tools: ProbedToolInfo[];
  resources: ProbedResourceInfo[];
  toolCount: number;
  modelVisibleToolCount: number;
  appOnlyToolCount: number;
  resourceCount: number;
  totalJsonBytes: number;
  estimatedTokens: number;
  allToolsTokens: number;
  oversizedToolCount: number;
}

export interface SecurityFinding {
  id: string;
  category: AlertCategory;
  severity: Severity;
  ruleId: string;
  title: string;
  detail: string;
  remediation: string;
  serverId: string;
  serverName: string;
  agent: AgentSource;
  toolName: string;
  fieldPath: string;
  matchedSnippet: string;
  relatedServers?: string[];
}

export interface ToolCollision {
  kind: "exact" | "near";
  canonicalName: string;
  toolNames: string[];
  servers: Array<{
    serverId: string;
    serverName: string;
    agent: AgentSource;
    toolName: string;
  }>;
}

export interface DietRecommendation {
  id: string;
  kind:
    | "disable-heavy-server"
    | "trim-oversized-tool"
    | "deduplicate-server"
    | "resolve-collision";
  title: string;
  detail: string;
  serverIds: string[];
  estimatedSavingsTokens: number;
}

export interface DietSimulation {
  disabledServerIds: string[];
  currentTokens: number;
  simulatedTokens: number;
  savedTokens: number;
  savedPercent: number;
  contextWindow128kPctBefore: number;
  contextWindow128kPctAfter: number;
  contextWindow200kPctBefore: number;
  contextWindow200kPctAfter: number;
  session20TurnSavings: number;
  simulatedGrade: HealthGrade;
  simulatedScore: number;
  recommendedDisableIds: string[];
  recommendedSavingsTokens: number;
  recommendedSavingsPercent: number;
  recommendations: DietRecommendation[];
}

export interface GradeFactor {
  label: string;
  delta: number;
  detail: string;
}

export interface XRaySummary {
  totalServers: number;
  probedServers: number;
  stdioServers: number;
  remoteServers: number;
  totalTools: number;
  modelVisibleTools: number;
  oversizedTools: number;
  totalEstimatedTokens: number;
  totalJsonBytes: number;
  contextWindow128kPct: number;
  contextWindow200kPct: number;
  avgLatencyMs: number | null;
  maxLatencyMs: number | null;
  totalAlerts: number;
  criticalAlerts: number;
  highAlerts: number;
  mediumAlerts: number;
  lowAlerts: number;
  collisionCount: number;
  healthGrade: HealthGrade;
  healthScore: number;
  gradeFactors: GradeFactor[];
  agentsDetected: AgentSource[];
}

export interface XRaySnapshot {
  generatedAt: string;
  activeTab?: DashboardTab;
  summary: XRaySummary;
  servers: ProbedServerReport[];
  findings: SecurityFinding[];
  collisions: ToolCollision[];
  diet: DietSimulation;
  scannedLocations: ScannedLocation[];
  customConfigPath?: string;
}
