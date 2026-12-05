import type {
  DashboardTab,
  DiscoveredServerConfig,
  ProbedServerReport,
  XRaySnapshot,
} from "../shared/types.js";
import { buildXRaySnapshot } from "./analyzer.js";
import {
  discoverMcpConfigs,
  type DiscoveryResult,
  type ServerLaunchSpec,
} from "./discovery.js";
import {
  buildReportFromRawTools,
  createStaticServerReport,
  DEFAULT_PROBE_TIMEOUT_MS,
  probeAllStdioServers,
  probeStdioServer,
  type RawMcpTool,
} from "./prober.js";
import { XRayStorage } from "./storage.js";

export interface XRayEngineOptions {
  dataDir?: string;
  homeDir?: string;
  projectDir?: string;
  customConfigPath?: string;
  defaultTimeoutMs?: number;
}

export interface ScanOptions {
  probe?: boolean;
  timeoutMs?: number;
  customConfigPath?: string;
  projectDir?: string;
  activeTab?: DashboardTab;
  useCache?: boolean;
}

export class XRayEngine {
  readonly storage: XRayStorage;
  private readonly homeDir?: string;
  private readonly defaultProjectDir?: string;
  private readonly defaultCustomConfigPath?: string;
  private readonly defaultTimeoutMs: number;

  constructor(options: XRayEngineOptions = {}) {
    this.storage = new XRayStorage(options.dataDir);
    this.homeDir = options.homeDir;
    this.defaultProjectDir = options.projectDir;
    this.defaultCustomConfigPath = options.customConfigPath;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  }

  private discover(opts?: {
    customConfigPath?: string;
    projectDir?: string;
  }): DiscoveryResult {
    return discoverMcpConfigs({
      homeDir: this.homeDir,
      projectDir: opts?.projectDir ?? this.defaultProjectDir,
      customConfigPath: opts?.customConfigPath ?? this.defaultCustomConfigPath,
    });
  }

  private hydrateFromCache(servers: DiscoveredServerConfig[]): {
    reports: ProbedServerReport[];
    rawToolsByServer: Map<string, RawMcpTool[]>;
  } {
    const reports: ProbedServerReport[] = [];
    const rawToolsByServer = new Map<string, RawMcpTool[]>();

    for (const cfg of servers) {
      if (cfg.isSelf || cfg.disabled || cfg.transport !== "stdio") {
        reports.push(createStaticServerReport(cfg));
        continue;
      }

      const cached = this.storage.getProbe(cfg.id);
      if (cached && cached.probeStatus === "ok") {
        reports.push(
          buildReportFromRawTools(cfg, cached.rawTools, cached.resources, {
            latencyMs: cached.latencyMs,
            handshakeMs: cached.handshakeMs,
            serverVersion: cached.serverVersion,
            probedAt: cached.probedAt,
          })
        );
        rawToolsByServer.set(cfg.id, cached.rawTools);
      } else if (cached && (cached.probeStatus === "timeout" || cached.probeStatus === "error")) {
        reports.push({
          ...createStaticServerReport(cfg),
          probeStatus: cached.probeStatus,
          probeError: cached.probeError,
          probedAt: cached.probedAt,
          latencyMs: cached.latencyMs,
        });
      } else {
        reports.push(createStaticServerReport(cfg));
      }
    }

    return { reports, rawToolsByServer };
  }

  private persistProbeResult(report: ProbedServerReport, rawTools: RawMcpTool[]): void {
    if (
      report.probeStatus === "ok" ||
      report.probeStatus === "timeout" ||
      report.probeStatus === "error"
    ) {
      this.storage.setProbe({
        serverId: report.id,
        probeStatus: report.probeStatus,
        probeError: report.probeError,
        probedAt: report.probedAt ?? new Date().toISOString(),
        latencyMs: report.latencyMs,
        handshakeMs: report.handshakeMs,
        serverVersion: report.serverVersion,
        rawTools,
        resources: report.resources,
      });
    }
  }

  async scan(options: ScanOptions = {}): Promise<XRaySnapshot> {
    const customConfigPath = options.customConfigPath ?? this.defaultCustomConfigPath;
    const discovery = this.discover({
      customConfigPath,
      projectDir: options.projectDir,
    });

    if (options.probe) {
      const { reports, rawToolsByServer } = await probeAllStdioServers(
        discovery.servers,
        discovery.launchSpecs,
        { timeoutMs: options.timeoutMs ?? this.defaultTimeoutMs }
      );
      for (const report of reports) {
        this.persistProbeResult(report, rawToolsByServer.get(report.id) ?? []);
      }
      return buildXRaySnapshot({
        reports,
        rawToolsByServer,
        scannedLocations: discovery.scannedLocations,
        disabledServerIds: this.storage.getDietDisabledIds(),
        customConfigPath,
        activeTab: options.activeTab,
      });
    }

    const hydrated =
      options.useCache === false
        ? {
            reports: discovery.servers.map(createStaticServerReport),
            rawToolsByServer: new Map<string, RawMcpTool[]>(),
          }
        : this.hydrateFromCache(discovery.servers);

    return buildXRaySnapshot({
      reports: hydrated.reports,
      rawToolsByServer: hydrated.rawToolsByServer,
      scannedLocations: discovery.scannedLocations,
      disabledServerIds: this.storage.getDietDisabledIds(),
      customConfigPath,
      activeTab: options.activeTab,
    });
  }

  async probeServer(
    serverQuery: string,
    options: {
      timeoutMs?: number;
      customConfigPath?: string;
      projectDir?: string;
    } = {}
  ): Promise<{ target: ProbedServerReport; snapshot: XRaySnapshot }> {
    const customConfigPath = options.customConfigPath ?? this.defaultCustomConfigPath;
    const discovery = this.discover({
      customConfigPath,
      projectDir: options.projectDir,
    });

    const queryLower = serverQuery.trim().toLowerCase();
    const match =
      discovery.servers.find((s) => s.id.toLowerCase() === queryLower) ??
      discovery.servers.find((s) => s.displayName.toLowerCase() === queryLower) ??
      discovery.servers.find((s) => s.name.toLowerCase() === queryLower) ??
      discovery.servers.find(
        (s) =>
          s.id.toLowerCase().includes(queryLower) ||
          s.displayName.toLowerCase().includes(queryLower) ||
          s.name.toLowerCase().includes(queryLower)
      );

    if (!match) {
      const available = discovery.servers.map((s) => `${s.displayName} (${s.id})`).join(", ");
      throw new Error(
        `MCP server "${serverQuery}" not found. Discovered servers: ${available || "none"}`
      );
    }

    const spec: ServerLaunchSpec | undefined = discovery.launchSpecs.get(match.id);
    const { report, rawTools } = await probeStdioServer(
      match,
      spec,
      options.timeoutMs ?? this.defaultTimeoutMs
    );
    this.persistProbeResult(report, rawTools);

    const hydrated = this.hydrateFromCache(discovery.servers);
    const updatedReports = hydrated.reports.map((r) => (r.id === report.id ? report : r));
    if (rawTools.length > 0) {
      hydrated.rawToolsByServer.set(report.id, rawTools);
    }

    const snapshot = buildXRaySnapshot({
      reports: updatedReports,
      rawToolsByServer: hydrated.rawToolsByServer,
      scannedLocations: discovery.scannedLocations,
      disabledServerIds: this.storage.getDietDisabledIds(),
      customConfigPath,
    });

    const enrichedTarget = snapshot.servers.find((s) => s.id === report.id) ?? report;
    return { target: enrichedTarget, snapshot };
  }

  async probeAll(options: {
    timeoutMs?: number;
    customConfigPath?: string;
    projectDir?: string;
  } = {}): Promise<XRaySnapshot> {
    return this.scan({
      probe: true,
      timeoutMs: options.timeoutMs,
      customConfigPath: options.customConfigPath,
      projectDir: options.projectDir,
    });
  }

  async simulateDiet(
    disabledServerIds: string[],
    options: { customConfigPath?: string; projectDir?: string } = {}
  ): Promise<XRaySnapshot> {
    this.storage.setDietDisabledIds(disabledServerIds);
    return this.scan({
      probe: false,
      customConfigPath: options.customConfigPath,
      projectDir: options.projectDir,
      activeTab: "diet",
    });
  }
}
