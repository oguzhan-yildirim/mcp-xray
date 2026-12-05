import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ProbedResourceInfo, ProbeStatus } from "../shared/types.js";
import type { RawMcpTool } from "./prober.js";

export interface CachedProbeRecord {
  serverId: string;
  probeStatus: ProbeStatus;
  probeError?: string;
  probedAt: string;
  latencyMs: number | null;
  handshakeMs?: number | null;
  serverVersion?: { name: string; version: string };
  rawTools: RawMcpTool[];
  resources: ProbedResourceInfo[];
}

interface PersistedState {
  version: 1;
  dietDisabledIds: string[];
  probes: Record<string, CachedProbeRecord>;
}

const DEFAULT_STATE: PersistedState = {
  version: 1,
  dietDisabledIds: [],
  probes: {},
};

export class XRayStorage {
  readonly dataDir: string;
  private readonly statePath: string;
  private state: PersistedState;

  constructor(dataDir?: string) {
    this.dataDir = dataDir ? path.resolve(dataDir) : path.join(os.homedir(), ".mcp-xray");
    this.statePath = path.join(this.dataDir, "xray-state.json");
    this.state = this.load();
  }

  private ensureDir(): void {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
    }
  }

  private load(): PersistedState {
    try {
      if (!fs.existsSync(this.statePath)) {
        return { version: 1, dietDisabledIds: [], probes: {} };
      }
      const raw = fs.readFileSync(this.statePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedState>;
      return {
        version: 1,
        dietDisabledIds: Array.isArray(parsed.dietDisabledIds)
          ? parsed.dietDisabledIds.filter((x): x is string => typeof x === "string")
          : [],
        probes:
          parsed.probes && typeof parsed.probes === "object" && !Array.isArray(parsed.probes)
            ? parsed.probes
            : {},
      };
    } catch {
      return { ...DEFAULT_STATE, dietDisabledIds: [], probes: {} };
    }
  }

  private save(): void {
    try {
      this.ensureDir();
      const tmp = `${this.statePath}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
      fs.renameSync(tmp, this.statePath);
    } catch {
      // Non-fatal in read-only environments
    }
  }

  getDietDisabledIds(): string[] {
    return [...this.state.dietDisabledIds];
  }

  setDietDisabledIds(ids: string[]): string[] {
    this.state.dietDisabledIds = Array.from(new Set(ids));
    this.save();
    return this.getDietDisabledIds();
  }

  getProbe(serverId: string): CachedProbeRecord | undefined {
    return this.state.probes[serverId];
  }

  setProbe(record: CachedProbeRecord): void {
    this.state.probes[record.serverId] = record;
    this.save();
  }

  clearProbes(): void {
    this.state.probes = {};
    this.save();
  }
}
