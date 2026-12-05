import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useApp, useHostStyles } from "@modelcontextprotocol/ext-apps/react";
import {
  Activity,
  AlertTriangle,
  Cpu,
  Layers,
  Loader2,
  MessageSquarePlus,
  Play,
  RefreshCw,
  Scissors,
  Server,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type {
  AgentSource,
  DashboardTab,
  ProbedServerReport,
  XRaySnapshot,
} from "../shared/types.js";
import { ConfigsView } from "./components/ConfigsView.js";
import { DietSimulatorView } from "./components/DietSimulatorView.js";
import { SecurityAuditView } from "./components/SecurityAuditView.js";
import { TokenTaxView } from "./components/TokenTaxView.js";

const AGENT_FILTER_OPTIONS: Array<{ id: AgentSource | "all"; label: string }> = [
  { id: "all", label: "All Agents" },
  { id: "antigravity", label: "Antigravity" },
  { id: "antigravity-plugin", label: "AGY Plugins" },
  { id: "claude", label: "Claude Code" },
  { id: "cursor", label: "Cursor" },
  { id: "codex", label: "Codex" },
  { id: "project", label: "Project" },
];

export const AppView: React.FC = () => {
  const [snapshot, setSnapshot] = useState<XRaySnapshot | null>(null);
  const [activeTab, setActiveTab] = useState<DashboardTab>("overview");
  const [agentFilter, setAgentFilter] = useState<AgentSource | "all">("all");
  const [disabledServerIds, setDisabledServerIds] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [probingAll, setProbingAll] = useState(false);
  const [probingServerId, setProbingServerId] = useState<string | null>(null);
  const [showGradeFactors, setShowGradeFactors] = useState(false);
  const [toast, setToast] = useState<{ text: string; isError?: boolean } | null>(null);
  const receivedInitialRef = useRef(false);

  const showToast = useCallback((text: string, isError = false) => {
    setToast({ text, isError });
    window.setTimeout(() => {
      setToast((prev) => (prev?.text === text ? null : prev));
    }, 3800);
  }, []);

  const hydrateSnapshot = useCallback((next: XRaySnapshot) => {
    receivedInitialRef.current = true;
    setSnapshot(next);
    setDisabledServerIds(next.diet?.disabledServerIds ?? []);
    if (next.activeTab) {
      setActiveTab(next.activeTab);
    }
    setLoading(false);
  }, []);

  const { app, isConnected, error: connectError } = useApp({
    appInfo: { name: "MCP X-Ray", version: "1.0.0" },
    capabilities: {},
    onAppCreated: (createdApp) => {
      createdApp.ontoolinput = () => {
        setLoading(true);
      };
      createdApp.ontoolresult = (result) => {
        const sc = result.structuredContent as unknown as
          | XRaySnapshot
          | { snapshot?: XRaySnapshot }
          | undefined;
        if (sc && "summary" in sc && Array.isArray(sc.servers)) {
          hydrateSnapshot(sc);
        } else if (sc && "snapshot" in sc && sc.snapshot && Array.isArray(sc.snapshot.servers)) {
          hydrateSnapshot(sc.snapshot);
        } else {
          setLoading(false);
        }
      };
      createdApp.ontoolcancelled = () => {
        setLoading(false);
      };
    },
  });

  useHostStyles(app, app?.getHostContext());

  const callTool = useCallback(
    async <T,>(name: string, args: Record<string, unknown>): Promise<T> => {
      if (!app) throw new Error("Not connected to MCP host");
      const res = await app.callServerTool({ name, arguments: args });
      if (res.isError) {
        const errText =
          res.content?.find((c) => c.type === "text")?.text || `Tool ${name} failed`;
        throw new Error(errText);
      }
      return res.structuredContent as unknown as T;
    },
    [app]
  );

  const handleRescan = useCallback(async () => {
    if (!app) return;
    setLoading(true);
    try {
      const next = await callTool<XRaySnapshot>("app_scan_all", {});
      hydrateSnapshot(next);
      showToast(`Scanned ${next.summary.totalServers} MCP server config(s)`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
      setLoading(false);
    }
  }, [app, callTool, hydrateSnapshot, showToast]);

  // Fallback load if host opens view without replaying initial toolResult
  useEffect(() => {
    if (!isConnected || !app) return;
    const timer = window.setTimeout(() => {
      if (!receivedInitialRef.current) {
        void handleRescan();
      }
    }, 450);
    return () => window.clearTimeout(timer);
  }, [isConnected, app, handleRescan]);

  const handleProbeAll = useCallback(async () => {
    if (!app) return;
    setProbingAll(true);
    try {
      const next = await callTool<XRaySnapshot>("app_probe_all", {});
      hydrateSnapshot(next);
      showToast(
        `Probed ${next.summary.probedServers} stdio server(s) · ${next.summary.totalEstimatedTokens.toLocaleString()} tok/turn`
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : String(err), true);
    } finally {
      setProbingAll(false);
    }
  }, [app, callTool, hydrateSnapshot, showToast]);

  const handleProbeServer = useCallback(
    async (serverId: string) => {
      if (!app) return;
      setProbingServerId(serverId);
      try {
        const res = await callTool<{
          server: ProbedServerReport;
          snapshot: XRaySnapshot;
        }>("app_probe_server", { serverId });
        if (res.snapshot) {
          hydrateSnapshot(res.snapshot);
        }
        showToast(
          res.server.probeStatus === "ok"
            ? `${res.server.displayName}: ${res.server.estimatedTokens} tok (${res.server.latencyMs}ms)`
            : `${res.server.displayName}: ${res.server.probeStatus}`,
          res.server.probeStatus === "error" || res.server.probeStatus === "timeout"
        );
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err), true);
      } finally {
        setProbingServerId(null);
      }
    },
    [app, callTool, hydrateSnapshot, showToast]
  );

  const persistDietIds = useCallback(
    async (nextIds: string[]) => {
      setDisabledServerIds(nextIds);
      if (!app) return;
      try {
        const next = await callTool<XRaySnapshot>("app_simulate_diet", {
          disabledServerIds: nextIds,
        });
        setSnapshot(next);
        setDisabledServerIds(next.diet.disabledServerIds);
      } catch (err) {
        showToast(err instanceof Error ? err.message : String(err), true);
      }
    },
    [app, callTool, showToast]
  );

  const handleToggleDietServer = useCallback(
    (serverId: string) => {
      const exists = disabledServerIds.includes(serverId);
      const nextIds = exists
        ? disabledServerIds.filter((id) => id !== serverId)
        : [...disabledServerIds, serverId];
      void persistDietIds(nextIds);
    },
    [disabledServerIds, persistDietIds]
  );

  const canSendMessage = Boolean(app?.getHostCapabilities()?.message);

  const handleSendReportToChat = () => {
    if (!app || !canSendMessage || !snapshot) return;
    const s = snapshot.summary;
    const topServers = snapshot.servers
      .filter((srv) => srv.estimatedTokens > 0)
      .slice(0, 5)
      .map((srv) => `${srv.displayName} (${srv.estimatedTokens} tok)`)
      .join(", ");
    void app.sendMessage({
      role: "user",
      content: [
        {
          type: "text",
          text: `MCP X-Ray Audit Summary: Health Grade ${s.healthGrade} (${s.healthScore}/100), Context Tax ${s.totalEstimatedTokens.toLocaleString()} tokens/turn (${s.contextWindow128kPct}% of 128k window) across ${s.totalServers} servers (${s.modelVisibleTools} tools), ${s.totalAlerts} security alerts (${s.criticalAlerts} critical). Heaviest servers: ${topServers || "unprobed"}. Help me optimize my MCP context diet and fix any alerts.`,
        },
      ],
    });
    showToast("Sent X-Ray summary to conversation");
  };

  const filteredServers = useMemo(() => {
    if (!snapshot) return [];
    if (agentFilter === "all") return snapshot.servers;
    return snapshot.servers.filter((s) => s.agent === agentFilter);
  }, [snapshot, agentFilter]);

  const filteredFindings = useMemo(() => {
    if (!snapshot) return [];
    if (agentFilter === "all") return snapshot.findings;
    return snapshot.findings.filter((f) => f.agent === agentFilter);
  }, [snapshot, agentFilter]);

  const filteredTokens = useMemo(
    () =>
      filteredServers.reduce(
        (sum, s) => sum + (s.disabled ? 0 : s.estimatedTokens),
        0
      ),
    [filteredServers]
  );

  if (connectError) {
    return (
      <div className="xr-shell" style={{ padding: 20 }}>
        <div className="xr-banner danger">
          <AlertTriangle size={16} />
          <span>Failed to connect to MCP host: {connectError.message}</span>
        </div>
      </div>
    );
  }

  const summary = snapshot?.summary;

  return (
    <div className="xr-shell">
      <header className="xr-header">
        <div className="xr-header-top">
          <div className="xr-brand">
            <svg className="xr-brand-icon" viewBox="0 0 256 256" aria-hidden="true">
              <defs>
                <linearGradient id="xrBg" x1="0" y1="0" x2="256" y2="256" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#09111F" />
                  <stop offset="100%" stopColor="#16203A" />
                </linearGradient>
                <linearGradient id="xrBeam" x1="40" y1="40" x2="216" y2="216" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#22D3EE" />
                  <stop offset="55%" stopColor="#6366F1" />
                  <stop offset="100%" stopColor="#34D399" />
                </linearGradient>
              </defs>
              <rect width="256" height="256" rx="56" fill="url(#xrBg)" />
              <polygon
                points="128,44 206,184 50,184"
                fill="none"
                stroke="url(#xrBeam)"
                strokeWidth="15"
                strokeLinejoin="round"
              />
              <line
                x1="38"
                y1="128"
                x2="218"
                y2="128"
                stroke="#22D3EE"
                strokeWidth="10"
                strokeLinecap="round"
              />
              <circle cx="128" cy="128" r="18" fill="#FFFFFF" />
            </svg>
            <div>
              <h1 className="xr-brand-title">MCP X-Ray</h1>
              <p className="xr-brand-sub">
                Context Token Tax · Live Stdio Prober · Tool-Poisoning Scanner · Context Diet
              </p>
            </div>
          </div>

          <div className="xr-header-actions">
            <button
              type="button"
              className="xr-btn-primary"
              onClick={() => void handleProbeAll()}
              disabled={probingAll || loading || !isConnected}
            >
              {probingAll ? (
                <Loader2 size={13} className="xr-spin" />
              ) : (
                <Play size={13} />
              )}
              {probingAll ? "Probing Stdio…" : "Probe All Stdio"}
            </button>

            <button
              type="button"
              className="xr-btn-secondary"
              onClick={() => void handleRescan()}
              disabled={loading || probingAll}
              title="Rescan local MCP configs"
            >
              <RefreshCw size={13} className={loading ? "xr-spin" : ""} />
              Rescan
            </button>

            {canSendMessage && snapshot && (
              <button
                type="button"
                className="xr-btn-secondary"
                onClick={handleSendReportToChat}
                title="Send X-Ray audit summary to conversation"
              >
                <MessageSquarePlus size={13} />
                Ask Agent
              </button>
            )}
          </div>
        </div>

        <div className="xr-nav-row">
          <div className="xr-tabs">
            <button
              type="button"
              className={`xr-tab ${activeTab === "overview" ? "active" : ""}`}
              onClick={() => setActiveTab("overview")}
            >
              <Layers size={13} />
              Token Tax
            </button>
            <button
              type="button"
              className={`xr-tab ${activeTab === "diet" ? "active" : ""}`}
              onClick={() => setActiveTab("diet")}
            >
              <Scissors size={13} />
              Diet Simulator
              {disabledServerIds.length > 0 && (
                <span className="xr-tab-count">{disabledServerIds.length} cut</span>
              )}
            </button>
            <button
              type="button"
              className={`xr-tab ${activeTab === "security" ? "active" : ""}`}
              onClick={() => setActiveTab("security")}
            >
              <ShieldAlert size={13} />
              Security Audit
              <span
                className={`xr-tab-count ${
                  (summary?.criticalAlerts ?? 0) + (summary?.highAlerts ?? 0) > 0
                    ? "danger"
                    : ""
                }`}
              >
                {summary?.totalAlerts ?? 0}
              </span>
            </button>
            <button
              type="button"
              className={`xr-tab ${activeTab === "configs" ? "active" : ""}`}
              onClick={() => setActiveTab("configs")}
            >
              <Server size={13} />
              All Configs
              <span className="xr-tab-count">{summary?.totalServers ?? 0}</span>
            </button>
          </div>

          <div className="xr-pills">
            {AGENT_FILTER_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                className={`xr-pill ${agentFilter === opt.id ? "active" : ""}`}
                onClick={() => setAgentFilter(opt.id)}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </header>

      <main className="xr-main">
        {loading && !snapshot ? (
          <div className="xr-panel">
            <div className="xr-empty">
              <Loader2 size={26} className="xr-spin" />
              <strong>Scanning MCP configurations across your AI coding agents…</strong>
              <span style={{ fontSize: 12 }}>
                Checking Antigravity, Plugins, Claude Code, Cursor, and Codex
              </span>
            </div>
          </div>
        ) : snapshot && summary ? (
          <>
            {/* Hero KPI Strip */}
            <section className="xr-kpi-grid" aria-label="Key Metrics">
              <div className="xr-kpi-card">
                <div className="xr-kpi-label">
                  <Cpu size={12} />
                  Context Tax
                </div>
                <div className="xr-kpi-value">
                  {summary.totalEstimatedTokens.toLocaleString()}
                  <span className="xr-kpi-unit">tok/turn</span>
                </div>
                <div className="xr-kpi-sub">
                  {summary.contextWindow128kPct}% of 128k ·{" "}
                  {(summary.totalEstimatedTokens * 20).toLocaleString()} / 20 turns
                </div>
              </div>

              <div className="xr-kpi-card">
                <div className="xr-kpi-label">
                  <Server size={12} />
                  MCP Servers
                </div>
                <div className="xr-kpi-value">
                  {summary.totalServers}
                  <span className="xr-kpi-unit">total</span>
                </div>
                <div className="xr-kpi-sub">
                  {summary.probedServers} probed · {summary.stdioServers} stdio ·{" "}
                  {summary.remoteServers} remote
                </div>
              </div>

              <div className="xr-kpi-card">
                <div className="xr-kpi-label">
                  <Wrench size={12} />
                  Active Tools
                </div>
                <div className="xr-kpi-value">
                  {summary.modelVisibleTools}
                  <span className="xr-kpi-unit">visible</span>
                </div>
                <div className="xr-kpi-sub">
                  {summary.oversizedTools > 0
                    ? `${summary.oversizedTools} oversized (>800 tok)`
                    : summary.avgLatencyMs !== null
                      ? `Avg startup ${summary.avgLatencyMs}ms`
                      : "Click Probe All to measure"}
                </div>
              </div>

              <div className="xr-kpi-card">
                <div className="xr-kpi-label">
                  <ShieldAlert size={12} />
                  Security Alerts
                </div>
                <div
                  className="xr-kpi-value"
                  style={{
                    color:
                      summary.criticalAlerts > 0
                        ? "var(--xr-critical-text)"
                        : summary.highAlerts > 0
                          ? "var(--xr-danger-text)"
                          : summary.totalAlerts > 0
                            ? "var(--xr-warn-text)"
                            : "var(--xr-safe-text)",
                  }}
                >
                  {summary.totalAlerts}
                  <span className="xr-kpi-unit">alerts</span>
                </div>
                <div className="xr-kpi-sub">
                  {summary.criticalAlerts} crit · {summary.highAlerts} high ·{" "}
                  {summary.collisionCount} collision(s)
                </div>
              </div>

              <div
                className="xr-kpi-card xr-grade-card"
                role="button"
                tabIndex={0}
                onClick={() => setShowGradeFactors((v) => !v)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setShowGradeFactors((v) => !v);
                  }
                }}
                style={{ cursor: "pointer" }}
                title="Click to inspect health score breakdown"
              >
                <div>
                  <div className="xr-kpi-label">
                    <Activity size={12} />
                    Health Grade
                  </div>
                  <div className="xr-kpi-value">
                    {summary.healthScore}
                    <span className="xr-kpi-unit">/ 100</span>
                  </div>
                  <div className="xr-kpi-sub">Click for score breakdown</div>
                </div>
                <div className={`xr-grade-badge xr-grade-${summary.healthGrade}`}>
                  {summary.healthGrade}
                </div>
              </div>
            </section>

            {showGradeFactors && (
              <div className="xr-factors-list">
                <strong>Score Breakdown:</strong>
                {summary.gradeFactors.map((f, idx) => (
                  <span
                    key={`${f.label}-${idx}`}
                    className={`xr-badge ${f.delta < 0 ? "warn" : "safe"}`}
                  >
                    {f.label} ({f.delta === 0 ? "+0" : f.delta}): {f.detail}
                  </span>
                ))}
              </div>
            )}

            {/* Tab Views */}
            {activeTab === "overview" && (
              <TokenTaxView
                servers={filteredServers}
                totalTokens={filteredTokens}
                probingServerId={probingServerId}
                probingAll={probingAll}
                onProbeServer={(id) => void handleProbeServer(id)}
                onProbeAll={() => void handleProbeAll()}
              />
            )}

            {activeTab === "diet" && (
              <DietSimulatorView
                servers={filteredServers}
                diet={snapshot.diet}
                currentGrade={summary.healthGrade}
                disabledServerIds={disabledServerIds}
                onToggleServer={handleToggleDietServer}
                onSetDisabledIds={(ids) => void persistDietIds(ids)}
              />
            )}

            {activeTab === "security" && (
              <SecurityAuditView
                findings={filteredFindings}
                collisions={snapshot.collisions}
                probedServers={summary.probedServers}
                probingAll={probingAll}
                onProbeAll={() => void handleProbeAll()}
              />
            )}

            {activeTab === "configs" && (
              <ConfigsView
                servers={filteredServers}
                scannedLocations={snapshot.scannedLocations}
                probingServerId={probingServerId}
                probingAll={probingAll}
                onProbeServer={(id) => void handleProbeServer(id)}
              />
            )}
          </>
        ) : null}
      </main>

      {toast && (
        <div className={`xr-toast ${toast.isError ? "error" : ""}`}>
          {toast.text}
        </div>
      )}
    </div>
  );
};
