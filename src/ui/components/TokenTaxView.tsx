import React, { useState } from "react";
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Clock,
  Layers,
  Loader2,
  Play,
  ShieldAlert,
  Sparkles,
  Wrench,
} from "lucide-react";
import type { AgentSource, ProbedServerReport, Severity } from "../../shared/types.js";

const AGENT_LABELS: Record<AgentSource, string> = {
  antigravity: "Antigravity",
  "antigravity-plugin": "AGY Plugin",
  claude: "Claude Code",
  cursor: "Cursor",
  codex: "Codex",
  project: "Project",
  custom: "Custom",
};

function severityBadgeClass(sev?: Severity): string {
  if (sev === "critical") return "critical";
  if (sev === "high") return "danger";
  if (sev === "medium") return "warn";
  return "neutral";
}

function barVariant(server: ProbedServerReport, hasCritical: boolean): string {
  if (hasCritical) return "danger";
  if (server.estimatedTokens >= 3000) return "heavy";
  if (server.estimatedTokens >= 1200) return "medium";
  return "healthy";
}

interface TokenTaxViewProps {
  servers: ProbedServerReport[];
  totalTokens: number;
  probingServerId: string | null;
  probingAll: boolean;
  onProbeServer: (serverId: string) => void;
  onProbeAll: () => void;
}

export const TokenTaxView: React.FC<TokenTaxViewProps> = ({
  servers,
  totalTokens,
  probingServerId,
  probingAll,
  onProbeServer,
  onProbeAll,
}) => {
  const [expandedId, setExpandedId] = useState<string | null>(() => {
    const firstWithTools = servers.find((s) => s.tools.length > 0);
    return firstWithTools ? firstWithTools.id : null;
  });

  const maxServerTokens = Math.max(
    1,
    ...servers.map((s) => (s.probeStatus === "ok" ? s.estimatedTokens : 0))
  );

  const hasUnprobedStdio = servers.some(
    (s) => s.transport === "stdio" && !s.isSelf && !s.disabled && s.probeStatus === "unprobed"
  );

  if (servers.length === 0) {
    return (
      <div className="xr-panel">
        <div className="xr-empty">
          <Wrench size={26} style={{ opacity: 0.45 }} />
          <strong>No MCP servers match the current filter</strong>
          <span style={{ fontSize: 12 }}>
            Try selecting "All Agents" or add an MCP config in Antigravity, Claude Code, Cursor, or Codex.
          </span>
        </div>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {hasUnprobedStdio && (
        <div className="xr-banner info">
          <div className="xr-banner-left">
            <Sparkles size={15} />
            <span>
              Some stdio MCP servers have not been probed yet. Run a live probe to measure exact per-tool token tax, schema depth, startup latency, and tool-poisoning risks.
            </span>
          </div>
          <button
            type="button"
            className="xr-btn-primary xr-btn-sm"
            onClick={onProbeAll}
            disabled={probingAll}
          >
            {probingAll ? <Loader2 size={12} className="xr-spin" /> : <Play size={12} />}
            Probe All Stdio
          </button>
        </div>
      )}

      <section className="xr-panel">
        <div className="xr-panel-head">
          <div>
            <h2 className="xr-panel-title">
              <Layers size={14} />
              Context Token Tax by MCP Server
            </h2>
            <span className="xr-panel-sub">
              Sorted heaviest first · Click any probed server to inspect every tool's exact token weight &amp; schema depth
            </span>
          </div>
          <span className="xr-badge accent">
            {totalTokens.toLocaleString()} est. tokens/turn
          </span>
        </div>

        <div className="xr-chart-list">
          {servers.map((srv) => {
            const isExpanded = expandedId === srv.id;
            const widthPct =
              srv.probeStatus === "ok" && srv.estimatedTokens > 0
                ? Math.max(2.5, (srv.estimatedTokens / maxServerTokens) * 100)
                : 0;
            const sharePct =
              totalTokens > 0 && srv.probeStatus === "ok"
                ? Math.round((srv.estimatedTokens / totalTokens) * 1000) / 10
                : 0;
            const alertCount = srv.tools.reduce((acc, t) => acc + t.alertCount, 0);
            const hasCritical = srv.tools.some((t) => t.maxSeverity === "critical");
            const canProbe =
              srv.transport === "stdio" && !srv.isSelf && !srv.disabled;
            const isThisProbing = probingServerId === srv.id;

            return (
              <div key={srv.id} className="xr-chart-item">
                <div
                  className={`xr-chart-row ${isExpanded ? "selected" : ""}`}
                  role="button"
                  tabIndex={0}
                  onClick={() => setExpandedId(isExpanded ? null : srv.id)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setExpandedId(isExpanded ? null : srv.id);
                    }
                  }}
                >
                  <div className="xr-chart-row-top">
                    <div className="xr-chart-row-name">
                      {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                      <span>{srv.displayName}</span>
                      <span className="xr-badge indigo">{AGENT_LABELS[srv.agent]}</span>
                      <span className="xr-badge neutral">{srv.transport}</span>
                      {srv.probeStatus === "skipped-self" && (
                        <span className="xr-badge accent">self-skipped</span>
                      )}
                      {srv.probeStatus === "skipped-remote" && (
                        <span className="xr-badge neutral">static config</span>
                      )}
                      {srv.probeStatus === "timeout" && (
                        <span className="xr-badge danger">timeout</span>
                      )}
                      {srv.probeStatus === "error" && (
                        <span className="xr-badge danger">probe error</span>
                      )}
                      {srv.disabled && <span className="xr-badge neutral">disabled</span>}
                      {alertCount > 0 && (
                        <span className={`xr-badge ${hasCritical ? "critical" : "warn"}`}>
                          <ShieldAlert size={11} />
                          {alertCount} alert{alertCount === 1 ? "" : "s"}
                        </span>
                      )}
                    </div>

                    <div className="xr-chart-row-metrics">
                      {srv.latencyMs !== null && (
                        <span
                          className={`xr-badge ${
                            srv.latencyMs >= 3000
                              ? "danger"
                              : srv.latencyMs >= 1200
                                ? "warn"
                                : "safe"
                          }`}
                          title="Startup + handshake + listTools latency"
                        >
                          <Clock size={10} />
                          {srv.latencyMs}ms
                        </span>
                      )}
                      {srv.probeStatus === "ok" ? (
                        <>
                          <span className="xr-tok-num">
                            {srv.estimatedTokens.toLocaleString()} tok
                          </span>
                          <span style={{ color: "var(--xr-text-faint)", fontSize: 11 }}>
                            ({sharePct}% · {srv.modelVisibleToolCount} tools)
                          </span>
                        </>
                      ) : canProbe ? (
                        <button
                          type="button"
                          className="xr-btn-secondary xr-btn-sm"
                          disabled={isThisProbing || probingAll}
                          onClick={(e) => {
                            e.stopPropagation();
                            onProbeServer(srv.id);
                          }}
                        >
                          {isThisProbing ? (
                            <Loader2 size={11} className="xr-spin" />
                          ) : (
                            <Play size={11} />
                          )}
                          Probe
                        </button>
                      ) : (
                        <span style={{ color: "var(--xr-text-faint)", fontSize: 11 }}>
                          {srv.probeStatus}
                        </span>
                      )}
                    </div>
                  </div>

                  {srv.probeStatus === "ok" && (
                    <div className="xr-bar-track">
                      <div
                        className={`xr-bar-fill ${barVariant(srv, hasCritical)}`}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  )}
                </div>

                {isExpanded && (
                  <div className="xr-tool-drawer">
                    {srv.probeStatus === "ok" && srv.tools.length > 0 ? (
                      <>
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            fontSize: 11.5,
                            color: "var(--xr-text-muted)",
                            marginBottom: 2,
                          }}
                        >
                          <span>
                            <strong>{srv.tools.length}</strong> tool(s) ({srv.modelVisibleToolCount}{" "}
                            model-visible, {srv.appOnlyToolCount} app-only) ·{" "}
                            {srv.totalJsonBytes.toLocaleString()} JSON bytes · {srv.resourceCount}{" "}
                            resource(s)
                          </span>
                          <span style={{ display: "inline-flex", gap: 10 }}>
                            <span>
                              <span
                                style={{
                                  display: "inline-block",
                                  width: 8,
                                  height: 8,
                                  borderRadius: 2,
                                  background: "#6366f1",
                                  marginRight: 4,
                                }}
                              />
                              Schema
                            </span>
                            <span>
                              <span
                                style={{
                                  display: "inline-block",
                                  width: 8,
                                  height: 8,
                                  borderRadius: 2,
                                  background: "#06b6d4",
                                  marginRight: 4,
                                }}
                              />
                              Description
                            </span>
                          </span>
                        </div>

                        {srv.tools.map((tool) => {
                          const totalSplit = Math.max(
                            1,
                            tool.schemaTokens + tool.descriptionTokens
                          );
                          const schemaPct = (tool.schemaTokens / totalSplit) * 100;
                          const descPct = (tool.descriptionTokens / totalSplit) * 100;

                          return (
                            <div key={tool.name} className="xr-tool-item">
                              <div className="xr-tool-top">
                                <div className="xr-tool-name">
                                  <span>{tool.name}</span>
                                  {tool.isAppOnly && (
                                    <span className="xr-badge accent">app-only (0 model tax)</span>
                                  )}
                                  {tool.hasUiResource && (
                                    <span className="xr-badge indigo">MCP App UI</span>
                                  )}
                                  {tool.oversized && (
                                    <span className="xr-badge warn">
                                      <AlertTriangle size={10} />
                                      Oversized (&gt;800 tok)
                                    </span>
                                  )}
                                  {tool.alertCount > 0 && (
                                    <span
                                      className={`xr-badge ${severityBadgeClass(tool.maxSeverity)}`}
                                    >
                                      {tool.alertCount} security alert
                                      {tool.alertCount === 1 ? "" : "s"}
                                    </span>
                                  )}
                                </div>

                                <span className="xr-tok-num">
                                  {tool.estimatedTokens.toLocaleString()} tok
                                </span>
                              </div>

                              <div className="xr-mini-split" title="Schema vs Description token ratio">
                                <div
                                  className="xr-mini-schema"
                                  style={{ width: `${schemaPct}%` }}
                                />
                                <div
                                  className="xr-mini-desc"
                                  style={{ width: `${descPct}%` }}
                                />
                              </div>

                              {tool.description && (
                                <p className="xr-tool-desc">{tool.description}</p>
                              )}

                              <div className="xr-tool-meta">
                                <span>{tool.jsonBytes.toLocaleString()} bytes</span>
                                <span>schema: {tool.schemaTokens} tok</span>
                                <span>desc: {tool.descriptionTokens} tok</span>
                                <span>depth: {tool.schemaStats.maxDepth}</span>
                                <span>props: {tool.schemaStats.propertyCount}</span>
                                {tool.schemaStats.requiredCount > 0 && (
                                  <span>required: {tool.schemaStats.requiredCount}</span>
                                )}
                                {tool.schemaStats.enumCount > 0 && (
                                  <span>enums: {tool.schemaStats.enumCount}</span>
                                )}
                              </div>
                            </div>
                          );
                        })}
                      </>
                    ) : (
                      <div style={{ fontSize: 12, color: "var(--xr-text-muted)" }}>
                        {srv.probeError ? (
                          <span style={{ color: "var(--xr-danger-text)" }}>
                            Probe message: {srv.probeError}
                          </span>
                        ) : srv.probeStatus === "skipped-remote" ? (
                          <span>
                            Remote HTTP/SSE server ({srv.url || "configured URL"}) — static config inventory only.
                          </span>
                        ) : srv.probeStatus === "skipped-self" ? (
                          <span>
                            MCP X-Ray skips probing itself to guarantee zero recursion.
                          </span>
                        ) : (
                          <span>No tools probed yet. Click Probe to connect over stdio.</span>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
};
