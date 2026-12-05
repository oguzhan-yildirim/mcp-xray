import React, { useMemo, useState } from "react";
import {
  Clock,
  FileCode2,
  FolderSearch,
  KeyRound,
  Loader2,
  Play,
  Server,
} from "lucide-react";
import type {
  AgentSource,
  ProbedServerReport,
  ScannedLocation,
} from "../../shared/types.js";

const AGENT_LABELS: Record<AgentSource, string> = {
  antigravity: "Antigravity Global",
  "antigravity-plugin": "Antigravity Plugin",
  claude: "Claude Code",
  cursor: "Cursor",
  codex: "Codex",
  project: "Project .mcp.json",
  custom: "Custom Config",
};

interface ConfigsViewProps {
  servers: ProbedServerReport[];
  scannedLocations: ScannedLocation[];
  probingServerId: string | null;
  probingAll: boolean;
  onProbeServer: (serverId: string) => void;
}

export const ConfigsView: React.FC<ConfigsViewProps> = ({
  servers,
  scannedLocations,
  probingServerId,
  probingAll,
  onProbeServer,
}) => {
  const [search, setSearch] = useState("");
  const [showPaths, setShowPaths] = useState(false);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return servers;
    return servers.filter(
      (s) =>
        s.displayName.toLowerCase().includes(q) ||
        s.name.toLowerCase().includes(q) ||
        s.agent.toLowerCase().includes(q) ||
        s.configPath.toLowerCase().includes(q) ||
        (s.command ?? "").toLowerCase().includes(q)
    );
  }, [servers, search]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <section className="xr-panel">
        <div className="xr-panel-head">
          <div>
            <h2 className="xr-panel-title">
              <Server size={14} />
              Discovered MCP Server Configurations ({filtered.length})
            </h2>
            <span className="xr-panel-sub">
              Read-only inventory across Antigravity, Claude Code, Cursor &amp; Codex · All env/header secrets redacted to ••••
            </span>
          </div>
          <input
            type="text"
            className="xr-search-input"
            placeholder="Filter servers or config path…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {filtered.length === 0 ? (
          <div className="xr-empty">
            <FolderSearch size={24} style={{ opacity: 0.45 }} />
            <span>No server configurations match your filter.</span>
          </div>
        ) : (
          <div>
            {filtered.map((srv) => {
              const canProbe =
                srv.transport === "stdio" && !srv.isSelf && !srv.disabled;
              const isProbing = probingServerId === srv.id;
              const envEntries = Object.entries(srv.envRedacted);
              const headerEntries = Object.entries(srv.headersRedacted);

              return (
                <div key={srv.id} className="xr-config-card">
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      flexWrap: "wrap",
                    }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        flexWrap: "wrap",
                      }}
                    >
                      <strong style={{ fontSize: 13.5 }}>{srv.displayName}</strong>
                      <span className="xr-badge indigo">{AGENT_LABELS[srv.agent]}</span>
                      <span className="xr-badge neutral">{srv.transport}</span>
                      <span
                        className={`xr-badge ${
                          srv.probeStatus === "ok"
                            ? "safe"
                            : srv.probeStatus === "error" || srv.probeStatus === "timeout"
                              ? "danger"
                              : srv.probeStatus === "skipped-self"
                                ? "accent"
                                : "neutral"
                        }`}
                      >
                        {srv.probeStatus}
                      </span>
                      {srv.latencyMs !== null && (
                        <span
                          className={`xr-badge ${
                            srv.latencyMs >= 3000
                              ? "danger"
                              : srv.latencyMs >= 1200
                                ? "warn"
                                : "safe"
                          }`}
                        >
                          <Clock size={10} />
                          {srv.latencyMs}ms
                        </span>
                      )}
                      {srv.probeStatus === "ok" && (
                        <span className="xr-badge accent">
                          {srv.estimatedTokens.toLocaleString()} tok · {srv.modelVisibleToolCount}{" "}
                          tools · {srv.resourceCount} res
                        </span>
                      )}
                    </div>

                    {canProbe && (
                      <button
                        type="button"
                        className="xr-btn-secondary xr-btn-sm"
                        disabled={isProbing || probingAll}
                        onClick={() => onProbeServer(srv.id)}
                      >
                        {isProbing ? (
                          <Loader2 size={11} className="xr-spin" />
                        ) : (
                          <Play size={11} />
                        )}
                        {srv.probeStatus === "ok" ? "Re-probe" : "Probe"}
                      </button>
                    )}
                  </div>

                  <div className="xr-kv-row">
                    <FileCode2 size={12} />
                    <span>{srv.configPath}</span>
                    {srv.projectScope && <span>· scope: {srv.projectScope}</span>}
                    {srv.serverVersion && (
                      <span>
                        · server: {srv.serverVersion.name} v{srv.serverVersion.version}
                      </span>
                    )}
                  </div>

                  {srv.command && (
                    <div className="xr-kv-row">
                      <span className="xr-code-pill">
                        {srv.command} {srv.args?.join(" ") ?? ""}
                      </span>
                    </div>
                  )}

                  {srv.url && (
                    <div className="xr-kv-row">
                      <span className="xr-code-pill">{srv.url}</span>
                    </div>
                  )}

                  {(envEntries.length > 0 || headerEntries.length > 0) && (
                    <div className="xr-kv-row">
                      <KeyRound size={11} />
                      {envEntries.map(([k, v]) => (
                        <span key={`env:${k}`} className="xr-code-pill">
                          {k}={v}
                        </span>
                      ))}
                      {headerEntries.map(([k, v]) => (
                        <span key={`hdr:${k}`} className="xr-code-pill">
                          header:{k}={v}
                        </span>
                      ))}
                    </div>
                  )}

                  {srv.probeError && (
                    <div style={{ fontSize: 11.5, color: "var(--xr-danger-text)" }}>
                      {srv.probeError}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Scanned Locations Audit Trail */}
      <section className="xr-panel">
        <div
          className="xr-panel-head"
          style={{ cursor: "pointer" }}
          onClick={() => setShowPaths((v) => !v)}
        >
          <span className="xr-panel-title" style={{ fontSize: 12.5 }}>
            Scanned Config Locations ({scannedLocations.filter((l) => l.exists).length}/
            {scannedLocations.length} found)
          </span>
          <span style={{ fontSize: 11, color: "var(--xr-text-muted)" }}>
            {showPaths ? "Hide" : "Show"}
          </span>
        </div>
        {showPaths && (
          <div>
            {scannedLocations.map((loc) => (
              <div
                key={`${loc.agent}:${loc.path}`}
                className="xr-config-card"
                style={{
                  flexDirection: "row",
                  justifyContent: "space-between",
                  alignItems: "center",
                  padding: "8px 14px",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <span className={`xr-badge ${loc.exists ? "safe" : "neutral"}`}>
                    {loc.exists ? "FOUND" : "ABSENT"}
                  </span>
                  <span className="xr-badge indigo">{AGENT_LABELS[loc.agent]}</span>
                  <code>{loc.displayPath}</code>
                </div>
                <span style={{ fontSize: 11.5, color: "var(--xr-text-muted)" }}>
                  {loc.error ? (
                    <span style={{ color: "var(--xr-danger-text)" }}>{loc.error}</span>
                  ) : (
                    `${loc.serverCount} server(s)`
                  )}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
