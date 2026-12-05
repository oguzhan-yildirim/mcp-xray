import React from "react";
import { CheckCircle2, RotateCcw, Scissors, Sparkles, TrendingDown } from "lucide-react";
import type {
  AgentSource,
  DietSimulation,
  HealthGrade,
  ProbedServerReport,
} from "../../shared/types.js";

const AGENT_LABELS: Record<AgentSource, string> = {
  antigravity: "Antigravity",
  "antigravity-plugin": "AGY Plugin",
  claude: "Claude Code",
  cursor: "Cursor",
  codex: "Codex",
  project: "Project",
  custom: "Custom",
};

interface DietSimulatorViewProps {
  servers: ProbedServerReport[];
  diet: DietSimulation;
  currentGrade: HealthGrade;
  disabledServerIds: string[];
  onToggleServer: (serverId: string) => void;
  onSetDisabledIds: (ids: string[]) => void;
}

export const DietSimulatorView: React.FC<DietSimulatorViewProps> = ({
  servers,
  diet,
  currentGrade,
  disabledServerIds,
  onToggleServer,
  onSetDisabledIds,
}) => {
  const disabledSet = new Set(disabledServerIds);

  // Compute instant live client-side savings so checkboxes feel instantaneous even before server ack
  const activeBaselineTokens = servers.reduce(
    (sum, s) => sum + (s.disabled ? 0 : s.estimatedTokens),
    0
  );
  const simulatedTokens = servers.reduce(
    (sum, s) => sum + (s.disabled || disabledSet.has(s.id) ? 0 : s.estimatedTokens),
    0
  );
  const savedTokens = Math.max(0, activeBaselineTokens - simulatedTokens);
  const savedPct =
    activeBaselineTokens > 0
      ? Math.round((savedTokens / activeBaselineTokens) * 1000) / 10
      : 0;
  const remainingPct =
    activeBaselineTokens > 0
      ? Math.max(0, (simulatedTokens / activeBaselineTokens) * 100)
      : 100;
  const freedPct = Math.max(0, 100 - remainingPct);

  const window128kBefore = Math.round((activeBaselineTokens / 128000) * 1000) / 10;
  const window128kAfter = Math.round((simulatedTokens / 128000) * 1000) / 10;
  const session20Savings = savedTokens * 20;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {/* Live Savings Hero */}
      <section className="xr-panel">
        <div className="xr-panel-head">
          <div>
            <h2 className="xr-panel-title">
              <Scissors size={14} />
              Context Diet Simulator
            </h2>
            <span className="xr-panel-sub">
              Toggle servers ON/OFF below to preview live per-turn &amp; 20-turn token savings before editing your configs
            </span>
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {diet.recommendedDisableIds.length > 0 && (
              <button
                type="button"
                className="xr-btn-primary xr-btn-sm"
                onClick={() => onSetDisabledIds(diet.recommendedDisableIds)}
              >
                <Sparkles size={12} />
                Apply Recommended Diet (-{diet.recommendedSavingsTokens.toLocaleString()} tok)
              </button>
            )}
            <button
              type="button"
              className="xr-btn-secondary xr-btn-sm"
              onClick={() => onSetDisabledIds([])}
              disabled={disabledServerIds.length === 0}
            >
              <RotateCcw size={12} />
              Reset
            </button>
          </div>
        </div>

        <div className="xr-diet-hero">
          <div className="xr-diet-stats">
            <div className="xr-diet-stat">
              <div className="xr-kpi-label">Saved / Turn</div>
              <div className="xr-kpi-value" style={{ color: "var(--xr-safe-text)" }}>
                -{savedTokens.toLocaleString()}
                <span className="xr-kpi-unit">({savedPct}%)</span>
              </div>
              <div className="xr-kpi-sub">
                {activeBaselineTokens.toLocaleString()} → {simulatedTokens.toLocaleString()} tok
              </div>
            </div>

            <div className="xr-diet-stat">
              <div className="xr-kpi-label">20-Turn Session Saved</div>
              <div className="xr-kpi-value">
                {session20Savings.toLocaleString()}
                <span className="xr-kpi-unit">tok</span>
              </div>
              <div className="xr-kpi-sub">
                Cumulative input tokens freed per chat
              </div>
            </div>

            <div className="xr-diet-stat">
              <div className="xr-kpi-label">128k Context Share</div>
              <div className="xr-kpi-value">
                {window128kBefore}% → {window128kAfter}%
              </div>
              <div className="xr-kpi-sub">
                Remaining tool overhead per turn
              </div>
            </div>

            <div className="xr-diet-stat">
              <div className="xr-kpi-label">Projected Grade</div>
              <div className="xr-kpi-value">
                <span>{currentGrade}</span>
                <span style={{ color: "var(--xr-text-faint)", fontSize: 14 }}>→</span>
                <span style={{ color: "var(--xr-safe-text)" }}>{diet.simulatedGrade}</span>
                <span className="xr-kpi-unit">({diet.simulatedScore}/100)</span>
              </div>
              <div className="xr-kpi-sub">
                {disabledServerIds.length} server(s) toggled off
              </div>
            </div>
          </div>

          <div className="xr-diet-bar-wrap">
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                fontSize: 11,
                color: "var(--xr-text-muted)",
              }}
            >
              <span>Remaining: {simulatedTokens.toLocaleString()} tok</span>
              <span style={{ color: "var(--xr-safe-text)", fontWeight: 600 }}>
                Freed: {savedTokens.toLocaleString()} tok ({savedPct}%)
              </span>
            </div>
            <div className="xr-diet-bar">
              <div className="xr-diet-remaining" style={{ width: `${remainingPct}%` }} />
              <div className="xr-diet-saved" style={{ width: `${freedPct}%` }} />
            </div>
          </div>
        </div>
      </section>

      {/* Interactive Server Checkboxes */}
      <section className="xr-panel">
        <div className="xr-panel-head">
          <div>
            <h3 className="xr-panel-title">Toggle MCP Servers (Checked = Active in Context)</h3>
            <span className="xr-panel-sub">
              Uncheck heavy or rarely-used servers to simulate disabling or lazy-loading them
            </span>
          </div>
        </div>

        <div>
          {servers.map((srv) => {
            const isCut = disabledSet.has(srv.id);
            const isActive = !srv.disabled && !isCut;
            return (
              <label
                key={srv.id}
                className={`xr-diet-row ${isCut ? "cut" : ""}`}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
                  <input
                    type="checkbox"
                    className="xr-checkbox"
                    checked={isActive}
                    disabled={srv.disabled}
                    onChange={() => onToggleServer(srv.id)}
                  />
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: 6,
                        flexWrap: "wrap",
                        fontWeight: 600,
                        textDecoration: isCut ? "line-through" : "none",
                      }}
                    >
                      <span>{srv.displayName}</span>
                      <span className="xr-badge indigo">{AGENT_LABELS[srv.agent]}</span>
                      {srv.disabled && <span className="xr-badge neutral">already disabled</span>}
                      {srv.oversizedToolCount > 0 && (
                        <span className="xr-badge warn">
                          {srv.oversizedToolCount} oversized tool(s)
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--xr-text-faint)" }}>
                      {srv.modelVisibleToolCount} visible tools · {srv.configPath}
                    </div>
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                  {isCut && srv.estimatedTokens > 0 ? (
                    <span className="xr-badge safe">
                      <TrendingDown size={11} />
                      +{srv.estimatedTokens.toLocaleString()} tok saved
                    </span>
                  ) : (
                    <span className="xr-tok-num">
                      {srv.probeStatus === "ok"
                        ? `${srv.estimatedTokens.toLocaleString()} tok`
                        : srv.probeStatus}
                    </span>
                  )}
                </div>
              </label>
            );
          })}
        </div>
      </section>

      {/* Actionable Recommendations */}
      <section className="xr-panel">
        <div className="xr-panel-head">
          <h3 className="xr-panel-title">
            <CheckCircle2 size={14} />
            Context Diet Recommendations ({diet.recommendations.length})
          </h3>
        </div>
        {diet.recommendations.length === 0 ? (
          <div className="xr-empty" style={{ padding: 22 }}>
            <span>No bloat recommendations right now — your probed MCP context looks lean!</span>
          </div>
        ) : (
          <div>
            {diet.recommendations.map((rec) => (
              <div
                key={rec.id}
                className="xr-config-card"
                style={{
                  flexDirection: "row",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 600, fontSize: 12.5 }}>{rec.title}</div>
                  <div style={{ fontSize: 11.5, color: "var(--xr-text-muted)", marginTop: 2 }}>
                    {rec.detail}
                  </div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                  {rec.estimatedSavingsTokens > 0 && (
                    <span className="xr-badge safe">
                      -{rec.estimatedSavingsTokens.toLocaleString()} tok
                    </span>
                  )}
                  {rec.serverIds.length > 0 && (
                    <button
                      type="button"
                      className="xr-btn-secondary xr-btn-sm"
                      onClick={() =>
                        onSetDisabledIds(
                          Array.from(new Set([...disabledServerIds, ...rec.serverIds]))
                        )
                      }
                    >
                      Simulate
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
