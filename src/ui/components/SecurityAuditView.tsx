import React, { useMemo, useState } from "react";
import { AlertTriangle, Play, ShieldAlert, ShieldCheck } from "lucide-react";
import type {
  AlertCategory,
  SecurityFinding,
  Severity,
  ToolCollision,
} from "../../shared/types.js";

const CATEGORY_LABELS: Record<AlertCategory, string> = {
  "prompt-injection": "Prompt Injection",
  "hidden-unicode": "Hidden Unicode",
  "tool-collision": "Tool Collision",
  "oversized-schema": "Oversized Schema",
};

function severityBadge(sev: Severity): string {
  if (sev === "critical") return "critical";
  if (sev === "high") return "danger";
  if (sev === "medium") return "warn";
  return "accent";
}

interface SecurityAuditViewProps {
  findings: SecurityFinding[];
  collisions: ToolCollision[];
  probedServers: number;
  probingAll: boolean;
  onProbeAll: () => void;
}

export const SecurityAuditView: React.FC<SecurityAuditViewProps> = ({
  findings,
  collisions,
  probedServers,
  probingAll,
  onProbeAll,
}) => {
  const [sevFilter, setSevFilter] = useState<Severity | "all">("all");
  const [catFilter, setCatFilter] = useState<AlertCategory | "all">("all");

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (catFilter !== "all" && f.category !== catFilter) return false;
      return true;
    });
  }, [findings, sevFilter, catFilter]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {probedServers === 0 && (
        <div className="xr-banner warn">
          <div className="xr-banner-left">
            <AlertTriangle size={15} />
            <span>
              No stdio servers have been probed yet. Tool-Poisoning, Hidden Unicode, and Collision scanning require live tool schemas.
            </span>
          </div>
          <button
            type="button"
            className="xr-btn-primary xr-btn-sm"
            onClick={onProbeAll}
            disabled={probingAll}
          >
            <Play size={12} />
            Probe &amp; Audit Now
          </button>
        </div>
      )}

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          flexWrap: "wrap",
        }}
      >
        <div className="xr-pills">
          {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              className={`xr-pill ${sevFilter === sev ? "active" : ""}`}
              onClick={() => setSevFilter(sev)}
            >
              {sev === "all" ? `All Severities (${findings.length})` : sev.toUpperCase()}
            </button>
          ))}
        </div>

        <div className="xr-pills">
          {(
            [
              "all",
              "prompt-injection",
              "hidden-unicode",
              "tool-collision",
              "oversized-schema",
            ] as const
          ).map((cat) => (
            <button
              key={cat}
              type="button"
              className={`xr-pill ${catFilter === cat ? "active" : ""}`}
              onClick={() => setCatFilter(cat)}
            >
              {cat === "all" ? "All Rules" : CATEGORY_LABELS[cat]}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="xr-panel">
          <div className="xr-empty">
            <ShieldCheck size={30} style={{ color: "var(--xr-safe-text)" }} />
            <strong>
              {findings.length === 0
                ? "Zero Tool-Poisoning or Collision Alerts Detected"
                : "No findings match the selected filter"}
            </strong>
            <span style={{ fontSize: 12 }}>
              {probedServers > 0
                ? `Audited ${probedServers} probed MCP server(s) for prompt-injection directives, hidden zero-width/bidi/tag Unicode, cross-server tool collisions, and oversized schemas.`
                : "Run Probe All Stdio to inspect live tool descriptions and JSON schemas."}
            </span>
          </div>
        </div>
      ) : (
        <div className="xr-alert-list">
          {filtered.map((finding) => (
            <article key={finding.id} className={`xr-alert-card ${finding.severity}`}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  <span className={`xr-badge ${severityBadge(finding.severity)}`}>
                    <ShieldAlert size={11} />
                    {finding.severity.toUpperCase()}
                  </span>
                  <span className="xr-badge indigo">
                    {CATEGORY_LABELS[finding.category]}
                  </span>
                  <span className="xr-badge neutral">{finding.ruleId}</span>
                  <strong style={{ fontSize: 13 }}>{finding.title}</strong>
                </div>
                <span style={{ fontSize: 11, color: "var(--xr-text-faint)" }}>
                  <code>{finding.serverName}</code> → <code>{finding.toolName}</code> (
                  <code>{finding.fieldPath}</code>)
                </span>
              </div>

              <div style={{ fontSize: 12, color: "var(--xr-text-muted)" }}>
                {finding.detail}
              </div>

              <div className="xr-snippet">{finding.matchedSnippet}</div>

              <div style={{ fontSize: 11.5, color: "var(--xr-text-faint)" }}>
                <strong>Remediation:</strong> {finding.remediation}
              </div>
            </article>
          ))}
        </div>
      )}

      {collisions.length > 0 && (
        <section className="xr-panel">
          <div className="xr-panel-head">
            <h3 className="xr-panel-title">
              Cross-Server Tool Collisions Summary ({collisions.length})
            </h3>
          </div>
          {collisions.map((c) => (
            <div key={`${c.kind}:${c.canonicalName}`} className="xr-config-card">
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <span className={`xr-badge ${c.kind === "exact" ? "danger" : "warn"}`}>
                  {c.kind === "exact" ? "EXACT COLLISION" : "NEAR SHADOWING"}
                </span>
                <strong>{c.toolNames.join(" / ")}</strong>
              </div>
              <div className="xr-kv-row">
                {c.servers.map((s) => (
                  <span key={`${s.serverId}:${s.toolName}`} className="xr-code-pill">
                    {s.serverName} ({s.agent}) → {s.toolName}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </section>
      )}
    </div>
  );
};
