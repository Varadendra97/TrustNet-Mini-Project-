import { useCallback, useEffect, useState } from "react";
import {
  mlBackendService,
  type AgentAutonomySettings,
  type AgentIncidentView,
  type AgentLearningResult,
} from "@/services/mlBackendService";

interface AgentPanelProps {
  incidentId: string;
  canAct: boolean;
  isClosed?: boolean;
  onChanged: () => void;
}

const VERDICT_LABEL: Record<string, string> = {
  likely_malicious: "Likely malicious",
  suspicious: "Suspicious",
  inconclusive: "Inconclusive",
};

const pct = (value: number | null | undefined) => (value == null ? "—" : `${(value * 100).toFixed(0)}%`);

/** Shows real Investigator / Response / Feedback state for one incident, fetched from the backend. */
export default function AgentPanel({ incidentId, canAct, isClosed = false, onChanged }: AgentPanelProps) {
  const [view, setView] = useState<AgentIncidentView | null>(null);
  const [learning, setLearning] = useState<AgentLearningResult | null>(null);
  const [autonomy, setAutonomy] = useState<AgentAutonomySettings | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const [incidentView, learningResult, settings] = await Promise.all([
        mlBackendService.getIncidentAgentView(incidentId),
        mlBackendService.getAgentLearning(),
        mlBackendService.getAgentAutonomy(),
      ]);
      setView(incidentView);
      setLearning(learningResult);
      setAutonomy(settings);
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not load agent activity.");
    }
  }, [incidentId]);

  useEffect(() => {
    setView(null);
    void load();
    const unsubscribe = mlBackendService.onThreatEvent((event) => {
      if (event?.type === "agent_activity" || event?.type === "dashboard_update") void load();
    });
    return unsubscribe;
  }, [load]);

  const run = async (work: () => Promise<unknown>, success: string) => {
    setBusy(true);
    setNote("");
    setError("");
    try {
      await work();
      setNote(success);
      await load();
      onChanged();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Agent action failed.");
    } finally {
      setBusy(false);
    }
  };

  if (error && !view) return <div className="overview-load-error" role="alert">{error}</div>;
  if (!view) return <div className="network-muted">Loading agent activity…</div>;

  const investigation = view.investigation;
  const hasVerdict = view.feedback.length > 0;
  const latestResponse = view.responses[view.responses.length - 1];
  const firedRules = investigation ? investigation.rules.filter((r) => r.fired) : [];

  return (
    <div className="incident-evidence" aria-label="Agent activity">
      {/* At-a-glance Incident Summary */}
      {investigation && (
        <div
          className="mb-3 rounded-md border border-primary/40 bg-primary/5 p-3"
          aria-label="At-a-glance incident summary"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-[10px] uppercase tracking-wider text-primary">At a glance</span>
              <span className={`badge ${investigation.verdict === "likely_malicious" ? "badge-critical" : investigation.verdict === "suspicious" ? "badge-high" : "badge-ok"}`}>
                {VERDICT_LABEL[investigation.verdict]} · {pct(investigation.confidence)}
              </span>
              {investigation.attack_type && (
                <span className="badge badge-medium">
                  {investigation.attack_type.type.replace(/_/g, " ")}
                </span>
              )}
            </div>
            {latestResponse && (
              <span className={`badge ${latestResponse.status === "executed" ? "badge-ok" : latestResponse.status === "pending_approval" ? "badge-high" : "badge-medium"}`}>
                {latestResponse.action.replace(/_/g, " ")} · {latestResponse.status.replace(/_/g, " ")}
              </span>
            )}
          </div>
          <div className="mt-2 text-xs text-foreground">
            {firedRules.length > 0
              ? `Triggered ${firedRules.length} rule(s): ${firedRules.map((r) => r.rule_id).join(", ")}.`
              : "No detection rules fired."}
            {investigation.attack_type?.recommended_action && (
              <span className="text-muted-foreground">
                {" "}Recommended: {investigation.attack_type.recommended_action.replace(/_/g, " ")}.
              </span>
            )}
          </div>
        </div>
      )}

      <div className="incident-section-label text-primary">Investigator</div>
      {investigation ? (
        <>
          <div className="incident-list-meta">
            <span className={`badge ${investigation.verdict === "likely_malicious" ? "badge-critical" : investigation.verdict === "suspicious" ? "badge-high" : "badge-ok"}`}>
              {VERDICT_LABEL[investigation.verdict]}
            </span>
            <span className="mono">confidence {pct(investigation.confidence)}</span>
            <span className="network-muted">read-only evidence · {new Date(investigation.investigated_at).toLocaleString()}</span>
          </div>
          {investigation.attack_type && (
            <article className="incident-event-row rounded border border-primary/30 bg-primary/5" aria-label="Deterministic attack classification">
              <div className="incident-list-meta">
                <span className="mono incident-id">Attack type: {investigation.attack_type.type.replace(/_/g, " ")}</span>
                <span className="badge badge-medium">{pct(investigation.attack_type.confidence)} evidence-rule confidence</span>
              </div>
              <div className="network-muted">Investigator suggestion: {investigation.attack_type.recommended_action.replace(/_/g, " ")}</div>
              <div className="network-muted">Deterministic evidence rules · {investigation.attack_type.evidence_summary.failed_logins} failed logins · {investigation.attack_type.evidence_summary.sensitive_events} sensitive events</div>
            </article>
          )}
          <div className="incident-events-list">
            {investigation.rules.map((rule) => (
              <article
                key={rule.rule_id}
                className={`incident-event-row ${rule.fired ? "rounded border border-orange-500/40 bg-orange-500/5" : "opacity-75"}`}
              >
                <div className="incident-list-meta">
                  <span className="mono incident-id">{rule.rule_id}</span>
                  <span className={`badge ${rule.fired ? "badge-high" : "badge-ok"}`}>{rule.fired ? "fired" : "clear"} · weight {pct(rule.weight)}</span>
                </div>
                <div className="network-muted">{rule.detail}</div>
              </article>
            ))}
          </div>
          {investigation.dag_trace && (
            <div className="rounded-md border border-border/80 bg-background/40 p-2.5" style={{ marginTop: 12 }} aria-label="Agentic DAG trace">
              <div className="incident-section-label text-primary">Agentic DAG &amp; Specialized Agents</div>
              <div className="incident-list-meta">
                <span className={`badge ${investigation.dag_trace.status === "completed" ? "badge-ok" : "badge-high"}`}>
                  {investigation.dag_trace.status}
                </span>
                <span className="mono">{investigation.dag_trace.plan_source} · {investigation.dag_trace.duration_ms ?? 0}ms</span>
              </div>
              {investigation.dag_trace.advisory_summary && (
                <div className="network-muted" style={{ marginTop: 4 }}>{investigation.dag_trace.advisory_summary}</div>
              )}
              <div className="incident-events-list" style={{ marginTop: 6 }}>
                {investigation.dag_trace.nodes.map((node) => (
                  <div key={node.id} className="network-muted mono">
                    [{node.status}] {node.id} ({node.duration_ms}ms)
                  </div>
                ))}
              </div>
              {investigation.agent_reports && (
                <div className="incident-events-list" style={{ marginTop: 6 }}>
                  {investigation.agent_reports.identity?.summary && (
                    <div className="network-muted">Identity: {investigation.agent_reports.identity.summary}</div>
                  )}
                  {investigation.agent_reports.threat_intel?.summary && (
                    <div className="network-muted">Threat Intel: {investigation.agent_reports.threat_intel.summary}</div>
                  )}
                  {investigation.agent_reports.risk_analysis?.summary && (
                    <div className="network-muted">Risk/RPG: {investigation.agent_reports.risk_analysis.summary}</div>
                  )}
                  {(investigation.agent_reports.rag?.results?.length ?? 0) > 0 && (
                    <div className="network-muted">
                      RAG ({investigation.agent_reports.rag?.retrieval_method}):{" "}
                      {investigation.agent_reports.rag!.results!.slice(0, 3).map((r) => `${r.doc_id} (${r.score})`).join(" · ")}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
          {(view.memory_patterns?.patterns?.length ?? 0) > 0 && (
            <div className="rounded-md border border-border/80 bg-background/40 p-2.5" style={{ marginTop: 10 }} aria-label="Agent memory patterns">
              <div className="incident-section-label text-primary">Historical Agent Memory</div>
              {view.memory_patterns!.patterns.slice(0, 3).map((pat, idx) => (
                <div key={`${pat.incident_id}-${idx}`} className="network-muted">
                  {pat.source} · {pat.incident_id} · {pat.verdict}
                </div>
              ))}
            </div>
          )}
        </>
      ) : <span className="network-muted">Not investigated yet.</span>}

      <div className="incident-section-label text-primary" style={{ marginTop: 14 }}>Response agent</div>
      {view.responses.length === 0 && <span className="network-muted">No response decided yet.</span>}
      {view.responses.map((action) => (
        <article
          key={action.id}
          className={`incident-event-row rounded border ${
            action.status === "pending_approval"
              ? "border-amber-500/40 bg-amber-500/5"
              : action.status === "executed"
              ? "border-emerald-500/30 bg-emerald-500/5"
              : "border-border/80 bg-background/40"
          }`}
        >
          <div className="incident-list-meta">
            <span className="mono incident-id">{action.action}{action.target ? ` → ${action.target}` : ""}</span>
            <span className={`badge ${action.status === "executed" ? "badge-ok" : action.status === "pending_approval" ? "badge-high" : "badge-medium"}`}>
              {action.status.replace("_", " ")}{action.status === "executed" ? ` (${action.mode})` : ""}{action.status === "pending_approval" && action.expires_at ? ` · expires ${new Date(action.expires_at).toLocaleTimeString()}` : ""}
            </span>
          </div>
          <div className="mt-1.5 text-sm font-bold text-white">{action.rationale}</div>
          {canAct && action.status === "pending_approval" && (
            <div className="incident-actions" style={{ marginTop: 8 }}>
              <button type="button" className="btn btn-ghost" disabled={busy}
                onClick={() => void run(() => mlBackendService.decideAgentResponse(incidentId, action.id, "reject"), "Response rejected.")}>Reject</button>
              <button type="button" className="btn btn-primary" disabled={busy || isClosed}
                onClick={() => void run(() => mlBackendService.decideAgentResponse(incidentId, action.id, "approve"), "Response approved and enforced by the backend.")}>Approve &amp; enforce</button>
            </div>
          )}
        </article>
      ))}

      {view.notifications.length > 0 && (
        <div className="network-muted" style={{ marginTop: 8 }}>
          Notifications: {view.notifications.length} recorded ({Array.from(new Set(view.notifications.map((n) => n.status))).join(", ")})
        </div>
      )}

      {canAct && (
        <>
          <div className="incident-section-label text-primary" style={{ marginTop: 14 }}>Incident actions</div>
          <div className="incident-actions">
            <button type="button" className="btn btn-ghost" disabled={busy || isClosed}
              onClick={() => void run(() => mlBackendService.reinvestigateIncident(incidentId), "Re-investigated.")}>Re-investigate</button>
            <button type="button" className="btn btn-ghost" disabled={busy}
              onClick={() => void run(() => mlBackendService.downloadIncidentReport(incidentId), "PDF report downloaded.")}>Export PDF</button>
          </div>
          {hasVerdict && <div className="network-muted">Latest verdict: {view.feedback[view.feedback.length - 1].verdict.replace("_", " ")} by {view.feedback[view.feedback.length - 1].analyst_id}</div>}
        </>
      )}

      {learning && (
        <div className="network-muted" style={{ marginTop: 10 }}>
          Learning: {learning.labeled_incidents}/{learning.min_labels_required} verdicts · {learning.status.replace("_", " ")}
          {learning.default_accuracy != null && ` · leave-one-out accuracy default ${pct(learning.default_accuracy)}${learning.learned_accuracy != null ? ` vs learned ${pct(learning.learned_accuracy)}` : ""}`}
          {learning.note ? ` — ${learning.note}` : ""}
        </div>
      )}
      {autonomy && (
        <div className="network-muted">
          Autonomy: {autonomy.autonomy_mode.replace("_", " ")}{autonomy.kill_switch ? " · KILL SWITCH ON" : ""} · quarantine, session restrictions and account blocks require human approval
        </div>
      )}

      {view.activity.length > 0 && (
        <div style={{ marginTop: 14 }} aria-label="Agent timeline">
          <div className="incident-section-label text-primary">Agent &amp; Response Timeline</div>
          <div className="timeline">
            {view.activity.slice(0, 8).map((entry) => (
              <div className="t-item" key={entry.id}>
                <div
                  className="t-dot"
                  style={{
                    borderColor:
                      entry.agent === "response"
                        ? "hsl(var(--threat-high))"
                        : entry.agent === "investigator"
                        ? "hsl(var(--primary))"
                        : "hsl(var(--threat-safe))",
                  }}
                />
                <div style={{ fontSize: 12.5, color: "hsl(var(--foreground))", fontWeight: 500 }}>
                  <span className="mono uppercase text-primary">{entry.agent}</span> · {entry.summary}
                </div>
                <div style={{ fontSize: 11, color: "var(--text-faint)", marginTop: 2 }}>
                  {new Date(entry.created_at).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
      {note && <div className="incident-action-message" role="status">{note}</div>}
      {error && <div className="overview-load-error" role="alert">{error}</div>}
    </div>
  );
}
