import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { Layout } from "@/components/Layout";
import PageTransition from "@/components/PageTransition";
import {
  BackendUnavailableError,
  mlBackendService,
  type AccountRestriction,
  type AgentResponseAction,
  type BackendIncident,
  type IncidentLifecycleTransition,
  type SecurityEvent,
} from "@/services/mlBackendService";
import { demoIncidents } from "@/lib/demoFallback";
import { isSimulatedIncident } from "@/lib/dataProvenance";
import { useAuth } from "@/store/auth-context";
import AgentPanel from "@/components/AgentPanel";
import { SegmentedControl } from "@/components/SegmentedControl";

const SEVERITY_BADGE: Record<string, string> = {
  Critical: "badge-critical",
  High: "badge-high",
  Medium: "badge-medium",
  Low: "badge-ok",
};

type Action = "dismiss" | "escalate" | "resolve" | "reopen";
type IncidentFilter = "all" | "active" | "escalated" | "resolved" | "dismissed";

const isOpenIncident = (status: BackendIncident["status"]) => status === "open" || status === "investigating";

const eventTimeLabel = (timestamp: string, selected: BackendIncident): string => {
  const parsed = new Date(timestamp).getTime();
  if (!Number.isFinite(parsed)) return "Unknown event time";
  if (!isSimulatedIncident(selected)) return new Date(parsed).toLocaleString();
  const created = new Date(selected.created_at).getTime();
  const cap = Number.isFinite(created) ? Math.min(Date.now(), created) : Date.now();
  return `Scripted event time (simulated): ${new Date(Math.min(parsed, cap)).toLocaleString()}`;
};

export default function IncidentCenterPage() {
  const [searchParams] = useSearchParams();
  const [incidents, setIncidents] = useState<BackendIncident[]>([]);
  const [relatedEvents, setRelatedEvents] = useState<SecurityEvent[]>([]);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [selectedId, setSelectedId] = useState(() => searchParams.get("incident") ?? "");
  const [filter, setFilter] = useState<IncidentFilter>("all");
  const [loading, setLoading] = useState(true);
  const [acting, setActing] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [demoData, setDemoData] = useState(false);
  const [dialogAction, setDialogAction] = useState<Action | null>(null);
  const [dialogReason, setDialogReason] = useState("");
  const [dialogNote, setDialogNote] = useState("");
  const [dialogTarget, setDialogTarget] = useState<"security_admin" | "tier2">("security_admin");
  const [dialogDisposition, setDialogDisposition] = useState("");
  const [lifecycle, setLifecycle] = useState<IncidentLifecycleTransition[]>([]);
  const [lifecycleError, setLifecycleError] = useState("");
  const [responseActions, setResponseActions] = useState<AgentResponseAction[]>([]);
  const [activeRestrictions, setActiveRestrictions] = useState<AccountRestriction[]>([]);
  const [dialogLoading, setDialogLoading] = useState(false);
  const [releasingRestriction, setReleasingRestriction] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const priorFocusRef = useRef<HTMLElement | null>(null);
  const actingRef = useRef(false);
  const lifecycleRequestId = useRef(0);
  actingRef.current = acting;
  const { hasPermission } = useAuth();
  const selected = incidents.find((incident) => incident.id === selectedId) ?? incidents[0] ?? null;
  const selectedIncidentId = selected?.id;

  useEffect(() => {
    if (!selectedIncidentId || demoData) {
      setRelatedEvents([]);
      return;
    }
    let cancelled = false;
    setEventsLoading(true);
    void mlBackendService.getIncidentEvents(selectedIncidentId)
      .then((result) => { if (!cancelled) setRelatedEvents(result.events); })
      .catch(() => { if (!cancelled) setRelatedEvents([]); })
      .finally(() => { if (!cancelled) setEventsLoading(false); });
    return () => { cancelled = true; };
  }, [selectedIncidentId, demoData]);

  useEffect(() => {
    if (!dialogAction) return;
    priorFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const firstField = dialogRef.current?.querySelector<HTMLElement>("textarea");
    if (firstField) firstField.focus();
    else dialogRef.current?.focus();
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !actingRef.current) {
        setDialogAction(null);
        return;
      }
      if (event.key !== "Tab" || !dialogRef.current) return;
      const focusable = Array.from(dialogRef.current.querySelectorAll<HTMLElement>(
        'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ));
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      priorFocusRef.current?.focus();
    };
  }, [dialogAction]);

  const refreshIncidents = useCallback(async () => {
    try {
      const result = await mlBackendService.getIncidents(filter === "all" ? undefined : filter);
      setIncidents(result.incidents);
      setDemoData(false);
      setSelectedId((current) => result.incidents.some((item) => item.id === current) ? current : result.incidents[0]?.id ?? "");
      setError("");
    } catch (cause) {
      const offline = cause instanceof BackendUnavailableError;
      setDemoData(offline);
      setIncidents(offline ? demoIncidents.filter((incident) => filter === "all"
        || (filter === "active" && (incident.status === "open" || incident.status === "investigating"))
        || incident.status === filter) : []);
      setSelectedId("");
      setError(cause instanceof Error ? cause.message : "Could not load backend incidents.");
    } finally {
      setLoading(false);
    }
  }, [filter]);

  const refreshLifecycle = useCallback(async (incidentId: string) => {
    const requestId = ++lifecycleRequestId.current;
    try {
      const result = await mlBackendService.getIncidentLifecycle(incidentId);
      if (requestId !== lifecycleRequestId.current) return;
      setLifecycle(result.transitions);
      setLifecycleError("");
    } catch (cause) {
      if (requestId !== lifecycleRequestId.current) return;
      setLifecycle([]);
      setLifecycleError(cause instanceof Error ? cause.message : "Could not load incident lifecycle.");
    }
  }, []);

  useEffect(() => {
    if (!selectedIncidentId || demoData) {
      lifecycleRequestId.current++;
      setLifecycle([]);
      return;
    }
    void refreshLifecycle(selectedIncidentId);
  }, [selectedIncidentId, demoData, refreshLifecycle]);

  useEffect(() => {
    void refreshIncidents();
    const unsubscribe = mlBackendService.onThreatEvent((event) => {
      if (event?.type === "dashboard_update" || event?.type === "login_threat" || event?.type === "attack_chain" || event?.type === "agent_activity") {
        void refreshIncidents();
        if (!demoData && selectedIncidentId) void refreshLifecycle(selectedIncidentId);
      }
    });
    const poll = window.setInterval(() => {
      void refreshIncidents();
      if (!demoData && selectedIncidentId) void refreshLifecycle(selectedIncidentId);
    }, 15000);
    return () => {
      unsubscribe();
      window.clearInterval(poll);
    };
  }, [refreshIncidents, refreshLifecycle, selectedIncidentId, demoData]);

  const openActionDialog = async (action: Action) => {
    if (!selected) return;
    setDialogReason("");
    setDialogNote("");
    setDialogDisposition("");
    setDialogTarget("security_admin");
    setResponseActions([]);
    setActiveRestrictions([]);
    setDialogAction(action);
    setError("");
    setDialogLoading(true);
    try {
      const [view, restrictions] = await Promise.all([
        mlBackendService.getIncidentAgentView(selected.id),
        mlBackendService.getAccountRestrictions(selected.user_id),
      ]);
      setResponseActions(view.responses);
      setActiveRestrictions(restrictions.restrictions.filter((item) => item.status === "active" && item.incident_id === selected.id));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not load active response actions.");
    } finally {
      setDialogLoading(false);
    }
  };

  const releaseRestriction = async (restriction: AccountRestriction) => {
    setReleasingRestriction(restriction.id);
    setError("");
    try {
      await mlBackendService.releaseAccountRestriction(restriction.id);
      setActiveRestrictions((current) => current.filter((item) => item.id !== restriction.id));
      setMessage(`Restriction ${restriction.id} was released through the audited action path.`);
      await refreshIncidents();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The restriction could not be released.");
    } finally {
      setReleasingRestriction(null);
    }
  };

  const actOnIncident = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selected || !dialogAction) return;
    setActing(true);
    setMessage("");
    setError("");
    try {
      const payload: Record<string, string | number> = { expected_version: selected.version };
      if (dialogAction === "escalate") {
        payload.reason = dialogReason;
        payload.target = dialogTarget;
      } else if (dialogAction === "resolve") {
        payload.resolution_note = dialogNote;
        payload.disposition = dialogDisposition;
      } else {
        payload.reason = dialogReason;
        if (dialogAction === "dismiss") payload.disposition = dialogDisposition;
      }
      const result = await mlBackendService.transitionIncident(selected.id, dialogAction, payload);
      const updated = result.incident as BackendIncident;
      setIncidents((current) => current.map((item) => item.id === updated.id ? updated : item));
      const transition = result.transition as IncidentLifecycleTransition;
      setLifecycle((current) => [...current, transition]);
      setDialogAction(null);
      setMessage(dialogAction === "dismiss" ? `Dismissed incident ${updated.id}.`
        : dialogAction === "resolve" ? `Resolved incident ${updated.id}.`
          : dialogAction === "reopen" ? `Reopened incident ${updated.id} for investigation.`
            : `Escalated incident ${updated.id} to ${dialogTarget.replace("_", " ")}.`);
      await refreshIncidents();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "The incident action failed.");
    } finally {
      setActing(false);
    }
  };

  const closeDialog = () => {
    if (!acting) setDialogAction(null);
  };

  const severityBadge = (severity: string) => SEVERITY_BADGE[severity] ?? "badge-medium";

  return (
    <PageTransition>
      <Layout>
        <div className="incident-page-topbar">
          <div>
            <div className="heading" style={{ fontSize: 20, fontWeight: 500 }}>Incident Center</div>
            <div style={{ fontSize: 12.5, color: "var(--text-faint)", marginTop: 2 }}>
              {loading ? "Loading backend incidents…" : `${incidents.filter((item) => item.status === "open" || item.status === "investigating").length} open or investigating`}
            </div>
          </div>
          <div className="incident-filter-control">
            <span>View</span>
            <SegmentedControl<IncidentFilter>
              aria-label="Incident view"
              value={filter}
              options={[
                { value: "all", label: "All" },
                { value: "active", label: "Open and investigating" },
                { value: "escalated", label: "Escalated" },
                { value: "resolved", label: "Resolved" },
                { value: "dismissed", label: "Dismissed" },
              ]}
              onValueChange={setFilter}
            />
          </div>
        </div>

        <div className="tn-content incident-page-content">
          {error && <div className="overview-load-error" role="alert">{demoData ? "DEMO DATA · backend unreachable. Incidents are fictional and cannot be changed." : error}</div>}
          {message && <div className="incident-action-message" role="status">{message}</div>}
          <div className="incident-layout">
            <section className="incident-list" aria-label="Backend incidents">
              {incidents.map((incident) => (
                <button
                  type="button"
                  key={incident.id}
                  className={`panel card-3d inc-card incident-list-card${incident.id === selected?.id ? " selected" : ""}`}
                  onClick={() => setSelectedId(incident.id)}
                  aria-pressed={incident.id === selected?.id}
                >
                  <span className="incident-list-meta">
                    <span className="mono incident-id">{incident.id}</span>
                    <span className={`badge ${severityBadge(incident.severity)}`}>{incident.severity}</span>
                  </span>
                  <span className="incident-list-title">{incident.title} {(demoData || isSimulatedIncident(incident)) && <span className="badge badge-medium">SIMULATED</span>}</span>
                  <span className="incident-list-status">{incident.user_id}{incident.device_id ? ` · ${incident.device_id}` : ""} · {incident.status}</span>
                </button>
              ))}
              {!loading && incidents.length === 0 && <div className="device-empty">No matching incidents have been recorded by the backend.</div>}
            </section>

            {selected ? (
              <section className="panel panel-glow incident-detail">
                <div className="incident-detail-heading">
                  <div>
                    <span className="mono incident-id">{selected.incident_label ? `${selected.incident_label} · ` : ""}{selected.id}</span>
                    <div className="heading incident-title">{selected.title}</div>
                    {(demoData || isSimulatedIncident(selected)) && <span className="badge badge-medium">SIMULATED</span>}
                    <div className="incident-list-status">User {selected.user_id}{selected.device_id ? ` · device ${selected.device_id}` : ""}</div>
                  </div>
                  <span className={`badge ${severityBadge(selected.severity)}`}>{selected.severity} · risk {selected.risk_score.toFixed(1)}</span>
                </div>

                <div className="incident-evidence">
                  <div className="incident-section-label">Evidence gathered</div>
                  <div className="incident-evidence-chips">
                    {selected.evidence.length ? selected.evidence.map((item, index) => <span className="evidence-chip" key={`${index}-${item}`}>{item}</span>) : <span className="evidence-chip">No evidence details attached</span>}
                  </div>
                </div>

                {selected.risk_breakdown && <RiskBreakdown breakdown={selected.risk_breakdown} scripted={selected.evidence.some((item) => /^synthetic scenario:/i.test(item))} />}
                {selected.evidence.some((item) => /^synthetic scenario:/i.test(item)) && !selected.replay_id && <div className="network-muted">Historical replay: investigation evidence may include earlier runs.</div>}
                {!demoData && <AgentPanel
                  incidentId={selected.id}
                  canAct={hasPermission("approve_incidents")}
                  isClosed={selected.status === "resolved" || selected.status === "dismissed"}
                  onChanged={() => void refreshIncidents()}
                />}
                <div className="incident-evidence">
                  <div className="incident-section-label">Correlated security events</div>
                  {eventsLoading ? <span className="network-muted">Loading event records…</span> : relatedEvents.length ? (
                    <div className="incident-events-list">
                      {relatedEvents.map((event) => (
                        <article key={event.id} className="incident-event-row">
                          <div className="incident-list-meta">
                            <span className="mono incident-id">{event.id}</span>
                            <span className="badge badge-medium">{event.event_category}</span>
                          </div>
                          <div className="network-muted">
                            {eventTimeLabel(event.timestamp, selected)} · {event.user_id ?? "anonymous"} · {event.ip_address ?? "unknown IP"}
                          </div>
                          <div className="mono">{event.http_method} {event.request_path} · {event.status_code ?? "no response"}</div>
                          {event.risk_indicators.length > 0 && <div className="network-muted">Signals: {event.risk_indicators.join(", ")}</div>}
                        </article>
                      ))}
                    </div>
                  ) : <span className="network-muted">No persisted request events are linked to this incident.</span>}
                </div>
                <div className="hr incident-divider" />
                <div className="incident-section-label incident-timeline-label">Incident lifecycle</div>
                <div className="timeline">
                  <div className="t-item"><div className="t-dot" /><div style={{ fontSize: 13, color: "hsl(var(--foreground))", fontWeight: 500 }}>Created</div><div style={{ fontSize: 11.5, color: "var(--text-faint)", marginTop: 2 }}>{new Date(selected.created_at).toLocaleString()}</div></div>
                  {lifecycle.map((transition) => (
                    <div className="t-item" key={transition.id}>
                      <div className="t-dot" style={{ borderColor: transition.to_status === "resolved" ? "hsl(var(--threat-safe))" : "hsl(var(--threat-medium))" }} />
                      <div style={{ fontSize: 13, color: "hsl(var(--foreground))", fontWeight: 500 }}>
                        {transition.from_status} → {transition.to_status} · {transition.actor.replace(/^user:/, "")}
                      </div>
                      <div style={{ fontSize: 11.5, color: "var(--text-faint)", marginTop: 2 }}>
                        {new Date(transition.created_at).toLocaleString()}
                        {transition.reason ? ` · ${transition.reason}` : ""}
                        {transition.target ? ` · target ${transition.target.replace("_", " ")}` : ""}
                        {transition.disposition ? ` · ${transition.disposition.replaceAll("_", " ")}` : ""}
                        {transition.learning_excluded
                          ? isSimulatedIncident(selected) ? " · excluded from learning (simulated incident)" : " · no learning signal for this disposition"
                          : ""}
                      </div>
                    </div>
                  ))}
                  {lifecycleError && <div className="network-muted" role="alert">{lifecycleError}</div>}
                  <div className="t-item"><div className="t-dot" style={{ borderColor: selected.status === "open" || selected.status === "investigating" ? "hsl(var(--threat-medium))" : "hsl(var(--threat-safe))" }} /><div style={{ fontSize: 13, color: "hsl(var(--foreground))", fontWeight: 500 }}>Current status: {selected.status}</div><div style={{ fontSize: 11.5, color: "var(--text-faint)", marginTop: 2 }}>{selected.response_action ?? "Awaiting analyst action"} · updated {new Date(selected.updated_at).toLocaleString()}</div></div>
                </div>

                {!demoData && hasPermission("approve_incidents") && <>
                  <div className="hr incident-divider" />
                  <div className="incident-response-row">
                    <div className="incident-recommendation">Response decisions and pending approvals are shown above.</div>
                    <div className="incident-actions">
                      {isOpenIncident(selected.status) && <button type="button" className="btn btn-ghost" onClick={() => void openActionDialog("escalate")} disabled={acting}>Escalate</button>}
                      {(isOpenIncident(selected.status) || selected.status === "escalated") && <>
                        <button type="button" className="btn btn-ghost" onClick={() => void openActionDialog("dismiss")} disabled={acting}>Dismiss</button>
                        <button type="button" className="btn btn-ghost" onClick={() => void openActionDialog("resolve")} disabled={acting}>Resolve</button>
                      </>}
                      {(selected.status === "resolved" || selected.status === "dismissed") && hasPermission("manage_users") &&
                        <button type="button" className="btn btn-ghost" onClick={() => void openActionDialog("reopen")} disabled={acting}>Reopen</button>}
                    </div>
                  </div>
                </>}
              </section>
            ) : (
              <section className="panel panel-glow incident-detail incident-no-selection">
                <div className="heading" style={{ fontSize: 18, fontWeight: 500 }}>{loading ? "Loading incidents" : "No incident selected"}</div>
                <p className="incident-list-status">Incidents are created by the backend risk engine when fused risk crosses its high-risk threshold.</p>
              </section>
            )}
          </div>
          {dialogAction && (
            <div className="incident-dialog-backdrop">
              <div
                className="incident-transition-dialog"
                role="dialog"
                aria-modal="true"
                aria-labelledby="incident-transition-title"
                aria-describedby="incident-transition-description"
                tabIndex={-1}
                ref={dialogRef}
              >
                <form onSubmit={actOnIncident}>
                  <div className="incident-dialog-heading">
                    <div>
                      <h2 id="incident-transition-title">{dialogAction === "reopen" ? "Reopen incident" : `${dialogAction[0].toUpperCase()}${dialogAction.slice(1)} incident`}</h2>
                      <p id="incident-transition-description">{selected?.id} · current version {selected?.version}</p>
                    </div>
                    <button type="button" className="btn btn-ghost" onClick={closeDialog} disabled={acting} aria-label="Close dialog">×</button>
                  </div>
                  {dialogAction === "escalate" && <>
                    <label className="incident-dialog-field">
                      Escalation reason
                      <textarea value={dialogReason} onChange={(event) => setDialogReason(event.target.value)} required maxLength={2000} autoFocus />
                    </label>
                    <div className="incident-dialog-field">
                      Escalate to
                      <SegmentedControl<"security_admin" | "tier2">
                        aria-label="Escalation target"
                        value={dialogTarget}
                        options={[{ value: "security_admin", label: "Security admin" }, { value: "tier2", label: "Tier 2" }]}
                        onValueChange={setDialogTarget}
                      />
                    </div>
                  </>}
                  {dialogAction === "resolve" && <>
                    <label className="incident-dialog-field">
                      Resolution note
                      <textarea value={dialogNote} onChange={(event) => setDialogNote(event.target.value)} required maxLength={4000} autoFocus />
                    </label>
                    <div className="incident-dialog-field">
                      Disposition
                      <SegmentedControl<string>
                        aria-label="Resolution disposition"
                        value={dialogDisposition}
                        options={[{ value: "true_positive", label: "True positive" }, { value: "benign_activity", label: "Benign activity" }]}
                        onValueChange={setDialogDisposition}
                      />
                    </div>
                  </>}
                  {dialogAction === "dismiss" && <>
                    <label className="incident-dialog-field">
                      Dismissal reason
                      <textarea value={dialogReason} onChange={(event) => setDialogReason(event.target.value)} required maxLength={2000} autoFocus />
                    </label>
                    <div className="incident-dialog-field">
                      Disposition
                      <SegmentedControl<string>
                        aria-label="Dismissal disposition"
                        value={dialogDisposition}
                        options={[
                          { value: "false_positive", label: "False positive" },
                          { value: "duplicate", label: "Duplicate" },
                          { value: "simulated_or_test", label: "Simulated or test" },
                          { value: "not_actionable", label: "Not actionable" },
                        ]}
                        onValueChange={setDialogDisposition}
                      />
                    </div>
                  </>}
                  {dialogAction === "reopen" && (
                    <label className="incident-dialog-field">
                      Reopen reason
                      <textarea value={dialogReason} onChange={(event) => setDialogReason(event.target.value)} required maxLength={2000} autoFocus />
                    </label>
                  )}
                  {(dialogAction === "resolve" || dialogAction === "dismiss") && (
                    <div className="incident-dialog-actions-summary">
                      <div className="incident-section-label">Active response actions</div>
                      {dialogLoading ? <div className="network-muted">Loading response actions…</div> : (
                        <>
                          {responseActions.filter((item) => item.status === "executed").length === 0 && activeRestrictions.length === 0
                            ? <div className="network-muted">No executed containment actions are recorded.</div>
                            : responseActions.filter((item) => item.status === "executed").map((item) => (
                              <div className="network-muted" key={item.id}>{item.action.replaceAll("_", " ")}{item.target ? ` → ${item.target}` : ""} · executed</div>
                            ))}
                          {activeRestrictions.map((restriction) => (
                            <div className="incident-dialog-restriction" key={restriction.id}>
                              <span className="network-muted">
                                Active {restriction.mode === "read_only" ? "read-only session" : "account"} restriction {restriction.id}
                                {restriction.expires_at ? ` · expires ${new Date(restriction.expires_at).toLocaleString()}` : ""}
                              </span>
                              <button type="button" className="btn btn-ghost"
                                disabled={acting || releasingRestriction !== null}
                                onClick={() => void releaseRestriction(restriction)}>
                                {releasingRestriction === restriction.id ? "Releasing…" : "Release via audited action"}
                              </button>
                            </div>
                          ))}
                          {responseActions.some((item) => item.status === "pending_approval") &&
                            <div className="overview-load-error" role="status">A response approval is pending. Resolve and dismiss are blocked until it is decided.</div>}
                          <div className="network-muted">Resolving or dismissing does not release containment. Other action types must be changed through their existing audited controls.</div>
                        </>
                      )}
                    </div>
                  )}
                  {selected && isSimulatedIncident(selected) && dialogDisposition &&
                    <div className="network-muted" role="note">This is a simulated incident. Its disposition will be recorded as excluded and will not feed learning.</div>}
                  {error && <div className="overview-load-error" role="alert">{error}</div>}
                  <div className="incident-dialog-footer">
                    <button type="button" className="btn btn-ghost" onClick={closeDialog} disabled={acting}>Cancel</button>
                    <button type="submit" className="btn btn-primary" disabled={acting || dialogLoading
                      || releasingRestriction !== null
                      || ((dialogAction === "resolve" || dialogAction === "dismiss") && (!dialogDisposition
                        || responseActions.some((item) => item.status === "pending_approval")))}>
                      {acting ? "Saving…" : dialogAction === "reopen" ? "Reopen" : `${dialogAction[0].toUpperCase()}${dialogAction.slice(1)}`}
                    </button>
                  </div>
                </form>
              </div>
            </div>
          )}
        </div>
      </Layout>
    </PageTransition>
  );
}

function RiskBreakdown({ breakdown, scripted }: { breakdown: Record<string, unknown>; scripted: boolean }) {
  const rows = ["behavioral", "isolation_forest", "classifier", "device_trust", "network", "physical"];
  const eventItems = Array.isArray(breakdown.event_breakdown)
    ? (breakdown.event_breakdown as Array<Record<string, unknown>>)
    : [];
  return (
    <div className="incident-risk-breakdown">
      <div className="incident-section-label">Explainable risk signals</div>
      {scripted && <div className="network-muted">Simulated classifier and anomaly inputs are scripted, not model predictions.</div>}
      {typeof breakdown.formula === "string" && (
        <div className="network-muted mono" style={{ fontSize: 11, marginBottom: 6 }}>
          Formula: {breakdown.formula}
        </div>
      )}
      {Array.isArray(breakdown.reasons) && breakdown.reasons.length > 0 && (
        <ul className="incident-risk-reasons" aria-label="Why this score">
          {breakdown.reasons.map((reason: string) => <li key={reason}>{reason}</li>)}
        </ul>
      )}
      {eventItems.length > 0 && (
        <div style={{ marginBottom: 8 }}>
          <div className="incident-section-label" style={{ marginTop: 6 }}>Contributing security events</div>
          {eventItems.map((item, idx) => (
            <div className="incident-risk-row" key={`${String(item.event_id ?? idx)}`}>
              <span>{String(item.event_type ?? "event").replaceAll("_", " ")}</span>
              <span>{String(item.reason ?? "Recorded event")}</span>
              <span>{typeof item.points === "number" ? `+${item.points} pts` : "—"}</span>
            </div>
          ))}
        </div>
      )}
      {rows.filter((key) => key in breakdown).map((key) => {
        const value = breakdown[key];
        const signal = value && typeof value === "object" ? value as Record<string, unknown> : {};
        let detail = "Unavailable";
        if (key === "physical" && signal.score == null) detail = "Not implemented";
        else if (key === "classifier" && typeof signal.confidence === "number") {
          detail = `${typeof signal.label === "string" ? `${signal.label} · ` : ""}${signal.confidence.toFixed(0)}% ${scripted || signal.source === "scripted" ? "scripted " : ""}classifier confidence`;
        } else if (key === "device_trust" && typeof signal.status === "string") {
          detail = `${signal.status}${typeof signal.penalty === "number" ? ` · ${signal.penalty.toFixed(1)} penalty` : ""}`;
        } else if (typeof signal.score === "number") detail = `${signal.score.toFixed(1)} signal`;
        return (
          <div className="incident-risk-row" key={key}>
            <span>{key.replaceAll("_", " ")}</span>
            <span>{detail}</span>
            <span>{typeof signal.contribution === "number" ? `${signal.contribution} pts` : "—"}</span>
          </div>
        );
      })}
    </div>
  );
}
