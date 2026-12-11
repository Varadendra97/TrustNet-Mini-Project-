import type { ReactNode } from "react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Layout } from "@/components/Layout";
import { NetworkGraph } from "@/components/NetworkGraph";
import PageTransition from "@/components/PageTransition";
import { BackendUnavailableError, mlBackendService, type BackendIncident, type DashboardSummary, type RegisteredDevice } from "@/services/mlBackendService";
import { demoSummary } from "@/lib/demoFallback";
import { isSimulatedIncident } from "@/lib/dataProvenance";
import { useAuth } from "@/store/auth-context";
import { useSecurity } from "@/store/security-context";
import { SegmentedControl } from "@/components/SegmentedControl";

export default function OverviewPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [devices, setDevices] = useState<RegisteredDevice[]>([]);
  const [loadError, setLoadError] = useState("");
  const [demoData, setDemoData] = useState(false);
  const [updatingDevice, setUpdatingDevice] = useState<string | null>(null);
  const [actionError, setActionError] = useState("");
  const refreshVersion = useRef(0);
  const { role } = useAuth();
  const { nodes, demoTopology, graphSimulated, refreshSecurity, includeSimulated, setIncludeSimulated, topologyStatus, topologyError } = useSecurity();

  const refreshDashboard = useCallback(async () => {
    const version = ++refreshVersion.current;
    try {
      const [nextSummary, nextDevices] = await Promise.all([
        mlBackendService.getDashboardSummary(includeSimulated),
        mlBackendService.getDevices(undefined, includeSimulated),
      ]);
      if (version !== refreshVersion.current) return;
      setSummary(nextSummary);
      setDevices(nextDevices.devices);
      setDemoData(false);
      setLoadError("");
    } catch (error) {
      if (version !== refreshVersion.current) return;
      const offline = error instanceof BackendUnavailableError;
      setDemoData(offline);
      setSummary(offline ? demoSummary : null);
      setDevices([]);
      setLoadError(error instanceof Error ? error.message : "Could not load live dashboard data.");
    }
  }, [includeSimulated]);

  useEffect(() => {
    const versionRef = refreshVersion;
    void refreshDashboard();
    const unsubscribe = mlBackendService.onThreatEvent((event) => {
      if (event?.type === "dashboard_update" || event?.type === "login_threat" || event?.type === "attack_chain") {
        void refreshDashboard();
      }
    });
    const intervalId = window.setInterval(() => void refreshDashboard(), 15000);
    return () => {
      versionRef.current++;
      unsubscribe();
      window.clearInterval(intervalId);
    };
  }, [refreshDashboard]);

  const changeDevice = async (device: RegisteredDevice, status: 'unknown' | 'trusted' | 'flagged') => {
    let reason = "";
    if (status === "flagged") {
      const input = window.prompt("Why are you flagging this device? Flagged devices cannot access the app.");
      if (input === null) return;
      reason = input.trim();
      if (!reason) {
        setActionError("A reason is required to flag a device.");
        return;
      }
    }
    if (!window.confirm(`Change ${device.label} from ${device.trust_status} to ${status}?`)) return;
    setUpdatingDevice(device.device_id);
    setActionError("");
    try {
      await mlBackendService.changeDeviceStatus(device.device_id, status, reason);
      await Promise.all([refreshDashboard(), refreshSecurity()]);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : "Unable to update this device.");
    } finally {
      setUpdatingDevice(null);
    }
  };

  const summaryIncidents = summary?.recent_incidents ?? [];
  const activeIncidents = summary?.active_incident_count ?? 0;
  const deviceCounts = summary?.device_counts;
  const selectScope = (value: boolean) => {
    if (value === includeSimulated || updatingDevice) return;
    refreshVersion.current++;
    setSummary(null);
    setDevices([]);
    setIncludeSimulated(value);
  };

  return (
    <PageTransition>
      <Layout>
        <div className="tn-content">
          <SegmentedControl
            aria-label="Overview data scope"
            value={includeSimulated ? "simulated" : "live"}
            options={[{ value: "live", label: "Live only" }, { value: "simulated", label: "Include simulated" }]}
            onValueChange={value => selectScope(value === "simulated")}
            disabled={Boolean(updatingDevice)}
            className="overview-data-controls"
          />
          <div className="kpi-grid">
            <KpiCard label="Average User Risk" value={summary ? summary.overall_risk.average.toFixed(1) : "—"} badge={{ text: summary ? `${summary.overall_risk.users_scored} scored` : "Loading", cls: "badge-medium" }} sub={summary ? `Maximum risk ${summary.overall_risk.maximum.toFixed(1)} / 100` : "Waiting for backend summary"} />
            <KpiCard label="Active Incidents" value={summary ? String(activeIncidents).padStart(2, "0") : "—"} badge={{ text: summary ? activeIncidents ? "Review" : "Clear" : "Unavailable", cls: activeIncidents ? "badge-high" : "badge-ok" }} sub="Open, investigating, or escalated" />
            <KpiCard label="Trusted Devices" value={deviceCounts ? String(deviceCounts.trusted).padStart(2, "0") : "—"} badge={{ text: deviceCounts ? `${deviceCounts.total} total` : "Loading", cls: "badge-ok" }} sub="Manually approved fingerprints" />
            <KpiCard
              label="Devices Requiring Review"
              value={deviceCounts ? String(deviceCounts.unknown + deviceCounts.flagged).padStart(2, "0") : "—"}
              badge={{ text: deviceCounts?.flagged ? `${deviceCounts.flagged} flagged` : "Registry", cls: deviceCounts?.flagged ? "badge-critical" : "badge-medium" }}
              sub={deviceCounts ? `${deviceCounts.unknown} unknown · ${deviceCounts.flagged} flagged` : "Waiting for device registry"}
            />
            <Link to="/network-activity" className="overview-network-kpi-link" aria-label="View Network Activity anomalies">
              <KpiCard label="Network Anomalies" value={summary ? String(summary.network_anomalies).padStart(2, "0") : "—"} badge={{ text: demoData ? "Demo" : includeSimulated ? "Live + simulated" : "Live only", cls: summary?.network_anomalies ? "badge-high" : "badge-ok" }} sub="Recent anomalies in the selected scope · view activity →" />
            </Link>
          </div>

          {loadError && <div className="overview-load-error" role="status">{demoData ? "DEMO DATA · backend unreachable. Fictional summary and incidents are shown." : `Live backend data unavailable: ${loadError}.`}</div>}
          {actionError && <div className="overview-load-error" role="alert">{actionError}</div>}
          {!demoData && summary && includeSimulated && <p className="network-retention-note">Including simulated and mixed-provenance records. Network anomalies include all traffic.</p>}

          <div className="two-col overview-panels">
            <section className="panel panel-glow overview-panel">
              <div className="overview-panel-heading">
                <div className="heading" style={{ fontSize: 15, fontWeight: 500 }}>{demoTopology ? "Demo Network Topology" : "Network Topology (may include simulated data)"}</div>
                {graphSimulated && <span className="badge badge-medium">SIMULATED OVERLAY</span>}
                {topologyStatus === "refreshing" && nodes.length > 0 && <span className="badge badge-medium">REFRESHING</span>}
                {topologyStatus === "stale" && <span className="badge badge-high">STALE</span>}
                {topologyStatus === "error" && !nodes.length && <span className="badge badge-high">UNAVAILABLE</span>}
                <span className="badge badge-medium">{nodes.length} entities</span>
              </div>
              {topologyError && <p className="overview-load-error" role="status">Topology refresh failed repeatedly: {topologyError}</p>}
              <div className="bg-radial-amber topology-map" aria-label={demoTopology ? "Fictional demo network topology" : "Live topology of registered users, devices, and protected assets"}>
                {nodes.length ? <NetworkGraph width={800} height={260} propagationMode /> : (
                  <div className="device-empty">{topologyStatus === "loading" || topologyStatus === "refreshing" ? "Connecting to the backend for topology data…" : topologyError || "No topology data is available."}</div>
                )}
              </div>
              <details className="overview-node-labels" open>
                <summary>Full topology labels</summary>
                <ul>{nodes.map((node) => <li key={node.id}><strong>{node.type}:</strong> {node.label} {node.isSynthetic && <span className="badge badge-medium">SIMULATED / MIXED</span>}</li>)}</ul>
              </details>
            </section>

            <section className="panel panel-glow overview-panel">
              <div className="device-registry-heading">
                <div className="heading" style={{ fontSize: 15, fontWeight: 500 }}>Registered Devices</div>
                <span className="badge badge-medium">{deviceCounts ? `${deviceCounts.total} tracked` : "Unavailable"}</span>
              </div>
              <div className="device-registry-list">
                {devices.length === 0 ? (
                  <div className="device-empty">{loadError ? "Device registry unavailable." : includeSimulated ? "No login fingerprints registered yet." : "No live devices in this view."}</div>
                ) : devices.slice(0, 6).map((device) => (
                  <div className="device-registry-row" key={device.device_id}>
                    <div className="device-registry-copy">
                      <strong>{device.label} {(device.is_synthetic || device.has_simulated_data) && <span className="badge badge-medium">SIMULATED / MIXED</span>}</strong>
                      <span>{device.user_id} · seen {new Date(device.last_seen).toLocaleString()}</span>
                    </div>
                    <span className={`badge ${device.trust_status === "trusted" ? "badge-ok" : device.trust_status === "flagged" ? "badge-critical" : "badge-high"}`}>
                      {device.trust_status}
                    </span>
                    {role === "admin" && !device.quarantined && device.trust_status !== "revoked" && (
                      <div className="device-status-control" role="group" aria-label={`Trust status for ${device.label}`}>
                        {(["unknown", "trusted", "flagged"] as const).map((status) => (
                          <button key={status} type="button" aria-pressed={device.trust_status === status}
                            disabled={device.trust_status === status || updatingDevice === device.device_id}
                            onClick={() => void changeDevice(device, status)}>{status}</button>
                        ))}
                      </div>
                    )}
                    {(device.quarantined || device.trust_status === "revoked") && <span>Containment locked</span>}
                  </div>
                ))}
              </div>
              <div className="hr overview-device-divider" />
              <div style={{ fontSize: 11.5, color: "var(--text-faint)", lineHeight: 1.6 }}>
                Browser/device fingerprints are registered as unknown until an administrator approves them.
              </div>
            </section>
          </div>

          <section className="overview-incidents">
            <div className="overview-section-heading">
              <div className="heading" style={{ fontSize: 16, fontWeight: 500 }}>Recent Incidents</div>
              <Link to="/incidents" style={{ fontSize: 13, fontWeight: 500 }}>View all →</Link>
            </div>
            <div className="panel panel-glow overview-table-wrap">
              <table className="tn-table">
                <thead><tr><th>ID</th><th>Summary</th><th>Severity</th><th>Agent</th><th>Status</th></tr></thead>
                <tbody>
                  {summaryIncidents.length ? summaryIncidents.map((incident) => <IncidentRow key={incident.id} incident={incident} />) : (
                    <tr><td colSpan={5} className="overview-empty-row">No backend incidents recorded yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </Layout>
    </PageTransition>
  );
}

function KpiCard({ label, value, badge, sub }: { label: string; value: ReactNode; badge: { text: string; cls: string }; sub: string }) {
  return (
    <div className="panel panel-glow kpi-card">
      <div className="kpi-card-top"><div className="kpi-label">{label}</div><span className={`badge ${badge.cls}`}>{badge.text}</span></div>
      <div className="heading kpi-card-value">{value}</div>
      <div className="kpi-sub">{sub}</div>
    </div>
  );
}

function IncidentRow({ incident }: { incident: BackendIncident }) {
  const severity = incident.severity.toLowerCase();
  const badge = severity === "critical" ? "badge-critical" : severity === "high" ? "badge-high" : "badge-medium";
  return (
    <tr>
      <td className="mono">{incident.id}</td>
      <td>{incident.title} {(incident.has_simulated_data || isSimulatedIncident(incident)) && <span className="badge badge-medium">SIMULATED / MIXED</span>}</td>
      <td><span className={`badge ${badge}`}>{incident.severity}</span></td>
      <td>Risk Engine</td>
      <td><span className={`badge ${incident.status === "resolved" ? "badge-ok" : incident.status === "dismissed" ? "badge-medium" : "badge-high"}`}>{incident.status}</span></td>
    </tr>
  );
}
