import { useEffect, useState, type FormEvent } from "react";
import { Activity, AlertTriangle, Globe2, Search, ShieldAlert, type LucideIcon } from "lucide-react";
import { Layout } from "@/components/Layout";
import PageTransition from "@/components/PageTransition";
import { mlBackendService, type NetworkEvent, type NetworkVolume } from "@/services/mlBackendService";
import { SegmentedControl } from "@/components/SegmentedControl";

const FLAG_LABELS: Record<string, string> = {
  rate_anomaly: "Rate anomaly",
  repeated_requests: "Repeated sensitive requests",
  new_ip_for_user: "New IP for user",
  credential_stuffing_pattern: "Credential stuffing pattern",
};
const WINDOW_LABELS: Record<number, string> = { 15: "15m", 60: "1h", 1440: "24h" };
type VolumeScale = "linear" | "log";

function scaleValue(count: number, maximum: number, scale: VolumeScale): number {
  if (count <= 0 || maximum <= 0) return 0;
  return scale === "linear"
    ? Math.min(1, count / maximum)
    : Math.log10(count + 1) / Math.log10(maximum + 1);
}

export default function NetworkActivityPage() {
  const [events, setEvents] = useState<NetworkEvent[]>([]);
  const [anomalies, setAnomalies] = useState<NetworkEvent[]>([]);
  const [anomalyRuleCount, setAnomalyRuleCount] = useState(0);
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [volumeScale, setVolumeScale] = useState<VolumeScale>("linear");
  const [volume, setVolume] = useState<NetworkVolume | null>(null);
  const [ipInput, setIpInput] = useState("");
  const [userInput, setUserInput] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [userFilter, setUserFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  useEffect(() => {
    let refreshVersion = 0;
    setAnomalies([]);
    setAnomalyRuleCount(0);
    setLoading(true);
    const refresh = async () => {
      const version = ++refreshVersion;
      try {
        const filters = { ip: ipFilter || undefined, userId: userFilter || undefined, limit: 200 };
        const [eventResult, anomalyResult, volumeResult] = await Promise.all([
          mlBackendService.getNetworkEvents(filters),
          mlBackendService.getNetworkAnomalies({ ...filters, windowMinutes }),
          mlBackendService.getNetworkVolume(filters),
        ]);
        if (version !== refreshVersion) return;
        setEvents(eventResult.events);
        setAnomalies(anomalyResult.anomalies);
        setAnomalyRuleCount(anomalyResult.rule_count);
        setVolume(volumeResult);
        setLastUpdated(new Date(volumeResult.generated_at));
        setError("");
      } catch (cause) {
        if (version !== refreshVersion) return;
        setError(cause instanceof Error ? cause.message : "Could not load network activity.");
      } finally {
        if (version === refreshVersion) setLoading(false);
      }
    };
    void refresh();
    const unsubscribe = mlBackendService.onThreatEvent((message) => {
      if (message?.type === "network_event" && message.event) {
        const event = message.event as NetworkEvent;
        if ((!ipFilter || event.source_ip === ipFilter) && (!userFilter || event.user_id === userFilter)) {
          setEvents((current) => [event, ...current.filter((item) => item.id !== event.id)].slice(0, 200));
          setLastUpdated(new Date());
        }
      } else if (message?.type === "dashboard_update") {
        void refresh();
      }
    });
    const timer = window.setInterval(() => void refresh(), 10000);
    return () => {
      refreshVersion++;
      unsubscribe();
      window.clearInterval(timer);
    };
  }, [ipFilter, userFilter, windowMinutes]);

  const rateBars = volume?.buckets ?? [];
  const maxRequests = Math.max(1, ...rateBars.map(bar => bar.count));
  const volumeTicks = volumeScale === "linear"
    ? [...new Set([maxRequests, Math.round(maxRequests * 0.75), Math.round(maxRequests * 0.5), Math.round(maxRequests * 0.25), 0])]
    : [...new Set([
        maxRequests,
        ...Array.from({ length: Math.floor(Math.log10(maxRequests)) }, (_, index) => 10 ** (index + 1)),
        0,
      ])].sort((a, b) => b - a);
  const volumeTimeLabel = windowMinutes === 1440 ? "24h" : WINDOW_LABELS[windowMinutes];

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setIpFilter(ipInput.trim());
    setUserFilter(userInput.trim());
  }

  return (
    <PageTransition>
      <Layout>
        <div className="tn-content network-page">
          <div className="network-page-heading">
            <div>
              <div className="heading" style={{ fontSize: 20, fontWeight: 500 }}>Network Activity</div>
              <div className="network-subtitle">Observed API requests and explainable pattern-based detections</div>
            </div>
            <span className="badge badge-ok"><span className="dot pulse" style={{ background: "hsl(var(--threat-safe))" }} /> LIVE REQUEST MONITOR</span>
          </div>

          {error && <div className="overview-load-error" role="alert">{error}</div>}
          <div className="network-kpis">
            <Metric icon={Activity} label="Requests / last minute" value={volume?.requests_last_minute ?? "—"} color="hsl(var(--primary))" />
            <Metric icon={ShieldAlert} label="Flagged events shown" value={anomalies.length} color="hsl(var(--threat-medium))" />
            <Metric icon={Globe2} label="Rules in shown events" value={anomalyRuleCount} color="hsl(var(--threat-low))" />
            <Metric icon={AlertTriangle} label="Recent requests returned (max 200)" value={events.length} color="hsl(var(--threat-safe))" />
          </div>

          <section className="panel panel-glow network-chart-panel">
            <div className="network-panel-heading">
              <div>
                <div className="heading" style={{ fontSize: 15, fontWeight: 500 }}>Observed Request Volume</div>
                <div className="network-muted">Clock-aligned five-minute buckets · local time · {volumeScale} scale</div>
              </div>
              <div className="network-chart-controls">
                <SegmentedControl<VolumeScale>
                  aria-label="Request volume chart scale"
                  value={volumeScale}
                  options={[{ value: "linear", label: "Linear" }, { value: "log", label: "Log" }]}
                  onValueChange={setVolumeScale}
                  className="network-window-control"
                />
                <span className="badge badge-medium">{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : loading ? "Loading" : "Waiting for traffic"}</span>
              </div>
            </div>
            <div className="network-chart-axis-label">Requests per five-minute bucket</div>
            <div className="network-chart-shell">
              <div className="network-chart-y-axis" aria-hidden="true">
                {volumeTicks.map((tick, index) => <span key={`${tick}-${index}`}
                  style={{ top: `${(1 - scaleValue(tick, maxRequests, volumeScale)) * 100}%` }}>{tick}</span>)}
              </div>
              <div className="network-chart-plot">
                <div className="network-chart-gridlines" aria-hidden="true">
                  {volumeTicks.map((tick, index) => <span key={`${tick}-${index}`}
                    style={{ top: `${(1 - scaleValue(tick, maxRequests, volumeScale)) * 100}%` }} />)}
                </div>
                <div className="network-chart" role="group" aria-label={`Observed requests per five-minute bucket, ${volumeScale} scale`}>
                  {rateBars.map((bar) => {
                    const start = new Date(bar.start);
                    const end = new Date(bar.end);
                    const label = start.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
                    const startRange = start.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
                    const endRange = end.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
                    const tooltip = `${bar.count} requests · ${startRange}–${endRange} local time${bar.partial ? " · in progress" : ""}`;
                    const height = bar.count > 0 ? Math.max(2, 100 * scaleValue(bar.count, maxRequests, volumeScale)) : 0;
                    return (
                      <div className="network-bar-column" key={bar.start} title={tooltip} aria-label={tooltip} tabIndex={0}>
                        <div className={`network-bar-track${bar.partial ? " network-bar-partial" : ""}`}>
                          {bar.count > 0
                            ? <div className="network-bar" style={{ height: `${height}%` }} />
                            : <span className="network-bar-zero" aria-hidden="true" />}
                        </div>
                        <span className="network-bar-label">{label}{bar.partial && <small>IN PROGRESS</small>}</span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
            {!volume && <p className="network-muted">Request volume is unavailable until the backend responds.</p>}
            <p className="network-method-note">Rules: over 60 requests/minute per IP/user; at least 10 requests to a sensitive path/minute; unseen IP for a known account; and failures against at least 5 distinct users from one IP/minute.</p>
          </section>

          <form className="network-filters panel" onSubmit={applyFilters}>
            <label><span>Source IP</span><input value={ipInput} onChange={(event) => setIpInput(event.target.value)} placeholder="e.g. 203.0.113.10" /></label>
            <label><span>User ID</span><input value={userInput} onChange={(event) => setUserInput(event.target.value)} placeholder="Filter authenticated user" /></label>
            <button className="btn btn-primary" type="submit"><Search size={15} /> Apply filters</button>
            {(ipFilter || userFilter) && <button className="btn btn-ghost" type="button" onClick={() => { setIpInput(""); setUserInput(""); setIpFilter(""); setUserFilter(""); }}>Clear</button>}
          </form>

          <div className="network-data-grid">
            <section className="panel panel-glow network-table-panel">
              <div className="network-panel-heading"><div className="heading" style={{ fontSize: 15, fontWeight: 500 }}>Recent requests</div><span className="badge badge-medium">{events.length} events</span></div>
              <div className="network-table-scroll">
                <table className="tn-table network-table">
                  <thead><tr><th>Time</th><th>Source IP</th><th>User</th><th>Request</th><th>Status</th><th>Latency</th></tr></thead>
                  <tbody>
                    {events.map((event) => (
                      <tr key={event.id}>
                        <td className="mono">{new Date(event.timestamp).toLocaleTimeString()}</td>
                        <td className="mono">{event.source_ip}</td>
                        <td>{event.user_id ?? <span className="network-muted">anonymous</span>}</td>
                        <td><span className="network-method">{event.method}</span> <span className="mono">{event.endpoint}</span> {event.endpoint.startsWith("/api/demo/replay/") && <span className="badge badge-medium">SIMULATED</span>}</td>
                        <td><span className={`badge ${event.status_code && event.status_code >= 400 ? "badge-critical" : "badge-ok"}`}>{event.status_code ?? "AUTH"}</span></td>
                        <td className="mono">{event.response_time_ms == null ? "—" : `${event.response_time_ms.toFixed(1)} ms`}</td>
                      </tr>
                    ))}
                    {!loading && events.length === 0 && <tr><td colSpan={6} className="overview-empty-row">No network requests match these filters yet.</td></tr>}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel panel-glow network-anomaly-panel">
              <div className="network-panel-heading">
                <div className="heading" style={{ fontSize: 15, fontWeight: 500 }}>Flagged patterns</div>
                <div className="network-anomaly-controls">
                  <SegmentedControl<number>
                    aria-label="Flagged patterns time window"
                    value={windowMinutes}
                    options={[{ value: 15, label: "15m" }, { value: 60, label: "1h" }, { value: 1440, label: "24h" }]}
                    onValueChange={setWindowMinutes}
                    className="network-window-control"
                  />
                  <span className="badge badge-high">{anomalies.length}</span>
                </div>
              </div>
              <p className="network-anomaly-summary">Showing {anomalies.length} flagged events returned in the last {volumeTimeLabel} (maximum 200).</p>
              <div className="network-anomaly-list">
                {anomalies.map((event) => (
                  <article className="network-anomaly" key={event.id}>
                    <div className="network-anomaly-top"><span className="badge badge-critical">{event.anomaly_types.map((item) => FLAG_LABELS[item] ?? item).join(", ")}</span><time>{new Date(event.timestamp).toLocaleTimeString()}</time></div>
                    <div className="mono network-anomaly-endpoint">{event.source_ip} · {event.user_id ?? "anonymous"}</div>
                    <div className="network-muted">{event.evidence || `${event.method} ${event.endpoint}`}</div>
                  </article>
                ))}
                {!loading && anomalies.length === 0 && <div className="device-empty">No pattern-based anomalies detected in the selected window.</div>}
              </div>
            </section>
          </div>
          <div className="network-retention-note">The chart and last-minute count use all stored request records in their time windows, not the latest-200 event list. Counts may include simulated demo records. Standalone anomaly records are not additional requests. Filters apply to both the chart and lists. The current bucket grows until it closes; the oldest bucket leaves the chart as the hour advances.</div>
        </div>
      </Layout>
    </PageTransition>
  );
}

function Metric({ icon: Icon, label, value, color }: { icon: LucideIcon; label: string; value: number | string; color: string }) {
  return <div className="panel panel-glow network-metric"><div className="network-metric-icon" style={{ color, background: `${color}18` }}><Icon size={17} /></div><div><div className="network-metric-value">{value}</div><div className="network-muted">{label}</div></div></div>;
}
