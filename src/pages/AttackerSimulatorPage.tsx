import { useCallback, useEffect, useState } from "react";
import { Check, Copy, ExternalLink, RefreshCw, RotateCcw, ShieldBan, Smartphone } from "lucide-react";
import { Layout } from "@/components/Layout";
import PageTransition from "@/components/PageTransition";
import {
  mlBackendService,
  type AuthenticationEvent,
  type DemoAccountStatus,
} from "@/services/mlBackendService";
import { useAuth } from "@/store/auth-context";

export default function AttackerSimulatorPage() {
  const { hasPermission } = useAuth();
  const [events, setEvents] = useState<AuthenticationEvent[]>([]);
  const [eventsError, setEventsError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [resetBusy, setResetBusy] = useState(false);
  const [resetMessage, setResetMessage] = useState("");

  const refreshEvents = useCallback(async () => {
    setRefreshing(true);
    try {
      setEvents((await mlBackendService.getAuthenticationEvents(100)).events);
      setEventsError("");
    } catch (error) {
      setEventsError(error instanceof Error ? error.message : "Could not load live authentication events.");
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void refreshEvents();
    const unsubscribe = mlBackendService.onThreatEvent((event) => {
      if (event?.type === "authentication_event" || event?.type === "login_threat") {
        void refreshEvents();
      }
    });
    const intervalId = window.setInterval(() => void refreshEvents(), 5000);
    return () => {
      unsubscribe();
      window.clearInterval(intervalId);
    };
  }, [refreshEvents]);

  const handleResetDemo = async () => {
    if (!window.confirm("Reset demo activity? This clears risk signals, incidents, baselines, and devices while preserving accounts and audit history.")) {
      return;
    }
    setResetBusy(true);
    setResetMessage("");
    try {
      const res = await mlBackendService.resetDemo();
      setResetMessage(res.message || "Demo activity reset.");
      await refreshEvents();
    } catch (error) {
      setResetMessage(error instanceof Error ? error.message : "Demo reset failed.");
    } finally {
      setResetBusy(false);
    }
  };

  return (
    <PageTransition>
      <Layout>
        <div className="risk-page-topbar">
          <div>
            <div className="heading" style={{ fontSize: 20 }}>Mobile Attack Simulator</div>
            <div className="sim-subtitle">
              Share the mobile attacker link on your network and monitor blocked mobile login attempts in real time
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span className="badge badge-medium">Mobile defence demo</span>
            {hasPermission("manage_users") && (
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => void handleResetDemo()}
                disabled={resetBusy}
              >
                <RotateCcw size={14} />
                <span style={{ marginLeft: 6 }}>{resetBusy ? "Resetting…" : "Reset demo activity"}</span>
              </button>
            )}
          </div>
        </div>

        <div className="tn-content risk-page-content">
          {resetMessage && <div className="sim-note" role="status">{resetMessage}</div>}
          <div className="two-col sim-columns">
            <MobileAttackerLinkCard />
            {hasPermission("manage_users") ? <DefenderControl /> : <DefenderLocked />}
          </div>
          <AuthenticationActivity
            events={events}
            loadError={eventsError}
            refreshing={refreshing}
            onRefresh={() => void refreshEvents()}
          />
        </div>
      </Layout>
    </PageTransition>
  );
}

function MobileAttackerLinkCard() {
  const [lanIp, setLanIp] = useState<string | null>(null);
  const [mobilePath, setMobilePath] = useState("/mobile-attacker");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let active = true;
    mlBackendService
      .getMobileAttackerLink()
      .then((info) => {
        if (!active) return;
        setLanIp(info.lan_ip);
        if (info.mobile_attacker_path) setMobilePath(info.mobile_attacker_path);
      })
      .catch(() => {
        // Fallback to current window host when endpoint is unavailable
      });
    return () => {
      active = false;
    };
  }, []);

  const protocol = typeof window !== "undefined" ? window.location.protocol : "http:";
  const port = typeof window !== "undefined" && window.location.port ? `:${window.location.port}` : "";
  const currentHost = typeof window !== "undefined" ? window.location.hostname : "localhost";
  const effectiveHost = lanIp || currentHost;
  const mobileUrl = `${protocol}//${effectiveHost}${port}${mobilePath}`;

  const copyLink = async () => {
    try {
      await navigator.clipboard.writeText(mobileUrl);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be blocked in non-HTTPS contexts
    }
  };

  return (
    <section className="panel panel-glow overview-panel" aria-label="Mobile attacker link">
      <div className="overview-panel-heading">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <Smartphone size={18} style={{ color: "hsl(var(--primary))" }} />
          <div>
            <div className="heading" style={{ fontSize: 15 }}>Mobile Attacker Link</div>
            <div className="sim-subtitle">
              Open this link on your mobile phone (same Wi-Fi/LAN) to run the attacker demo
            </div>
          </div>
        </div>
        <span className="badge badge-high" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <ShieldBan size={12} /> Login blocked on mobile
        </span>
      </div>

      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          gap: 10,
          marginTop: 14,
          padding: "12px 14px",
          borderRadius: 10,
          background: "hsl(var(--background) / 0.65)",
          border: "1px solid hsl(var(--foreground) / 0.12)",
        }}
      >
        <code className="mono" style={{ flex: 1, minWidth: 200, fontSize: 13, wordBreak: "break-all" }}>
          {mobileUrl}
        </code>
        <button type="button" className="btn btn-ghost" onClick={() => void copyLink()}>
          {copied ? <Check size={14} /> : <Copy size={14} />}
          <span style={{ marginLeft: 6 }}>{copied ? "Copied" : "Copy link"}</span>
        </button>
        <a
          href={mobileUrl}
          target="_blank"
          rel="noreferrer"
          className="btn btn-primary"
          style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
        >
          <span>Open mobile portal</span>
          <ExternalLink size={14} />
        </a>
      </div>

      <p className="sim-hint" style={{ marginTop: 12 }}>
        Use the mobile portal on your phone to test Wrong Password, Brute Force, Spray Test, Stolen Creds, Demo Valid, or Spoofed Device attacks. TrustNet blocks every mobile login attempt and streams it to the Live Mobile &amp; Auth Activity table below.
      </p>
    </section>
  );
}

function DefenderLocked() {
  return (
    <section className="panel panel-glow overview-panel">
      <div className="overview-panel-heading">
        <div className="heading" style={{ fontSize: 15 }}>Defender Control Room</div>
        <span className="badge badge-medium">Admin only</span>
      </div>
      <div className="device-empty">Account restriction controls are available to administrators.</div>
    </section>
  );
}

function DefenderControl() {
  const [status, setStatus] = useState<DemoAccountStatus | null>(null);
  const [setupPassword, setSetupPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const refresh = useCallback(async () => {
    try {
      setStatus(await mlBackendService.getDemoAccountStatus());
      setError("");
    } catch (refreshError) {
      setError(refreshError instanceof Error ? refreshError.message : "Unable to load demo account state.");
    }
  }, []);

  useEffect(() => {
    void refresh();
    const intervalId = window.setInterval(() => void refresh(), 10000);
    return () => window.clearInterval(intervalId);
  }, [refresh]);

  const runAction = async (action: "setup" | "restrict" | "release") => {
    setLoading(true);
    setError("");
    setMessage("");
    const password = setupPassword;
    if (action === "setup") setSetupPassword("");
    try {
      if (action === "setup") await mlBackendService.setupDemoAccount(password);
      else if (action === "restrict") await mlBackendService.restrictDemoAccount();
      else await mlBackendService.releaseDemoAccount();
      setMessage(
        action === "setup"
          ? "Dedicated demo account initialized."
          : action === "restrict"
            ? "Demo account restricted."
            : "Demo account restriction released.",
      );
      await refresh();
    } catch (actionError) {
      setError(actionError instanceof Error ? actionError.message : `Unable to ${action} the demo account.`);
    } finally {
      setLoading(false);
    }
  };

  const activeRestriction = status?.restriction;

  return (
    <section className="panel panel-glow overview-panel">
      <div className="overview-panel-heading">
        <div>
          <div className="heading" style={{ fontSize: 15 }}>Defender Control Room</div>
          <div className="sim-subtitle">Backend-enforced account restriction · administrators only</div>
        </div>
        <span className={`badge ${activeRestriction ? "badge-high" : "badge-ok"}`}>
          {activeRestriction ? "Restricted" : "Not restricted"}
        </span>
      </div>

      {error && <div className="sim-alert" role="alert">{error}</div>}
      {message && <div className="sim-note" role="status">{message}</div>}

      <div className="device-registry-heading">
        <div>
          <strong>trustnet-demo</strong>
          <div className="sim-hint">
            {status?.account ? `${status.account.email} · ${status.account.role}` : "Account is not initialized"}
          </div>
        </div>
        {status?.account && (
          <span className={`badge ${status.account.is_active ? "badge-ok" : "badge-high"}`}>
            {status.account.is_active ? "Active" : "Disabled"}
          </span>
        )}
      </div>

      {!status ? (
        <div className="device-empty">Loading demo account state…</div>
      ) : !status.account ? (
        <form
          className="tn-field sim-form"
          onSubmit={(event) => {
            event.preventDefault();
            void runAction("setup");
          }}
        >
          <label htmlFor="demo-account-password">
            Set dedicated demo password (12+ characters)
            <input
              id="demo-account-password"
              type="password"
              autoComplete="new-password"
              minLength={12}
              value={setupPassword}
              onChange={(event) => setSetupPassword(event.target.value)}
              required
              disabled={loading}
            />
          </label>
          <div className="sim-actions">
            <button className="btn btn-primary" type="submit" disabled={loading || setupPassword.length < 12}>
              {loading ? "Initializing…" : "Initialize demo account"}
            </button>
          </div>
        </form>
      ) : (
        <div className="sim-actions" style={{ marginTop: 16 }}>
          {activeRestriction ? (
            <button className="btn btn-primary" type="button" disabled={loading} onClick={() => void runAction("release")}>
              {loading ? "Updating…" : "Release restriction"}
            </button>
          ) : (
            <button className="btn btn-danger" type="button" disabled={loading} onClick={() => void runAction("restrict")}>
              {loading ? "Updating…" : "Restrict for 30 minutes"}
            </button>
          )}
        </div>
      )}

      {activeRestriction && (
        <div className="sim-hint" style={{ marginTop: 12 }}>
          Active restriction {activeRestriction.id}, expires {new Date(activeRestriction.expires_at).toLocaleString()}.
          {activeRestriction.reason ? ` Reason: ${activeRestriction.reason}` : ""}
        </div>
      )}

      <div className="hr" style={{ margin: "18px 0" }} />
      <div className="kpi-label">Restriction audit history</div>
      {status?.restriction_history.length ? (
        <div className="device-registry-list" style={{ marginTop: 8 }}>
          {status.restriction_history.map((item) => (
            <div className="device-registry-row" key={item.id}>
              <div className="device-registry-copy">
                <strong>{item.status.toUpperCase()} · {item.id}</strong>
                <span>
                  Restricted by {item.created_by} at {new Date(item.created_at).toLocaleString()}
                  {item.released_by &&
                    ` · released by ${item.released_by} at ${item.released_at ? new Date(item.released_at).toLocaleString() : "unknown time"}`}
                </span>
              </div>
              <span className={`badge ${item.status === "active" ? "badge-high" : "badge-medium"}`}>{item.status}</span>
            </div>
          ))}
        </div>
      ) : (
        <div className="device-empty">No account restriction actions recorded.</div>
      )}
    </section>
  );
}

function AuthenticationActivity({
  events,
  loadError,
  refreshing,
  onRefresh,
}: {
  events: AuthenticationEvent[];
  loadError: string;
  refreshing: boolean;
  onRefresh: () => void;
}) {
  const timeline = [...events].slice(0, 12).reverse();
  const times = timeline.map((event) => Date.parse(event.timestamp)).filter(Number.isFinite);
  const minTime = Math.min(...times);
  const span = Math.max(1, Math.max(...times) - minTime);
  const points = timeline.map((event, index) => ({
    event,
    index,
    x: timeline.length < 2 ? 500 : 20 + ((Date.parse(event.timestamp) - minTime) / span) * 960,
    y: event.outcome === "SUCCESS" ? 48 : 132,
  }));

  return (
    <section className="overview-incidents">
      <div className="overview-section-heading">
        <div>
          <div className="heading" style={{ fontSize: 16 }}>Live Mobile &amp; Auth Activity</div>
          <div className="sim-subtitle">Live login requests only · mobile attacker probes appear here in real time</div>
        </div>
        <button type="button" className="btn btn-ghost" onClick={onRefresh} disabled={refreshing}>
          <RefreshCw size={14} className={refreshing ? "animate-spin" : ""} />
          <span style={{ marginLeft: 6 }}>{refreshing ? "Refreshing…" : "Refresh"}</span>
        </button>
      </div>
      {loadError && <div className="sim-alert" role="alert">Authentication events unavailable: {loadError}</div>}

      <div className="panel panel-glow overview-panel" style={{ marginBottom: 12 }}>
        <div className="kpi-label">Recent login timeline</div>
        {points.length ? (
          <>
            <svg viewBox="0 0 1000 170" role="img" aria-label="Timeline of live authentication successes and failures" style={{ width: "100%", height: 150, marginTop: 8 }}>
              <line x1="20" y1="48" x2="980" y2="48" stroke="hsl(var(--foreground) / 0.1)" />
              <line x1="20" y1="132" x2="980" y2="132" stroke="hsl(var(--foreground) / 0.1)" />
              <text x="20" y="30" fill="hsl(var(--muted-foreground))" fontSize="11" fontFamily="IBM Plex Mono, monospace">SUCCESS</text>
              <text x="20" y="118" fill="hsl(var(--muted-foreground))" fontSize="11" fontFamily="IBM Plex Mono, monospace">BLOCKED / FAIL</text>
              {points.length > 1 && <polyline points={points.map(({ x, y }) => `${x},${y}`).join(" ")} fill="none" stroke="hsl(var(--primary) / 0.45)" strokeWidth="2" />}
              {points.map(({ event, x, y, index }) => (
                <circle key={`${event.id}-${index}`} cx={x} cy={y} r="7" fill={event.outcome === "SUCCESS" ? "hsl(var(--threat-safe))" : "hsl(var(--threat-high))"}>
                  <title>{`${event.outcome} · ${event.username} · ${new Date(event.timestamp).toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })} IST`}</title>
                </circle>
              ))}
            </svg>
            <div className="sim-hint">Oldest shown → newest shown · {points.length} persisted live events</div>
          </>
        ) : (
          <div className="device-empty">No live authentication requests recorded yet.</div>
        )}
      </div>

      <div className="panel panel-glow overview-table-wrap">
        <table className="tn-table">
          <thead><tr><th>Timestamp (IST)</th><th>Outcome</th><th>Username</th><th>Source IP</th><th>Event ID</th><th>Reason</th><th>Source</th></tr></thead>
          <tbody>
            {events.length ? events.map((event) => (
              <tr key={event.id}>
                <td className="mono">{new Date(event.timestamp).toLocaleString("en-IN", { timeZone: "Asia/Kolkata" })}</td>
                <td><span className={`badge ${event.outcome === "SUCCESS" ? "badge-ok" : "badge-high"}`}>{event.outcome}</span></td>
                <td>{event.username}</td>
                <td className="mono">{event.source_ip ?? "Unavailable"}</td>
                <td className="mono">{event.id}</td>
                <td>{event.reason ?? "—"}</td>
                <td><span className="badge badge-medium">{event.event_source}</span></td>
              </tr>
            )) : (
              <tr><td colSpan={7} className="overview-empty-row">No live authentication events yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
