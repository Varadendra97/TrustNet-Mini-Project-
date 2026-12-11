import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SecurityProvider } from "@/store/securityStore";
import { useSecurity } from "@/store/security-context";
import { BackendUnavailableError, mlBackendService, type BackendIncident, type NetworkTopology } from "@/services/mlBackendService";
import { isSimulatedIncident } from "@/lib/dataProvenance";
import { Layout } from "@/components/Layout";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/services/mlBackendService", () => ({
  BackendUnavailableError: class BackendUnavailableError extends Error {},
  mlBackendService: {
    getNetworkTopology: vi.fn(),
    getDashboardSummary: vi.fn(),
    getLiveThreat: vi.fn(),
    getAttackChainStatus: vi.fn(),
    onThreatEvent: vi.fn(() => () => {}),
    connectWebSocket: vi.fn(),
    disconnectWebSocket: vi.fn(),
    replayDemoScenario: vi.fn(),
    stopAttackChain: vi.fn(),
    resetLiveThreat: vi.fn(),
    getWsState: vi.fn(() => "offline"),
    onWsState: vi.fn(() => () => {}),
  },
}));

vi.mock("@/store/auth-context", () => ({
  useAuth: () => ({ user: { email: "test@example.test", role: "admin" }, hasPermission: () => true }),
}));

function Probe() {
  const { riskOrigin, systemRiskScore, graphSimulated, nodes, edges, topologyStatus, topologyError, alertSimulated, alertRiskScore, simulationSourceId, simulateAttack, resetSimulation, stopAttackChain, attackChainError, isStopping } = useSecurity();
  return <div>
    <span data-testid="source">{riskOrigin}:{systemRiskScore}</span>
    <span data-testid="alert">{String(alertSimulated)}:{alertRiskScore}</span>
    <span data-testid="graph">{String(graphSimulated)}</span>
    <span data-testid="simulation">{simulationSourceId ?? "none"}:{edges.filter(edge => edge.attackPath).length}</span>
    <span data-testid="topology">{topologyStatus}:{nodes.length}:{topologyError}</span>
    <button onClick={simulateAttack}>Simulate</button>
    <button onClick={resetSimulation} disabled={isStopping}>Reset</button>
    <button onClick={stopAttackChain} disabled={isStopping}>Stop</button>
    <span data-testid="error">{attackChainError}</span>
  </div>;
}

describe("Security data provenance", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.clearAllMocks();
    const overlayEdge = {
      from: "user:demo", to: "asset:demo", permission: "read policy", weight: 0.6, decay: 0.8,
      factor: 0.48, contribution: 45.12, phase: 1, order: 0, asset_id: "asset:demo",
      path_contribution: 45.12, is_highest_risk_path: true,
    };
    const demoTopology: NetworkTopology = {
      nodes: [
        { id: "user:demo", label: "Simulated user", type: "user" as const, x: 0, y: 0, compromised: false, propagationRisk: 94, sourceRisk: 94, isSynthetic: true },
        { id: "asset:demo", label: "Demo asset", type: "database" as const, x: 0, y: 0, compromised: false, propagationRisk: 45 },
      ],
      edges: [{ from: "user:demo", to: "asset:demo", active: true, attackPath: false }],
      assets: [], policy_default: "deny" as const,
      propagation: {
        model_version: "risk-propagation-v1",
        parameters: { decay: 0.8, permission_weights: { registered_device: 1, read_policy: 0.6 }, score_range: [0, 100] },
        paths: [], asset_risks: {}, node_risks: {}, unscored_sources: [],
        simulated_overlays: [{
          source_id: "user:demo", source_risk: 94, highest_risk_asset_id: "asset:demo", paths: [],
          ordered_edges: [overlayEdge],
        }],
      },
    };
    vi.mocked(mlBackendService.getNetworkTopology).mockImplementation(async includeSimulated => includeSimulated
      ? demoTopology
      : { ...demoTopology, nodes: [], edges: [], propagation: { ...demoTopology.propagation, simulated_overlays: [] } });
    vi.mocked(mlBackendService.getDashboardSummary).mockResolvedValue({
      generated_at: "2026-12-01T00:00:00Z",
      overall_risk: { average: 20, maximum: 42, users_scored: 1 },
      active_incident_count: 0, network_anomalies: 0,
      device_counts: { total: 0, trusted: 0, unknown: 0, flagged: 0 },
      recent_incidents: [], data_scope: "test",
    });
    vi.mocked(mlBackendService.getLiveThreat).mockResolvedValue({ active: false });
    vi.mocked(mlBackendService.getAttackChainStatus).mockResolvedValue({ running: false, latest: null, incident_count: 0, error: null });
    vi.mocked(mlBackendService.stopAttackChain).mockResolvedValue({});
    vi.mocked(mlBackendService.resetLiveThreat).mockResolvedValue();
    vi.mocked(mlBackendService.replayDemoScenario).mockResolvedValue({
      status: "replayed", scenario_id: "data_exfiltration", source_id: "user:demo",
      scenario_title: "Test", synthetic_only: true, risk: { score: 94, level: "critical" },
      incident: null, notice: "Synthetic",
    });
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("uses the backend replay source and overlay without fabricating a client-side risk score", async () => {
    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    expect(mlBackendService.getNetworkTopology).toHaveBeenLastCalledWith(false);
    expect(container.querySelector('[data-testid="source"]')?.textContent).toBe("summary:42");
    await act(async () => {
      container.querySelector("button")?.click();
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(mlBackendService.getNetworkTopology).toHaveBeenLastCalledWith(true);
    expect(mlBackendService.replayDemoScenario).toHaveBeenCalledWith("data_exfiltration");
    expect(container.querySelector('[data-testid="source"]')?.textContent).toBe("summary:42");
    expect(container.querySelector('[data-testid="alert"]')?.textContent).toBe("false:0");
    expect(container.querySelector('[data-testid="graph"]')?.textContent).toBe("true");
    expect(container.querySelector('[data-testid="simulation"]')?.textContent).toBe("user:demo:1");
  });

  it("marks unreachable backend values unavailable instead of treating mock data as live risk", async () => {
    vi.mocked(mlBackendService.getNetworkTopology).mockRejectedValue(new BackendUnavailableError());
    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    expect(container.querySelector('[data-testid="source"]')?.textContent).toBe("unavailable:0");
  });

  it("keeps the last good topology during failures and retries with backoff", async () => {
    const node = {
      id: "user:live-user", label: "Live user", type: "user" as const, x: 0, y: 0,
      compromised: false, propagationRisk: 20,
    };
    let requestCount = 0;
    vi.mocked(mlBackendService.getNetworkTopology).mockImplementation(async () => {
      requestCount += 1;
      if (requestCount > 1) throw new Error("upstream returned 503");
      return {
        nodes: [node], edges: [], assets: [], policy_default: "deny",
        propagation: {
          model_version: "risk-propagation-v1",
          parameters: { decay: 0.8, permission_weights: { registered_device: 1, read_policy: 0.6 }, score_range: [0, 100] },
          paths: [], asset_risks: {}, node_risks: {}, unscored_sources: [], simulated_overlays: [],
        },
      };
    });

    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    expect(container.querySelector('[data-testid="topology"]')?.textContent).toBe("ready:1:");

    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(container.querySelector('[data-testid="topology"]')?.textContent).toBe("stale:1:");
    expect(mlBackendService.getNetworkTopology).toHaveBeenCalledTimes(2);

    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(mlBackendService.getNetworkTopology).toHaveBeenCalledTimes(3);
    expect(container.querySelector('[data-testid="topology"]')?.textContent).toBe("stale:1:");
    await act(async () => { await vi.advanceTimersByTimeAsync(4_000); });
    expect(mlBackendService.getNetworkTopology).toHaveBeenCalledTimes(4);
    expect(container.querySelector('[data-testid="topology"]')?.textContent).toBe("stale:1:upstream returned 503");
  });

  it("labels the sidebar risk according to the selected data scope", async () => {
    function ScopeControl() {
      const { setIncludeSimulated } = useSecurity();
      return <button onClick={() => setIncludeSimulated(true)}>Include simulated scope</button>;
    }

    await act(async () => root.render(
      <MemoryRouter>
        <SecurityProvider>
          <ScopeControl />
          <Layout><div /></Layout>
        </SecurityProvider>
      </MemoryRouter>,
    ));
    expect(container.textContent).toContain("HIGHEST LIVE USER RISK");
    await act(async () => container.querySelector("button")?.click());
    expect(container.textContent).toContain("HIGHEST USER RISK · SIMULATED INCLUDED");
  });

  it("does not mistake an individual real login threat score for the highest user risk", async () => {
    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    const calls = vi.mocked(mlBackendService.onThreatEvent).mock.calls;
    const handler = calls[calls.length - 1]?.[0];
    expect(handler).toBeDefined();
    await act(async () => handler?.({
      type: "login_threat", active: true, phase: "login", risk_score: 80,
      threat_level: "high", anomalies: [], timestamp: "2026-12-01T00:00:00Z",
    }));
    expect(container.querySelector('[data-testid="source"]')?.textContent).toBe("summary:42");
    expect(container.querySelector('[data-testid="alert"]')?.textContent).toBe("false:80");
  });

  it("runs only one reset while a stop request is pending", async () => {
    let finish!: (value: Record<string, unknown>) => void;
    vi.mocked(mlBackendService.stopAttackChain).mockReturnValue(new Promise(resolve => { finish = resolve; }));
    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    const reset = container.querySelectorAll("button")[1];
    await act(async () => { reset.click(); reset.click(); });
    expect(mlBackendService.stopAttackChain).toHaveBeenCalledOnce();
    expect(reset.disabled).toBe(true);
    await act(async () => finish({}));
    expect(mlBackendService.resetLiveThreat).toHaveBeenCalledOnce();
    expect(reset.disabled).toBe(false);
  });

  it("shares the stop request and stays disabled until the overlapping reset completes", async () => {
    let finishStop!: (value: Record<string, unknown>) => void;
    let finishReset!: () => void;
    vi.mocked(mlBackendService.stopAttackChain).mockReturnValue(new Promise(resolve => { finishStop = resolve; }));
    vi.mocked(mlBackendService.resetLiveThreat).mockReturnValue(new Promise(resolve => { finishReset = resolve; }));
    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    const buttons = container.querySelectorAll("button");
    await act(async () => { buttons[2].click(); buttons[1].click(); });
    expect(mlBackendService.stopAttackChain).toHaveBeenCalledOnce();
    await act(async () => finishStop({}));
    expect(buttons[1].disabled).toBe(true);
    await act(async () => finishReset());
    expect(buttons[1].disabled).toBe(false);
  });

  it.each(["stop", "reset"])("surfaces a failed %s without leaving controls disabled", async (failure) => {
    if (failure === "stop") vi.mocked(mlBackendService.stopAttackChain).mockRejectedValue(new Error("stop failed"));
    else vi.mocked(mlBackendService.resetLiveThreat).mockRejectedValue(new Error("reset failed"));
    await act(async () => root.render(<SecurityProvider><Probe /></SecurityProvider>));
    const reset = container.querySelectorAll("button")[1];
    await act(async () => reset.click());
    expect(container.querySelector('[data-testid="error"]')?.textContent).toBe(`${failure} failed`);
    expect(reset.disabled).toBe(false);
    if (failure === "stop") expect(mlBackendService.resetLiveThreat).not.toHaveBeenCalled();
  });
});

it("identifies explicitly simulated incidents without mislabelling ordinary incidents", () => {
  const incident: BackendIncident = {
    id: "INC-1", title: "Test", severity: "High", user_id: "u", device_id: null,
    risk_score: 70, status: "open", version: 1, created_at: "", updated_at: "",
    response_action: null, risk_breakdown: {}, evidence: ["Synthetic scenario: test"],
  };
  expect(isSimulatedIncident(incident)).toBe(true);
  expect(isSimulatedIncident({ ...incident, evidence: ["Normal recorded evidence"] })).toBe(false);
});
