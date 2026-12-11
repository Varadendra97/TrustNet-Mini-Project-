import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import OverviewPage from "@/pages/OverviewPage";
import { mlBackendService, type RegisteredDevice } from "@/services/mlBackendService";

const state = vi.hoisted(() => ({ role: "admin", refreshSecurity: vi.fn() }));
vi.mock("@/components/Layout", () => ({ Layout: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/PageTransition", () => ({ default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/NetworkGraph", () => ({
  NetworkGraph: ({ propagationMode }: { propagationMode?: boolean }) =>
    <div data-testid="overview-network-graph" data-propagation-mode={String(Boolean(propagationMode))}>graph</div>,
}));
vi.mock("@/store/auth-context", () => ({ useAuth: () => ({ role: state.role }) }));
vi.mock("@/store/security-context", () => ({
  useSecurity: () => {
    const [includeSimulated, setIncludeSimulated] = useState(false);
    return { nodes: [{ id: "n1", label: "A very long resource name without truncation", type: "app" }],
      demoTopology: false, graphSimulated: false, refreshSecurity: state.refreshSecurity, includeSimulated, setIncludeSimulated };
  },
}));
vi.mock("@/services/mlBackendService", () => ({
  BackendUnavailableError: class BackendUnavailableError extends Error {},
  mlBackendService: {
    getDashboardSummary: vi.fn(), getDevices: vi.fn(), changeDeviceStatus: vi.fn(),
    onThreatEvent: vi.fn(() => () => {}),
  },
}));

describe("Overview device controls", () => {
  let container: HTMLDivElement;
  let root: Root;
  let device: RegisteredDevice;
  const button = (text: string) => Array.from(container.querySelectorAll("button")).find((item) => item.textContent === text)!;
  const radio = (text: string) => Array.from(container.querySelectorAll<HTMLInputElement>('input[type="radio"]'))
    .find(item => item.parentElement?.textContent?.trim() === text)!;

  beforeEach(() => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    state.role = "admin";
    state.refreshSecurity.mockReset().mockResolvedValue(undefined);
    device = { device_id: "dev-1", user_id: "user-1", fingerprint_hash: "hash", first_seen: "2026-01-01",
      last_seen: "2026-01-01", trust_status: "unknown", label: "Chrome on Windows", quarantined: false, is_synthetic: false };
    vi.mocked(mlBackendService.getDashboardSummary).mockImplementation(async (include) => ({
      generated_at: "", overall_risk: { average: include ? 40 : 10, maximum: include ? 70 : 10, users_scored: include ? 2 : 1 },
      active_incident_count: include ? 1 : 0, network_anomalies: 0,
      device_counts: { total: 1, trusted: Number(device.trust_status === "trusted"),
        unknown: Number(device.trust_status === "unknown"), flagged: Number(device.trust_status === "flagged") },
      recent_incidents: [], data_scope: "test",
    }));
    vi.mocked(mlBackendService.getDevices).mockImplementation(async () => ({ devices: [{ ...device }], count: 1 }));
    vi.mocked(mlBackendService.changeDeviceStatus).mockImplementation(async (_id, status) => {
      device = { ...device, trust_status: status };
      return {};
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    vi.spyOn(window, "prompt").mockReturnValue("Investigation");
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.restoreAllMocks();
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  it("makes trust transitions reversible, confirms changes, and refreshes risk", async () => {
    await act(async () => root.render(<MemoryRouter><OverviewPage /></MemoryRouter>));
    expect(button("unknown").disabled).toBe(true);
    await act(async () => button("trusted").click());
    expect(mlBackendService.changeDeviceStatus).toHaveBeenLastCalledWith("dev-1", "trusted", "");
    expect(button("trusted").getAttribute("aria-pressed")).toBe("true");
    await act(async () => button("unknown").click());
    expect(button("unknown").getAttribute("aria-pressed")).toBe("true");
    await act(async () => button("flagged").click());
    expect(mlBackendService.changeDeviceStatus).toHaveBeenLastCalledWith("dev-1", "flagged", "Investigation");
    expect(state.refreshSecurity).toHaveBeenCalledTimes(3);
    expect(window.confirm).toHaveBeenCalledTimes(3);
  });

  it("requires a flagging reason and hides controls from analysts", async () => {
    vi.mocked(window.prompt).mockReturnValue(" ");
    await act(async () => root.render(<MemoryRouter><OverviewPage /></MemoryRouter>));
    await act(async () => button("flagged").click());
    expect(container.textContent).toContain("A reason is required");
    expect(mlBackendService.changeDeviceStatus).not.toHaveBeenCalled();
    state.role = "analyst";
    await act(async () => root.render(<MemoryRouter><OverviewPage /></MemoryRouter>));
    expect(container.querySelector('[aria-label="Trust status for Chrome on Windows"]')).toBeNull();
  });

  it("defaults to live data and can include simulations; full topology labels remain accessible", async () => {
    await act(async () => root.render(<MemoryRouter><OverviewPage /></MemoryRouter>));
    expect(mlBackendService.getDashboardSummary).toHaveBeenLastCalledWith(false);
    expect(container.querySelector('[data-testid="overview-network-graph"]')?.getAttribute("data-propagation-mode")).toBe("true");
    expect(radio("Live only").checked).toBe(true);
    expect(container.textContent).not.toContain("Known simulated or mixed users excluded");
    expect(container.textContent).toContain("A very long resource name without truncation");
    await act(async () => radio("Include simulated").click());
    expect(mlBackendService.getDashboardSummary).toHaveBeenLastCalledWith(true);
    expect(mlBackendService.getDevices).toHaveBeenLastCalledWith(undefined, true);
    expect(container.textContent).toContain("40.0");
    expect(radio("Include simulated").checked).toBe(true);
  });
});
