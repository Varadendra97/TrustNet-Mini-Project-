import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import AttackerSimulatorPage from "@/pages/AttackerSimulatorPage";
import IncidentCenterPage from "@/pages/IncidentCenterPage";
import { mlBackendService, type BackendIncident } from "@/services/mlBackendService";

type DemoScenarioReplay = Awaited<ReturnType<typeof mlBackendService.replayDemoScenario>>;

vi.mock("@/components/Layout", () => ({ Layout: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/PageTransition", () => ({ default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/store/auth-context", () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock("@/services/mlBackendService", () => ({
  BackendUnavailableError: class BackendUnavailableError extends Error {},
  mlBackendService: {
    getAuthenticationEvents: vi.fn(),
    getDemoAccountStatus: vi.fn(),
    replayDemoScenario: vi.fn(),
    resetDemo: vi.fn(),
    getIncidents: vi.fn(),
    getIncidentEvents: vi.fn(),
    getIncidentLifecycle: vi.fn(),
    transitionIncident: vi.fn(),
    getIncidentAgentView: vi.fn(),
    getAccountRestrictions: vi.fn(),
    releaseAccountRestriction: vi.fn(),
    getAgentLearning: vi.fn(),
    getAgentAutonomy: vi.fn(),
    onThreatEvent: vi.fn(() => () => {}),
  },
}));

const incident: BackendIncident = {
  id: "INC-TEST", title: "Test incident", severity: "High", user_id: "demo-stolen_credentials",
  device_id: null, risk_score: 64, status: "open", created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z", response_action: "mfa_step_up_required", version: 1,
  replay_id: "run1", evidence: ["Synthetic scenario: stolen credentials"],
  risk_breakdown: {
    classifier: { label: "credential_theft", confidence: 90, contribution: 9, source: "scripted" },
    device_trust: { status: "unknown", penalty: 50, contribution: 10 },
    physical: { score: null, contribution: null },
  },
};

describe("simulated scenario workflow", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.clearAllMocks();
    vi.mocked(mlBackendService.getAuthenticationEvents).mockResolvedValue({ events: [], count: 0, data_scope: "test" });
    vi.mocked(mlBackendService.getDemoAccountStatus).mockResolvedValue({ account: null, restriction: null, restriction_history: [] });
    vi.mocked(mlBackendService.resetDemo).mockResolvedValue({ status: "reset", message: "Demo activity reset.", preserved: ["users", "audit_entries"] });
    vi.mocked(mlBackendService.getIncidents).mockResolvedValue({ incidents: [incident], count: 1 });
    vi.mocked(mlBackendService.getIncidentEvents).mockResolvedValue({ events: [], count: 0 });
    vi.mocked(mlBackendService.getIncidentLifecycle).mockResolvedValue({ transitions: [], count: 0 });
    vi.mocked(mlBackendService.getAccountRestrictions).mockResolvedValue({ restrictions: [] });
    vi.mocked(mlBackendService.getIncidentAgentView).mockResolvedValue({
      incident_id: incident.id, responses: [], feedback: [], activity: [], notifications: [],
      investigation: {
        verdict: "likely_malicious", confidence: 0.9, fired_rules: [], rules: [],
        investigated_at: incident.created_at, read_only: true,
        attack_type: {
          type: "stolen_credentials", confidence: 0.82, recommended_action: "require_mfa",
          method: "deterministic_evidence_rules",
          evidence_summary: { failed_logins: 3, successful_logins: 1, sensitive_events: 0, fired_rules: [] },
        },
      },
    });
    vi.mocked(mlBackendService.getAgentLearning).mockResolvedValue({
      labeled_incidents: 0, min_labels_required: 10, default_accuracy: null, learned_accuracy: null,
      accuracy_delta: null, applied: false, status: "insufficient_data", active_weights: {},
    });
    vi.mocked(mlBackendService.getAgentAutonomy).mockResolvedValue({
      autonomy_mode: "recommend", kill_switch: false, auto_max_per_hour: 5, auto_min_confidence: 0.7,
    });
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.unstubAllGlobals();
  });

  it("shows all scenarios, prevents duplicate submissions, and links to the resulting incident", async () => {
    let finish!: (value: DemoScenarioReplay) => void;
    vi.mocked(mlBackendService.replayDemoScenario).mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    await act(async () => root.render(<MemoryRouter><AttackerSimulatorPage /></MemoryRouter>));
    const radios = container.querySelectorAll<HTMLInputElement>('fieldset[aria-label="Simulated scenario"] input[type="radio"]');
    expect(radios).toHaveLength(5);
    const bruteForce = container.querySelector<HTMLInputElement>('fieldset[aria-label="Simulated scenario"] input[value="brute_force"]')!;
    await act(async () => bruteForce.click());
    const form = bruteForce.closest("form")!;
    await act(async () => {
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    });
    expect(mlBackendService.replayDemoScenario).toHaveBeenCalledOnce();
    expect(mlBackendService.replayDemoScenario).toHaveBeenCalledWith("brute_force");
    expect(container.textContent).toContain("Fictional signals only, not live attacks.");
    expect(bruteForce.disabled).toBe(true);
    await act(async () => finish({
      status: "replayed", scenario_id: "brute_force", scenario_title: "Brute force", synthetic_only: true,
      risk: { score: 64.4, level: "high" }, incident, notice: "Synthetic",
    }));
    expect(container.querySelector('a[href="/incidents?incident=INC-TEST"]')?.textContent).toBe("Open incident");
    expect(bruteForce.disabled).toBe(false);
  });

  it("confirms demo reset in-app and submits it only once while pending", async () => {
    let finish!: (value: { status: string; message: string; preserved: string[] }) => void;
    vi.mocked(mlBackendService.resetDemo).mockReturnValue(new Promise((resolve) => { finish = resolve; }));
    await act(async () => root.render(<MemoryRouter><AttackerSimulatorPage /></MemoryRouter>));
    const reset = Array.from(container.querySelectorAll("button")).find((button) => button.textContent === "Reset demo activity")!;
    await act(async () => reset.click());
    const dialog = container.querySelector<HTMLElement>('[role="dialog"]')!;
    expect(dialog.textContent).toContain("DEMO_MODE");
    const confirm = Array.from(dialog.querySelectorAll("button")).find((button) => button.textContent === "Confirm reset")!;
    await act(async () => {
      confirm.click();
      confirm.click();
    });
    expect(mlBackendService.resetDemo).toHaveBeenCalledOnce();
    expect(confirm.disabled).toBe(true);
    await act(async () => finish({ status: "reset", message: "Demo activity reset.", preserved: ["users", "audit_entries"] }));
    expect(container.querySelector('[role="dialog"]')).toBeNull();
    expect(container.textContent).toContain("Demo activity reset.");
  });

  it("distinguishes scripted classifier confidence from evidence-rule confidence and has no legacy approval button", async () => {
    vi.mocked(mlBackendService.getIncidents).mockResolvedValue({
      incidents: [{ ...incident, id: "INC-OTHER", title: "Other incident" }, incident], count: 2,
    });
    await act(async () => root.render(<MemoryRouter initialEntries={["/incidents?incident=INC-TEST"]}><IncidentCenterPage /></MemoryRouter>));
    expect(container.querySelector('[aria-pressed="true"]')?.textContent).toContain("INC-TEST");
    expect(container.textContent).toContain("90% scripted classifier confidence");
    expect(container.textContent).toContain("82% evidence-rule confidence");
    expect(container.textContent).toContain("unknown · 50.0 penalty");
    expect(container.textContent?.match(/Not implemented/g)).toHaveLength(1);
    expect(container.textContent).not.toContain("Approve action");
    expect(container.textContent).not.toContain("True positive");
    expect(container.textContent).not.toContain("False positive");
    expect(container.textContent).not.toContain("flag and quarantine the associated device");
  });

  it("requires a dialog disposition and submits the current incident version", async () => {
    vi.mocked(mlBackendService.transitionIncident).mockResolvedValue({
      incident: { ...incident, status: "resolved", version: 2 },
      transition: {
        id: "LCT-1", incident_id: incident.id, version: 2, action: "resolve",
        from_status: "open", to_status: "resolved", actor: "user:analyst",
        reason: "Confirmed activity.", target: null, disposition: "true_positive",
        learning_verdict: "true_positive", learning_excluded: false, created_at: "2026-01-02T00:00:00Z",
      },
    });
    await act(async () => root.render(<MemoryRouter initialEntries={["/incidents?incident=INC-TEST"]}><IncidentCenterPage /></MemoryRouter>));
    const resolve = Array.from(container.querySelectorAll("button")).find((button) => button.textContent === "Resolve");
    await act(async () => {
      resolve?.click();
      await Promise.resolve();
    });
    const dialog = container.querySelector<HTMLElement>('[role="dialog"]')!;
    expect(dialog.textContent).toContain("Resolution note");
    expect(dialog.textContent).toContain("True positive");
    const note = dialog.querySelector<HTMLTextAreaElement>("textarea")!;
    const valueSetter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")?.set;
    await act(async () => {
      valueSetter?.call(note, "Confirmed credential misuse.");
      note.dispatchEvent(new Event("input", { bubbles: true }));
    });
    const truePositive = dialog.querySelector<HTMLInputElement>('input[value="true_positive"]')!;
    await act(async () => truePositive.click());
    expect(dialog.textContent).toContain("excluded and will not feed learning");
    await act(async () => dialog.querySelector<HTMLFormElement>("form")!.dispatchEvent(
      new Event("submit", { bubbles: true, cancelable: true }),
    ));
    expect(mlBackendService.transitionIncident).toHaveBeenCalledWith(incident.id, "resolve", {
      expected_version: 1,
      resolution_note: "Confirmed credential misuse.",
      disposition: "true_positive",
    });
  });

  it("shows a replay error and enables retry", async () => {
    vi.mocked(mlBackendService.replayDemoScenario).mockRejectedValue(new Error("Replay unavailable"));
    await act(async () => root.render(<MemoryRouter><AttackerSimulatorPage /></MemoryRouter>));
    const radio = container.querySelector<HTMLInputElement>('fieldset[aria-label="Simulated scenario"] input[type="radio"]')!;
    await act(async () => radio.closest("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
    expect(container.querySelector('[role="alert"]')?.textContent).toContain("Replay unavailable");
    expect(radio.disabled).toBe(false);
  });
});
