import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import RiskPropagationPage from "@/pages/RiskPropagationPage";
import type { NetworkNode } from "@/data/mockData";
import { mlBackendService } from "@/services/mlBackendService";

const makeNode = (id: string, type: NetworkNode["type"], score: number | null, simulated = false): NetworkNode =>
  ({
    id, label: id, type, x: 0, y: 0, compromised: false, propagationRisk: score ?? 0,
    sourceRisk: score, isSynthetic: simulated, propagationReason: score == null ? "No score recorded." : "Fused user risk.",
  });
const liveNodes = [
  makeNode("user:live", "user", 40), makeNode("device:live", "device", 40),
  makeNode("user:unscored", "user", null),
  makeNode("asset:protected", "database", null),
];
const demoNodes = [
  makeNode("user:demo", "user", 90, true), makeNode("device:demo", "device", 90, true),
];
const hop = (from: string, to: string, permission: string, weight: number, contribution: number) =>
  ({ from, to, permission, weight, decay: 0.8, factor: contribution / 40, contribution });
const livePaths = [
  {
    source_id: "user:live", asset_id: "asset:protected", source_risk: 40, contribution: 15.36,
    hops: [
      hop("user:live", "device:live", "registered device", 1, 32),
      { ...hop("device:live", "asset:protected", "read policy", 0.6, 15.36), factor: 0.384 },
    ],
  },
  {
    source_id: "device:live", asset_id: "asset:protected", source_risk: 40, contribution: 19.2,
    hops: [{ ...hop("device:live", "asset:protected", "read policy", 0.6, 19.2), factor: 0.48 }],
  },
];
const graph = {
  nodes: [...liveNodes, ...demoNodes],
  edges: [
    { from: "user:live", to: "device:live", active: true, attackPath: false },
    { from: "device:live", to: "asset:protected", active: true, attackPath: false },
    { from: "user:demo", to: "device:demo", active: true, attackPath: false },
    { from: "device:demo", to: "asset:protected", active: true, attackPath: false },
  ],
  assets: [],
  policy_default: "deny" as const,
  propagation: {
    model_version: "risk-propagation-v1",
    parameters: { decay: 0.8, permission_weights: { registered_device: 1, read_policy: 0.6 }, score_range: [0, 100] as [number, number] },
    paths: [
      ...livePaths,
      {
        source_id: "user:demo", asset_id: "asset:protected", source_risk: 90, contribution: 34.56,
        hops: [
          { ...hop("user:demo", "device:demo", "registered device", 1, 72), factor: 0.8 },
          { ...hop("device:demo", "asset:protected", "read policy", 0.6, 34.56), factor: 0.384 },
        ],
      },
      {
        source_id: "device:demo", asset_id: "asset:protected", source_risk: 90, contribution: 43.2,
        hops: [{ ...hop("device:demo", "asset:protected", "read policy", 0.6, 43.2), factor: 0.48 }],
      },
    ],
    simulated_overlays: [{
      source_id: "user:demo",
      source_risk: 90,
      highest_risk_asset_id: "asset:protected",
      paths: [],
      ordered_edges: [
        {
          from: "user:demo", to: "device:demo", permission: "registered device", weight: 1,
          decay: 0.8, factor: 0.8, contribution: 72, phase: 1, order: 0,
          asset_id: "asset:protected", path_contribution: 34.56, is_highest_risk_path: true,
        },
        {
          from: "device:demo", to: "asset:protected", permission: "read policy", weight: 0.6,
          decay: 0.8, factor: 0.48, contribution: 34.56, phase: 2, order: 1,
          asset_id: "asset:protected", path_contribution: 34.56, is_highest_risk_path: true,
        },
      ],
    }],
    asset_risks: { "asset:protected": { contribution: 43.2, source_id: "device:demo", label: "asset:protected" } },
    node_risks: {},
    unscored_sources: [{ source_id: "user:unscored", reason: "No fused score recorded." }],
  },
};
const liveGraph = {
  ...graph,
  nodes: liveNodes,
  edges: graph.edges.slice(0, 2),
  propagation: {
    ...graph.propagation,
    paths: livePaths,
    asset_risks: { "asset:protected": { contribution: 19.2, source_id: "device:live", label: "asset:protected" } },
  },
};

vi.mock("@/components/Layout", () => ({ Layout: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/PageTransition", () => ({ default: ({ children }: { children: React.ReactNode }) => <>{children}</> }));
vi.mock("@/components/NetworkGraph", () => ({
  NetworkGraph: ({ graphNodes, graphEdges, onNodeClick }: {
    graphNodes: NetworkNode[];
    graphEdges: Array<{ from: string; to: string; attackPath?: boolean; attackOrder?: number }>;
    onNodeClick: (id: string) => void;
  }) => <div aria-label="3D propagation graph">
    <output data-testid="overlay-edges">{graphEdges.filter(edge => edge.attackPath)
      .sort((a, b) => (a.attackOrder ?? 0) - (b.attackOrder ?? 0))
      .map(edge => `${edge.from}>${edge.to}`).join(",")}</output>
    {graphNodes.map(node => <button key={node.id} type="button" onClick={() => onNodeClick(node.id)}>Inspect {node.id}</button>)}
  </div>,
}));
vi.mock("@/store/security-context", () => ({
  useSecurity: () => {
    const [includeSimulated, setIncludeSimulated] = useState(false);
    const [simulationSourceId, setSimulationSourceId] = useState<string | null>(null);
    return {
      includeSimulated, setIncludeSimulated, simulationSourceId,
      simulateAttack: async () => {
        setIncludeSimulated(true);
        setSimulationSourceId("user:demo");
        return "user:demo";
      },
      resetSimulation: async () => setSimulationSourceId(null),
      isSimulating: false, isStopping: false, attackChainError: "",
    };
  },
}));
vi.mock("@/store/auth-context", () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock("@/services/mlBackendService", () => ({
  mlBackendService: {
    getNetworkTopology: vi.fn(async (includeSimulated = false) => includeSimulated ? graph : liveGraph),
    getRestrictThreshold: vi.fn(async () => ({ restrict_threshold: 61, minimum: 0, maximum: 100 })),
  },
}));

describe("risk propagation page", () => {
  let container: HTMLDivElement;
  let root: Root;
  const button = (text: string) => Array.from(container.querySelectorAll("button")).find(item => item.textContent?.includes(text))!;
  const radio = (text: string) => Array.from(container.querySelectorAll<HTMLInputElement>('input[type="radio"]'))
    .find(item => item.parentElement?.textContent?.trim() === text)!;
  beforeEach(() => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  it("renders backend paths, scopes simulated identities, and switches between 3D and Layers", async () => {
    await act(async () => root.render(<RiskPropagationPage />));
    expect(container.textContent).toContain("19.20");
    expect(container.textContent).toContain("3D");
    expect(container.textContent).not.toContain("user:demo");
    const modelToggle = button("How this is calculated");
    expect(modelToggle.getAttribute("aria-expanded")).toBe("false");
    expect(container.querySelector("#risk-model-details")?.hasAttribute("hidden")).toBe(true);
    expect(container.textContent).toContain("This estimate does not trigger an enforcement tier.");
    expect(container.textContent).toContain("Deterministic model. Shows potential access, not proof of compromise. Asset risk is the highest path, not a sum.");

    await act(async () => button("Inspect user:live").click());
    expect(container.textContent).toContain("Starting risk: 40.00 / 100 (current fused user risk score).");
    expect(container.textContent).toContain("registered device × 1 × 0.8 decay = 32.00");
    expect(container.textContent).toContain("read policy × 0.6 × 0.8 decay = 15.36");

    await act(async () => button("Inspect user:unscored").click());
    expect(container.textContent).toContain("Excluded (no score): No fused score recorded.");

    await act(async () => button("How this is calculated").click());
    expect(button("How this is calculated").getAttribute("aria-expanded")).toBe("true");
    expect(container.querySelector("#risk-model-details")?.hasAttribute("hidden")).toBe(false);
    expect(container.textContent).toContain("risk-propagation-v1");
    expect(container.textContent).toContain("Registered device");
    expect(container.textContent).toContain("Sources without a fused score are excluded (no score).");

    await act(async () => radio("Include simulated").click());
    expect(container.textContent).toContain("43.20");
    expect(container.textContent).toContain("user:demo");
    await act(async () => button("Inspect user:demo").click());
    expect(container.querySelector(".propagation-source-badge")?.textContent).toBe("SIMULATED / MIXED");

    await act(async () => radio("Layers").click());
    expect(radio("3D").checked).toBe(false);
    expect(radio("Layers").checked).toBe(true);
    await act(async () => button("asset:protected").click());
    expect(container.textContent).toContain("maximum contribution: 43.20");
  });

  it("uses the backend ordered edges for a simulated overlay and clears them on reset", async () => {
    await act(async () => root.render(<RiskPropagationPage />));
    await act(async () => button("Simulate Attack").click());
    expect(container.textContent).toContain("SIMULATED OVERLAY · DATA EXFILTRATION SCENARIO");
    expect(container.querySelector('[data-testid="overlay-edges"]')?.textContent)
      .toBe("user:demo>device:demo,device:demo>asset:protected");

    await act(async () => button("Stop / Reset").click());
    expect(container.querySelector('[data-testid="overlay-edges"]')?.textContent).toBe("");
  });

  it("shows the configured restrict tier at or above the backend threshold", async () => {
    const highRiskGraph = {
      ...liveGraph,
      propagation: {
        ...liveGraph.propagation,
        asset_risks: { "asset:protected": { contribution: 70, source_id: "device:live", label: "asset:protected" } },
      },
    };
    vi.mocked(mlBackendService.getNetworkTopology).mockResolvedValueOnce(highRiskGraph);

    await act(async () => root.render(<RiskPropagationPage />));
    expect(container.textContent).toContain("This estimate reaches the configured restrict tier.");
    expect(container.textContent).not.toContain("This estimate does not trigger an enforcement tier.");
  });
});
