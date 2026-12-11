import { describe, expect, it } from "vitest";
import type { NetworkTopology } from "@/services/mlBackendService";
import { applySimulationOverlay } from "@/lib/simulationOverlay";

const topology: NetworkTopology = {
  nodes: [
    { id: "user:sim", label: "Simulated user", type: "user", x: 0, y: 0, compromised: false, propagationRisk: 94, sourceRisk: 94, isSynthetic: true },
    { id: "device:sim", label: "Simulated device", type: "device", x: 0, y: 0, compromised: false, propagationRisk: 75 },
    { id: "asset:finance", label: "Finance database", type: "database", x: 0, y: 0, compromised: false, propagationRisk: 45 },
  ],
  edges: [
    { from: "user:sim", to: "device:sim", active: true, attackPath: false },
    { from: "device:sim", to: "asset:finance", active: true, attackPath: false },
  ],
  assets: [],
  policy_default: "deny",
  propagation: {
    model_version: "risk-propagation-v1",
    parameters: { decay: 0.8, permission_weights: { registered_device: 1, read_policy: 0.6 }, score_range: [0, 100] },
    paths: [],
    simulated_overlays: [{
      source_id: "user:sim",
      source_risk: 94,
      highest_risk_asset_id: "asset:finance",
      paths: [],
      ordered_edges: [
        {
          from: "user:sim", to: "device:sim", permission: "registered device", weight: 1,
          decay: 0.8, factor: 0.8, contribution: 75.2, phase: 1, order: 0,
          asset_id: "asset:finance", path_contribution: 36.096, is_highest_risk_path: true,
        },
        {
          from: "device:sim", to: "asset:finance", permission: "read policy", weight: 0.6,
          decay: 0.8, factor: 0.48, contribution: 36.096, phase: 2, order: 1,
          asset_id: "asset:finance", path_contribution: 36.096, is_highest_risk_path: true,
        },
      ],
    }],
    asset_risks: {},
    node_risks: {},
    unscored_sources: [],
  },
};

describe("simulated propagation overlay", () => {
  it("renders the backend edge order and per-hop risks without changing propagation scores", () => {
    const result = applySimulationOverlay(topology, "user:sim");
    const affectedEdges = result.edges.filter(edge => edge.attackPath);

    expect(affectedEdges.map(edge => [edge.from, edge.to, edge.attackOrder, edge.attackRisk, edge.attackPhase]))
      .toEqual([
        ["user:sim", "device:sim", 0, 75.2, 1],
        ["device:sim", "asset:finance", 1, 36.096, 2],
      ]);
    expect(result.nodes.map(node => [node.id, node.propagationRisk, node.simulatedOverlayRisk]))
      .toEqual([
        ["user:sim", 94, 94],
        ["device:sim", 75, 75.2],
        ["asset:finance", 45, 36.096],
      ]);
    expect(topology.edges.every(edge => !edge.attackPath)).toBe(true);
    expect(topology.nodes.every(node => node.simulatedOverlayRisk === undefined)).toBe(true);
  });

  it("produces the same overlay for the same backend result and leaves other sources unchanged", () => {
    expect(applySimulationOverlay(topology, "user:sim")).toEqual(applySimulationOverlay(topology, "user:sim"));
    expect(applySimulationOverlay(topology, "user:other")).toBe(topology);
  });
});
