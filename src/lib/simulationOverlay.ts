import type { NetworkTopology } from "@/services/mlBackendService";

export function applySimulationOverlay(topology: NetworkTopology, sourceId: string | null): NetworkTopology {
  const overlay = topology.propagation.simulated_overlays?.find(item => item.source_id === sourceId);
  if (!overlay) return topology;

  const edgeById = new Map(overlay.ordered_edges.map(edge => [`${edge.from}>${edge.to}`, edge]));
  const nodeRisk = new Map<string, number>([[overlay.source_id, overlay.source_risk]]);
  for (const edge of overlay.ordered_edges) {
    nodeRisk.set(edge.to, Math.max(nodeRisk.get(edge.to) ?? 0, edge.contribution));
  }

  return {
    ...topology,
    nodes: topology.nodes.map(node => {
      const risk = nodeRisk.get(node.id);
      return risk === undefined ? node : { ...node, simulatedOverlayRisk: risk };
    }),
    edges: topology.edges.map(edge => {
      const overlayEdge = edgeById.get(`${edge.from}>${edge.to}`);
      return overlayEdge ? {
        ...edge,
        attackPath: true,
        attackRisk: overlayEdge.contribution,
        attackPhase: overlayEdge.phase,
        attackOrder: overlayEdge.order,
        attackHighestRisk: overlayEdge.is_highest_risk_path,
      } : edge;
    }),
  };
}
