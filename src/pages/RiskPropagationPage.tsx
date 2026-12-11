import { useCallback, useEffect, useMemo, useState } from "react";
import { Layout } from "@/components/Layout";
import { NetworkGraph } from "@/components/NetworkGraph";
import PageTransition from "@/components/PageTransition";
import type { NetworkEdge, NetworkNode } from "@/data/mockData";
import { mlBackendService, type NetworkTopology } from "@/services/mlBackendService";
import { useSecurity } from "@/store/security-context";
import { SegmentedControl } from "@/components/SegmentedControl";
import { useAuth } from "@/store/auth-context";
import { applySimulationOverlay } from "@/lib/simulationOverlay";

type PropagationPath = NetworkTopology["propagation"]["paths"][number];
type GraphSelection = { nodeId: string; path: PropagationPath } | null;
type ViewMode = "3d" | "layers";

const EMPTY_EDGES: NetworkEdge[] = [];
const EMPTY_PATHS: PropagationPath[] = [];

const scoreText = (score: number | null | undefined) => score == null ? "unscored" : score.toFixed(2);
const edgeId = (edge: Pick<NetworkEdge, "from" | "to">) => `${edge.from}>${edge.to}`;
const isPropagationSource = (node: NetworkNode) => node.type === "user" || node.type === "device";

function strongestPath(paths: PropagationPath[]): PropagationPath | null {
  return [...paths].sort((a, b) => b.contribution - a.contribution
    || a.source_id.localeCompare(b.source_id)
    || a.asset_id.localeCompare(b.asset_id))[0] ?? null;
}

function PropagationLayers({ nodes, edges, selectedId, highlightedEdges, onSelect }: {
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  selectedId: string | null;
  highlightedEdges: Set<string>;
  onSelect: (id: string) => void;
}) {
  const columns = [
    nodes.filter(node => node.type === "user").sort((a, b) => a.id.localeCompare(b.id)),
    nodes.filter(node => node.type === "device").sort((a, b) => a.id.localeCompare(b.id)),
    nodes.filter(node => node.id.startsWith("asset:")).sort((a, b) => a.id.localeCompare(b.id)),
  ];
  const locations = new Map<string, { x: number; y: number; height: number }>();
  const heights = columns.map((column, col) => {
    let y = 44;
    for (const node of column) {
      const height = Math.max(70, 52 + Math.ceil(node.label.length / 28) * 15);
      locations.set(node.id, { x: 10 + col * 320, y, height });
      y += height + 12;
    }
    return y;
  });
  const height = Math.max(180, ...heights);
  const allowedEdges = edges.filter(edge => edge.active && !edge.accessAttempt && edge.allowed !== false);

  return (<>
    <svg className="propagation-graph" viewBox={`0 0 960 ${height}`} role="group" aria-label="Selectable layered risk propagation topology">
      {["Users", "Devices", "Protected assets"].map((label, index) =>
        <text key={label} x={20 + index * 320} y="25" className="propagation-column-heading">{label}</text>)}
      {allowedEdges.map((edge, index) => {
        const from = locations.get(edge.from);
        const to = locations.get(edge.to);
        if (!from || !to) return null;
        const startX = from.x + 300;
        const endX = to.x;
        return <path key={`${edgeId(edge)}-${index}`}
          d={`M ${startX} ${from.y + from.height / 2} C ${(startX + endX) / 2} ${from.y + from.height / 2}, ${(startX + endX) / 2} ${to.y + to.height / 2}, ${endX} ${to.y + to.height / 2}`}
          className={`propagation-edge${highlightedEdges.has(edgeId(edge)) ? " is-selected" : ""}${edge.attackPath ? " is-simulated" : ""}`} />;
      })}
      {nodes.map(node => {
        const pos = locations.get(node.id);
        if (!pos) return null;
        const unscored = isPropagationSource(node) && node.sourceRisk == null;
        return <foreignObject key={node.id} x={pos.x} y={pos.y} width="300" height={pos.height}>
          <button type="button" className="propagation-node"
            aria-label={`${node.label}, ${unscored ? "excluded (no score)" : `${node.propagationRisk} propagated risk`}`}
            aria-pressed={selectedId === node.id} onClick={() => onSelect(node.id)}>
            <span>{node.label}</span>
            <small>{node.simulatedOverlayRisk != null
              ? `SIMULATED · ${node.simulatedOverlayRisk.toFixed(1)} potential-access risk`
              : unscored ? "EXCLUDED (NO SCORE)" : `${node.propagationRisk} / 100 propagated risk`}
              {node.isSynthetic ? " · SIMULATED / MIXED" : ""}
              {node.contained ? " · CONTAINED" : ""}
              {node.incidentLinked ? " · INCIDENT-LINKED" : ""}</small>
          </button>
        </foreignObject>;
      })}
    </svg>
    <div className="propagation-mobile-nodes" aria-label="Selectable layered network topology">
      {columns.map((column, index) => <div key={index}>
        <h3>{["Users", "Devices", "Protected assets"][index]}</h3>
        {column.map(node => <button key={node.id} type="button" className="propagation-node"
          aria-pressed={selectedId === node.id} onClick={() => onSelect(node.id)}>
          <span>{node.label}</span>
          <small>{node.simulatedOverlayRisk != null
            ? `SIMULATED · ${node.simulatedOverlayRisk.toFixed(1)} potential-access risk`
            : isPropagationSource(node) && node.sourceRisk == null ? "EXCLUDED (NO SCORE)" : `${node.propagationRisk} / 100 propagated risk`}
            {node.isSynthetic ? " · SIMULATED / MIXED" : ""}{node.contained ? " · CONTAINED" : ""}</small>
        </button>)}
      </div>)}
    </div>
  </>);
}

export default function RiskPropagationPage() {
  const {
    includeSimulated, setIncludeSimulated, simulationSourceId, simulateAttack,
    resetSimulation, isSimulating, isStopping, attackChainError,
  } = useSecurity();
  const { hasPermission } = useAuth();
  const [topology, setTopology] = useState<NetworkTopology | null>(null);
  const [error, setError] = useState("");
  const [simulationError, setSimulationError] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>("3d");
  const [webglFallback, setWebglFallback] = useState(false);
  const [modelExpanded, setModelExpanded] = useState(false);
  const [restrictThreshold, setRestrictThreshold] = useState<number | null>(null);
  const [restrictThresholdError, setRestrictThresholdError] = useState("");

  useEffect(() => {
    let active = true;
    const refresh = async () => {
      try {
        const next = await mlBackendService.getNetworkTopology(includeSimulated);
        if (active) {
          setTopology(next);
          setError("");
        }
      } catch (reason) {
        if (active) {
          setTopology(null);
          setError(reason instanceof Error ? reason.message : "Unable to load topology.");
        }
      }
    };
    void refresh();
    const timer = window.setInterval(() => void refresh(), 10000);
    return () => { active = false; window.clearInterval(timer); };
  }, [includeSimulated]);

  useEffect(() => {
    let active = true;
    void mlBackendService.getRestrictThreshold().then(policy => {
      if (active) {
        if (!Number.isFinite(policy.restrict_threshold)) throw new Error("Backend returned an invalid restrict threshold.");
        setRestrictThreshold(policy.restrict_threshold);
      }
    }).catch(reason => {
      if (active) setRestrictThresholdError(reason instanceof Error ? reason.message : "Unable to load the configured restrict threshold.");
    });
    return () => { active = false; };
  }, []);

  const renderedTopology = useMemo(
    () => topology ? applySimulationOverlay(topology, includeSimulated ? simulationSourceId : null) : null,
    [topology, includeSimulated, simulationSourceId],
  );
  const nodes = renderedTopology?.nodes ?? [];
  const edges = renderedTopology?.edges ?? EMPTY_EDGES;
  const graphEdges = useMemo(
    () => edges.filter(edge => edge.active && !edge.accessAttempt && edge.allowed !== false),
    [edges],
  );
  const propagation = topology?.propagation;
  const paths = propagation?.paths ?? EMPTY_PATHS;
  const highestPath = strongestPath(paths);
  const selected = nodes.find(node => node.id === selectedId)
    ?? nodes.find(node => node.id === highestPath?.source_id)
    ?? nodes.find(node => isPropagationSource(node) && node.sourceRisk != null)
    ?? nodes.find(isPropagationSource)
    ?? nodes.find(node => node.id.startsWith("asset:"))
    ?? null;
  const assetRisks = Object.entries(propagation?.asset_risks ?? {})
    .sort(([assetA, riskA], [assetB, riskB]) => riskB.contribution - riskA.contribution || assetA.localeCompare(assetB));
  const highestAssetRisk = assetRisks[0]?.[1].contribution ?? null;
  const selectedPaths = useMemo(() => {
    if (!selected || !propagation) return [];
    const relevant = isPropagationSource(selected)
      ? paths.filter(path => path.source_id === selected.id)
      : selected.id.startsWith("asset:")
        ? paths.filter(path => path.asset_id === selected.id)
        : [];
    return relevant.sort((a, b) => b.contribution - a.contribution
      || a.asset_id.localeCompare(b.asset_id)
      || a.source_id.localeCompare(b.source_id));
  }, [paths, propagation, selected]);
  const highlightedPath = selected && selectedPaths.length
    ? isPropagationSource(selected) ? strongestPath(selectedPaths) : strongestPath(selectedPaths)
    : null;
  const highlightedEdges = useMemo(
    () => new Set(highlightedPath?.hops.map(edgeId) ?? []),
    [highlightedPath],
  );
  const highlightedEdgeIds = useMemo(() => [...highlightedEdges], [highlightedEdges]);
  const onWebglUnavailable = useCallback(() => {
    setWebglFallback(true);
    setViewMode("layers");
  }, []);

  const changeView = (mode: ViewMode) => {
    setViewMode(mode);
    if (mode === "3d") setWebglFallback(false);
  };
  const changeScope = (include: boolean) => {
    if (include === includeSimulated) return;
    setTopology(null);
    setSelectedId(null);
    setIncludeSimulated(include);
  };
  const runSimulation = async () => {
    setSimulationError("");
    try {
      const sourceId = await simulateAttack();
      if (!sourceId) return;
      const result = await mlBackendService.getNetworkTopology(true);
      setTopology(result);
      setSelectedId(sourceId);
      setViewMode("3d");
      setWebglFallback(false);
    } catch (reason) {
      setSimulationError(reason instanceof Error ? reason.message : "The simulated replay failed.");
    }
  };
  const clearSimulation = async () => {
    setSimulationError("");
    await resetSimulation();
    setSelectedId(null);
  };
  const nodeById = new Map(nodes.map(node => [node.id, node]));
  const unscoredReason = selected && isPropagationSource(selected)
    ? propagation?.unscored_sources.find(item => item.source_id === selected.id)?.reason
    : undefined;

  return (
    <PageTransition><Layout>
      <div className="risk-page-topbar">
        <div><div className="heading" style={{ fontSize: 20 }}>Risk Propagation</div></div>
        <SegmentedControl
          aria-label="Propagation data scope"
          value={includeSimulated ? "simulated" : "live"}
          options={[{ value: "live", label: "Live only" }, { value: "simulated", label: "Include simulated" }]}
          onValueChange={value => changeScope(value === "simulated")}
          className="overview-data-controls"
        />
      </div>
      <div className="tn-content risk-page-content">
        {error && <div role="alert" className="overview-load-error">Topology unavailable: {error}</div>}
        {simulationError && <div role="alert" className="overview-load-error">{simulationError}</div>}
        {attackChainError && <div role="status" className="propagation-note">{attackChainError}</div>}
        <div className="risk-page-grid">
          <section className="panel panel-glow risk-graph-panel">
            <div className="risk-graph-heading">
              <div><div className="heading">Propagation graph</div>
                <p className="propagation-note">Select a node for its blast radius. Only active, authorized links are calculation paths.</p></div>
              <div className="risk-graph-actions">
                {hasPermission("manage_users") && <button type="button" className="tn-button tn-button-secondary"
                  disabled={isSimulating || isStopping} onClick={simulationSourceId ? clearSimulation : runSimulation}>
                  {isStopping ? "Stopping…" : isSimulating ? "Running replay…" : simulationSourceId ? "Stop / Reset" : "Simulate Attack"}
                </button>}
                <SegmentedControl
                  aria-label="Propagation graph view"
                  value={viewMode}
                  options={[{ value: "3d", label: "3D" }, { value: "layers", label: "Layers" }]}
                  onValueChange={changeView}
                  className="overview-data-controls propagation-view-controls"
                />
              </div>
            </div>
            {webglFallback && viewMode === "layers" && <p className="propagation-note" role="status">WebGL is unavailable; showing the Layers view.</p>}
            {simulationSourceId && includeSimulated && <div className="simulated-overlay-notice">
              <strong>SIMULATED OVERLAY · DATA EXFILTRATION SCENARIO</strong>
              <span>Simulated. Potential access via registered devices and read policies, not proof of compromise.</span>
            </div>}
            {!renderedTopology ? <p>{error ? "Topology could not be loaded." : "Loading topology…"}</p> : viewMode === "3d" ? (
              <>
              <NetworkGraph width={960} height={440} graphNodes={nodes} graphEdges={graphEdges}
                propagationMode selectedNodeId={selected?.id ?? null}
                highlightedEdgeIds={highlightedEdgeIds}
                onNodeClick={setSelectedId} showCameraControls
                onUnavailable={onWebglUnavailable} />
              <div className="sr-only" role="group" aria-label="Select a topology node">
                {nodes.map(node => <button key={node.id} type="button" onClick={() => setSelectedId(node.id)}>
                  Select {node.label}{isPropagationSource(node) && node.sourceRisk == null ? ", excluded (no score)" : `, ${node.propagationRisk} risk`}
                </button>)}
              </div>
              </>
            ) : (
              <PropagationLayers nodes={nodes} edges={graphEdges} selectedId={selected?.id ?? null}
                highlightedEdges={highlightedEdges} onSelect={setSelectedId} />
            )}
            <div className="risk-tier-legend" aria-label="Propagated risk tiers">
              <span><i className="tier-low" />Low 0–30</span><span><i className="tier-medium" />Medium 31–60</span>
              <span><i className="tier-high" />High 61–85</span><span><i className="tier-critical" />Critical 86–100</span>
            </div>
            {!includeSimulated && <p className="propagation-note">Known simulated and mixed-provenance identities, devices, incidents, and paths are excluded by the backend.</p>}
          </section>
          <div className="risk-side-panels">
            <section className="panel panel-glow risk-gauge-panel">
              <div className="heading">Highest calculated asset risk</div>
              <div className="propagation-score">{scoreText(highestAssetRisk)}</div>
              {highestAssetRisk == null
                ? <div>No scored source reaches a protected asset.</div>
                : <p className="propagation-note">{restrictThresholdError
                    ? `Enforcement tier unavailable: ${restrictThresholdError}`
                    : restrictThreshold == null
                      ? "Loading the configured enforcement threshold…"
                      : highestAssetRisk < restrictThreshold
                        ? "This estimate does not trigger an enforcement tier."
                        : "This estimate reaches the configured restrict tier."}</p>}
              <p className="propagation-note">Deterministic model. Shows potential access, not proof of compromise. Asset risk is the highest path, not a sum.</p>
              {highestPath && <p className="propagation-note">Highest path: {nodeById.get(highestPath.source_id)?.label} → {nodeById.get(highestPath.asset_id)?.label}. Click a source or asset to inspect its path.</p>}
            </section>
            <section className="panel panel-glow risk-path-panel">
              <div className="heading">Blast radius</div>
              {!selected ? <p>Select a user, device, or protected asset to inspect modeled paths.</p> : selected.id.startsWith("asset:") ?
                <div><p><strong>{selected.label}</strong> · maximum contribution: {scoreText(propagation?.asset_risks[selected.id]?.contribution)}.</p>
                  {!selectedPaths.length ? <p>No scored source reaches this asset through an authorized path.</p> : selectedPaths.map(path =>
                    <PathDetails key={`${path.source_id}-${path.asset_id}`} path={path} nodeById={nodeById} />)}</div> :
                <div>
                  <p className="risk-source-heading"><strong>{selected.label}</strong>
                    {selected.isSynthetic && <span className="badge badge-medium propagation-source-badge">SIMULATED / MIXED</span>}</p>
                  {selected.sourceRisk == null
                    ? <p className="propagation-note">Excluded (no score): {unscoredReason ?? "No fused user-risk score is recorded."}</p>
                    : <p className="propagation-note">Starting risk: {selected.sourceRisk.toFixed(2)} / 100
                      {selected.type === "device" ? " (owner's current fused risk score)." : " (current fused user risk score)."}
                      {selected.incidentLinked && " Linked to an open or investigating incident; this does not prove compromise."}</p>}
                  {!selectedPaths.length ? <p>No reachable protected asset: no scored, active authorized path exists in the recorded topology.</p> :
                    selectedPaths.map(path => <PathDetails key={`${path.source_id}-${path.asset_id}`} path={path} nodeById={nodeById} />)}
                </div>}
            </section>
            <section className="panel panel-glow risk-model-panel">
              <button type="button" className="heading risk-model-toggle" aria-expanded={modelExpanded}
                aria-controls="risk-model-details" onClick={() => setModelExpanded(expanded => !expanded)}>
                How this is calculated <span aria-hidden="true">{modelExpanded ? "−" : "+"}</span>
              </button>
              <div id="risk-model-details" className="risk-model-content" hidden={!modelExpanded}>
                {!propagation ? <p className="propagation-note">Model parameters unavailable until the backend returns a topology.</p> : <>
                  <p className="propagation-note">Version: {propagation.model_version}</p>
                  <div className="propagation-model-row"><span>Hop decay</span><strong>{propagation.parameters.decay}</strong></div>
                  {Object.entries(propagation.parameters.permission_weights).map(([name, weight]) =>
                    <div className="propagation-model-row" key={name}><span>{name === "registered_device" ? "Registered device" : "Read policy"}</span><strong>{weight}</strong></div>)}
                  <p className="propagation-note">Each hop multiplies the preceding contribution by its permission weight and decay. Scores are clamped to {propagation.parameters.score_range[0]}–{propagation.parameters.score_range[1]}. Sources without a fused score are excluded (no score).</p>
                </>}
              </div>
            </section>
          </div>
        </div>
      </div>
    </Layout></PageTransition>
  );
}

function PathDetails({ path, nodeById }: {
  path: PropagationPath;
  nodeById: Map<string, NetworkNode>;
}) {
  return <div className="propagation-path">
    <strong>{nodeById.get(path.source_id)?.label} → {nodeById.get(path.asset_id)?.label} · {scoreText(path.contribution)}</strong>
    {path.hops.map((hop, index) => <div key={`${hop.from}-${hop.to}`}>
      {index + 1}. {nodeById.get(hop.from)?.label} → {nodeById.get(hop.to)?.label}<br />
      {hop.permission} × {hop.weight} × {hop.decay} decay = {scoreText(hop.contribution)}
    </div>)}
  </div>;
}
