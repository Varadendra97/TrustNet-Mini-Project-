import React, { useState, useCallback, useRef, useEffect, useMemo } from 'react';
import type { User, Incident, NetworkNode, NetworkEdge } from '@/data/mockData';
import { networkNodes, networkEdges } from '@/data/mockData';
import { BackendUnavailableError, mlBackendService, type HighestRiskDetail } from '@/services/mlBackendService';
import { SecurityContext, getThreatLevel } from '@/store/security-context';
import { applySimulationOverlay } from '@/lib/simulationOverlay';

export type ThreatLevel = 'safe' | 'low' | 'medium' | 'high' | 'critical';
export type TopologyStatus = 'loading' | 'refreshing' | 'ready' | 'stale' | 'error';

interface SecurityState {
  systemRiskScore: number;
  highestRiskDetail: HighestRiskDetail | null;
  riskOrigin: 'summary' | 'simulation' | 'unavailable';
  graphSimulated: boolean;
  users: User[];
  incidents: Incident[];
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  activeAnomalies: number;
  isAttackSimulated: boolean;
  simulationSourceId: string | null;
  showAlert: boolean;
  alertMessage: string;
  alertRiskScore: number;
  alertSimulated: boolean;
  autonomousMode: boolean;
  riskThreshold: number;
  isSimulating: boolean;
  topologyStatus: TopologyStatus;
  topologyError: string;
}

export interface SecurityContextType extends SecurityState {
  includeSimulated: boolean;
  setIncludeSimulated: (value: boolean) => void;
  simulateAttack: () => Promise<string | null>;
  resetSimulation: () => Promise<void>;
  dismissAlert: () => void;
  setAutonomousMode: (v: boolean) => void;
  setRiskThreshold: (v: number) => void;
  getThreatLevel: (score: number) => ThreatLevel;
  liveThreatPhase: string;
  liveThreatData: ChainData | null;
  setLocalFingerprintId: (id: string) => void;
  // Attack chain
  attackChainData: ChainData | null;
  attackChainRunning: boolean;
  attackChainError: string;
  isStopping: boolean;
  demoTopology: boolean;
  startAttackChain: () => Promise<void>;
  stopAttackChain: () => Promise<void>;
  refreshSecurity: (includeSimulated?: boolean, simulationSourceId?: string | null) => Promise<boolean>;
}

import type { ChainData } from "@/types/threat";

export const SecurityProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [includeSimulated, setIncludeSimulated] = useState(false);
  const [state, setState] = useState<SecurityState>({
    systemRiskScore: 0,
    highestRiskDetail: null,
    riskOrigin: 'unavailable',
    graphSimulated: false,
    users: [],
    incidents: [],
    nodes: [],
    edges: [],
    activeAnomalies: 0,
    isAttackSimulated: false,
    simulationSourceId: null,
    showAlert: false,
    alertMessage: '',
    alertRiskScore: 0,
    alertSimulated: false,
    autonomousMode: true,
    riskThreshold: 70,
    isSimulating: false,
    topologyStatus: 'loading',
    topologyError: '',
  });
  const topologyRequestVersion = useRef(0);
  const topologyFailureCount = useRef(0);
  const hasGoodTopology = useRef(false);
  const changeDataScope = useCallback((include: boolean) => {
    if (include === includeSimulated) return;
    topologyRequestVersion.current += 1;
    topologyFailureCount.current = 0;
    hasGoodTopology.current = false;
    setIncludeSimulated(include);
    setState(prev => ({
      ...prev,
      nodes: [],
      edges: [],
      systemRiskScore: 0,
      riskOrigin: 'unavailable',
      activeAnomalies: 0,
      graphSimulated: false,
      topologyStatus: 'loading',
      topologyError: '',
    }));
  }, [includeSimulated]);

  const [demoTopology, setDemoTopology] = useState(false);
  const [liveThreatPhase, setLiveThreatPhase] = useState('idle');
  const [liveThreatData, setLiveThreatData] = useState<ChainData | null>(null);
  const [attackChainData, setAttackChainData] = useState<ChainData | null>(null);
  const [attackChainRunning, setAttackChainRunning] = useState(false);
  const [attackChainError, setAttackChainError] = useState('');
  const [isResetting, setIsResetting] = useState(false);
  const [isChainStopping, setIsChainStopping] = useState(false);
  const isStopping = isResetting || isChainStopping;
  const stopInFlight = useRef<Promise<void> | null>(null);
  const resetInFlight = useRef<Promise<void> | null>(null);
  const lastThreatTimestamp = useRef<string | null>(null);
  const localFingerprintId = useRef<string>('');
  const setLocalFingerprintId = useCallback((id: string) => { localFingerprintId.current = id; }, []);

  const stopChainRequest = useCallback(() => {
    if (!stopInFlight.current) {
      stopInFlight.current = (async () => {
        await mlBackendService.stopAttackChain();
        setAttackChainRunning(false);
      })().finally(() => { stopInFlight.current = null; });
    }
    return stopInFlight.current;
  }, []);

  const refreshTopology = useCallback(async (
    scope = includeSimulated,
    requestedSourceId?: string | null,
  ): Promise<boolean> => {
    const requestVersion = ++topologyRequestVersion.current;
    setState(prev => ({
      ...prev,
      topologyStatus: hasGoodTopology.current ? 'refreshing' : 'loading',
    }));
    try {
      const [topologyResult, summaryResult] = await Promise.allSettled([
        mlBackendService.getNetworkTopology(scope),
        mlBackendService.getDashboardSummary(scope),
      ]);
      if (requestVersion !== topologyRequestVersion.current) return true;
      if (topologyResult.status === 'rejected') throw topologyResult.reason;
      const topology = topologyResult.value;
      const summary = summaryResult.status === 'fulfilled' ? summaryResult.value : null;
      topologyFailureCount.current = 0;
      hasGoodTopology.current = true;
      setDemoTopology(false);
      setState(prev => {
        const sourceId = requestedSourceId === undefined ? prev.simulationSourceId : requestedSourceId;
        const renderedTopology = applySimulationOverlay(topology, scope ? sourceId : null);
        return {
          ...prev,
          nodes: renderedTopology.nodes,
          edges: renderedTopology.edges,
          simulationSourceId: sourceId,
          systemRiskScore: summary ? Math.round(summary.overall_risk.maximum) : prev.systemRiskScore,
          highestRiskDetail: summary ? (summary.highest_risk_detail ?? null) : prev.highestRiskDetail,
          riskOrigin: summary ? 'summary' : prev.riskOrigin,
          graphSimulated: renderedTopology !== topology,
          activeAnomalies: summary ? summary.network_anomalies : prev.activeAnomalies,
          topologyStatus: 'ready',
          topologyError: '',
        };
      });
      if (summaryResult.status === 'rejected') {
        console.error("Could not load topology dashboard summary:", summaryResult.reason);
      }
      return true;
    } catch (error) {
      if (requestVersion !== topologyRequestVersion.current) return true;
      topologyFailureCount.current += 1;
      const offline = error instanceof BackendUnavailableError;
      const failureCount = topologyFailureCount.current;
      const message = error instanceof Error ? error.message : "Unknown topology request failure.";
      setDemoTopology(offline && !hasGoodTopology.current);
      setState(prev => ({
        ...prev,
        nodes: hasGoodTopology.current ? prev.nodes : offline ? networkNodes : [],
        edges: hasGoodTopology.current ? prev.edges : offline ? networkEdges : [],
        systemRiskScore: hasGoodTopology.current ? prev.systemRiskScore : 0,
        riskOrigin: hasGoodTopology.current ? prev.riskOrigin : 'unavailable',
        graphSimulated: hasGoodTopology.current ? prev.graphSimulated : false,
        activeAnomalies: hasGoodTopology.current ? prev.activeAnomalies : 0,
        topologyStatus: hasGoodTopology.current ? 'stale' : 'error',
        topologyError: failureCount >= 3 ? message : '',
      }));
      return false;
    }
  }, [includeSimulated]);

  useEffect(() => {
    let cancelled = false;
    let timer: number | undefined;
    const poll = async () => {
      const succeeded = await refreshTopology();
      if (cancelled) return;
      const failures = topologyFailureCount.current;
      const delay = succeeded ? 10_000 : Math.min(30_000, 2_000 * (2 ** Math.max(0, failures - 1)));
      timer = window.setTimeout(() => void poll(), delay);
    };
    void poll();
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [refreshTopology]);

  const simulateAttack = useCallback(async (): Promise<string | null> => {
    changeDataScope(true);
    setAttackChainError('');
    setState(prev => ({ ...prev, isSimulating: true }));
    try {
      const replay = await mlBackendService.replayDemoScenario('data_exfiltration');
      setState(prev => ({
        ...prev,
        simulationSourceId: replay.source_id,
        isAttackSimulated: true,
        isSimulating: false,
      }));
      const refreshed = await refreshTopology(true, replay.source_id);
      if (!refreshed) throw new Error('The replay completed, but its topology could not be refreshed.');
      return replay.source_id;
    } catch (error) {
      setState(prev => ({ ...prev, isSimulating: false, isAttackSimulated: false, simulationSourceId: null }));
      setAttackChainError(error instanceof Error ? error.message : 'Simulated replay failed.');
      return null;
    }
  }, [changeDataScope, refreshTopology]);

  const resetSimulation = useCallback(() => {
    if (resetInFlight.current) return resetInFlight.current;
    setIsResetting(true);
    setAttackChainError('');
    resetInFlight.current = (async () => {
      try {
        await stopChainRequest();
        await mlBackendService.resetLiveThreat();
        setAttackChainRunning(false);
        setAttackChainData(null);
        setLiveThreatPhase('idle');
        setLiveThreatData(null);
        lastThreatTimestamp.current = null;
        topologyFailureCount.current = 0;
        hasGoodTopology.current = false;
        setState({
          systemRiskScore: 0,
          highestRiskDetail: null,
          riskOrigin: 'unavailable',
          graphSimulated: false,
          users: [],
          incidents: [],
          nodes: [],
          edges: [],
          activeAnomalies: 0,
          isAttackSimulated: false,
          simulationSourceId: null,
          showAlert: false,
          alertMessage: '',
          alertRiskScore: 0,
          alertSimulated: false,
          autonomousMode: true,
          riskThreshold: 70,
          isSimulating: false,
          topologyStatus: 'loading',
          topologyError: '',
        });
        void refreshTopology(includeSimulated, null);
      } catch (error) {
        setAttackChainError(error instanceof Error ? error.message : 'Failed to reset simulation.');
      } finally {
        resetInFlight.current = null;
        setIsResetting(false);
      }
    })();
    return resetInFlight.current;
  }, [includeSimulated, refreshTopology, stopChainRequest]);

  const dismissAlert = useCallback(() => {
    setState(prev => ({ ...prev, showAlert: false }));
  }, []);

  const setAutonomousMode = useCallback((v: boolean) => {
    setState(prev => ({ ...prev, autonomousMode: v }));
  }, []);

  const setRiskThreshold = useCallback((v: number) => {
    setState(prev => ({ ...prev, riskThreshold: v }));
  }, []);

  // ── Live Threat Feed (WebSocket for instant push + polling as fallback) ──
  const startAttackChain = useCallback(async () => {
    try {
      setAttackChainRunning(true);
      setAttackChainData(null);
      setAttackChainError('');
      await mlBackendService.startAttackChain();
    } catch (err) {
      console.error('Failed to start attack chain:', err);
      setAttackChainError(err instanceof Error ? err.message : 'Failed to start attack chain.');
      setAttackChainRunning(false);
    }
  }, []);

  const stopAttackChain = useCallback(async () => {
    if (resetInFlight.current) {
      await resetInFlight.current;
      return;
    }
    setIsChainStopping(true);
    setAttackChainError('');
    try {
      await stopChainRequest();
    } catch (error) {
      setAttackChainError(error instanceof Error ? error.message : 'Failed to stop attack chain.');
    } finally {
      setIsChainStopping(false);
    }
  }, [stopChainRequest]);

  // Handler for applying a threat event (shared by WS + polling)
  const applyThreatEvent = useCallback((data: ChainData | null) => {
    if (!data) return;

    // Refresh the shared summary/topology immediately without changing simulation state.
    if (data.type === 'dashboard_update') {
      void refreshTopology();
      return;
    }

    // Handle attack chain stopped event
    if (data.type === 'attack_chain_stopped') {
      setAttackChainRunning(false);
      return;
    }

    // Track attack chain phase data
    if (data.type === 'attack_chain') {
      setAttackChainData(data);
      return;
    }

    setLiveThreatData(data);

    // Login threat events should always be processed (never skip them)
    const isLoginThreat = data.type === 'login_threat';

    // If this login event came from THIS device (admin's own login), skip all
    // dashboard state updates — we only want threats from OTHER devices to
    // trigger the ACTIVE THREAT badge, risk score spike, and alert popup.
    const isFromThisDevice = data.source_fingerprint_id && localFingerprintId.current && data.source_fingerprint_id === localFingerprintId.current;
    if (isLoginThreat && isFromThisDevice) {
      return; // Admin's own login — don't touch dashboard state
    }

    if (!data.active && !isLoginThreat) {
      if (liveThreatPhase !== 'idle') {
        setLiveThreatPhase('idle');
        setState(prev => ({
          systemRiskScore: 0,
          highestRiskDetail: null,
          riskOrigin: 'unavailable',
          graphSimulated: false,
          users: [],
          incidents: [],
          nodes: [],
          edges: [],
          activeAnomalies: 0,
          isAttackSimulated: false,
          simulationSourceId: null,
          // Preserve popup — only user dismiss should close it
          showAlert: prev.showAlert,
          alertMessage: prev.alertMessage,
          alertRiskScore: prev.alertRiskScore,
          alertSimulated: prev.alertSimulated,
          autonomousMode: true,
          riskThreshold: 70,
          isSimulating: false,
          topologyStatus: 'loading',
          topologyError: '',
        }));
        void refreshTopology();
      }
      return;
    }

    if (data.timestamp === lastThreatTimestamp.current) return;
    lastThreatTimestamp.current = data.timestamp;

    const phase = data.phase;
    const riskScore = data.risk_score || 0;
    const threatLevel = data.threat_level || 'safe';
    const anomalies = data.anomalies || [];
    if (data.simulation) {
      setState(prev => ({
        ...prev,
        systemRiskScore: riskScore,
        riskOrigin: 'simulation',
        activeAnomalies: anomalies.length,
        isAttackSimulated: true,
        isSimulating: false,
        showAlert: riskScore >= 25 || isLoginThreat ? true : prev.showAlert,
        alertRiskScore: riskScore,
        alertSimulated: true,
        alertMessage: `SIMULATED · ${data.attack_type || phase || 'scenario'} · potential access, not proof of compromise.`,
      }));
      return;
    }

    setLiveThreatPhase(phase);

    setState(prev => {
      const newState = { ...prev };
      newState.isAttackSimulated = false;
      newState.isSimulating = false;

      // Show alert popup for threats from other devices
      if ((riskScore >= 25 || isLoginThreat) && phase !== prev.alertMessage) {
        const location = data.attacker_location || data.geo?.city || 'Unknown';
        const ip = data.attacker_ip || 'Unknown';
        newState.showAlert = true;
        newState.alertRiskScore = riskScore;
        newState.alertSimulated = data.simulation === true;
        newState.alertMessage =
          `⚠ ${threatLevel.toUpperCase()} RISK — ${data.attack_type || phase.toUpperCase()}\n` +
          `Source: ${ip} (${location})\n` +
          `Target: ${data.target_user || data.username || 'Unknown'}\n` +
          anomalies.slice(0, 2).join('\n');
      }

      newState.users = prev.users.map(u => {
        if (u.id === 'u1') {
          const statusMap: Record<string, 'normal' | 'warning' | 'restricted' | 'blocked'> = {
            safe: 'normal', low: 'warning', medium: 'restricted', high: 'blocked', critical: 'blocked',
          };
          return {
            ...u,
            riskScore,
            status: statusMap[threatLevel] || 'normal',
            location: data.attacker_location ? `${data.attacker_location} (suspicious)` : u.location,
            anomalies: anomalies.slice(0, 4),
          };
        }
        if (u.id === 'u4' && riskScore > 50) {
          return { ...u, riskScore: Math.round(riskScore * 0.6), status: 'restricted' as const };
        }
        return u;
      });

      if (data.incident) {
        const existingIds = prev.incidents.map(i => i.id);
        if (!existingIds.includes(data.incident.id)) {
          newState.incidents = [{
            ...(data.incident as unknown as Incident),
            threatLevel: data.incident.threatLevel as ThreatLevel,
            status: 'active' as const,
          }, ...prev.incidents];
        }
      }

      return newState;
    });
    void refreshTopology();
  }, [liveThreatPhase, refreshTopology]);

  useEffect(() => {
    // Connect WebSocket for instant push
    mlBackendService.connectWebSocket();
    const unsub = mlBackendService.onThreatEvent(applyThreatEvent);

    // Also keep polling as fallback (every 3s)
    const poll = async () => {
      try {
        const data = await mlBackendService.getLiveThreat();
        if (data) applyThreatEvent(data);
      } catch { /* ignore */ }
      try {
        const status = await mlBackendService.getAttackChainStatus();
        setAttackChainRunning(status.running);
        if (status.latest) setAttackChainData(status.latest);
        setAttackChainError(status.error || '');
      } catch (error) {
        setAttackChainError(error instanceof Error ? error.message : 'Could not load attack chain status.');
      }
    };
    void poll();
    const interval = setInterval(poll, 3000);

    return () => {
      unsub();
      clearInterval(interval);
      mlBackendService.disconnectWebSocket();
    };
  }, [applyThreatEvent]);

  const scopedNodes = useMemo(
    () => includeSimulated ? state.nodes : state.nodes.filter(node => !node.isSynthetic),
    [includeSimulated, state.nodes],
  );
  const scopedNodeIds = useMemo(() => new Set(scopedNodes.map(node => node.id)), [scopedNodes]);
  const scopedEdges = useMemo(
    () => state.edges.filter(edge => scopedNodeIds.has(edge.from) && scopedNodeIds.has(edge.to)),
    [scopedNodeIds, state.edges],
  );

  return (
    <SecurityContext.Provider
      value={{
        ...state,
        nodes: scopedNodes,
        edges: scopedEdges,
        includeSimulated,
        setIncludeSimulated: changeDataScope,
        simulateAttack,
        resetSimulation,
        dismissAlert,
        setAutonomousMode,
        setRiskThreshold,
        getThreatLevel,
        liveThreatPhase,
        liveThreatData,
        setLocalFingerprintId,
        attackChainData,
        attackChainRunning,
        attackChainError,
        isStopping,
        demoTopology,
        startAttackChain,
        stopAttackChain,
        refreshSecurity: refreshTopology,
      }}
    >
      {children}
    </SecurityContext.Provider>
  );
};

