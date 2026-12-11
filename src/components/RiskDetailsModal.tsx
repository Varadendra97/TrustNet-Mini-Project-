import { useEffect, useState } from 'react';
import { X, ShieldAlert, Info } from 'lucide-react';
import { mlBackendService, type HighestRiskDetail } from '@/services/mlBackendService';

interface RiskDetailsModalProps {
  open: boolean;
  onClose: () => void;
  fallbackScore: number;
  initialDetail: HighestRiskDetail | null;
  includeSimulated: boolean;
  riskOrigin: 'summary' | 'simulation' | 'unavailable';
}

const CHANNEL_LABELS: Record<string, string> = {
  behavioral: 'Behavioral / CSF',
  isolation_forest: 'Isolation Forest (ML)',
  classifier: 'Threat Classifier',
  device_trust: 'Device Trust (DIS)',
  network: 'Network Anomaly',
  geo: 'Geo-Location',
};

const LEVEL_BADGE_CLASS: Record<string, string> = {
  low: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400',
  medium: 'border-amber-500/40 bg-amber-500/10 text-amber-400',
  high: 'border-orange-500/40 bg-orange-500/10 text-orange-400',
  critical: 'border-red-500/40 bg-red-500/10 text-red-400',
};

export default function RiskDetailsModal({
  open,
  onClose,
  fallbackScore,
  initialDetail,
  includeSimulated,
  riskOrigin,
}: RiskDetailsModalProps) {
  const [detail, setDetail] = useState<HighestRiskDetail | null>(initialDetail);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    setDetail(initialDetail);
  }, [initialDetail]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    setError('');
    mlBackendService
      .getDashboardSummary(includeSimulated)
      .then((summary) => {
        if (cancelled) return;
        setDetail(summary.highest_risk_detail ?? null);
      })
      .catch((cause) => {
        if (cancelled) return;
        setError(cause instanceof Error ? cause.message : 'Could not load live risk breakdown.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, includeSimulated]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const displayedScore = detail ? Math.round(detail.score) : fallbackScore;
  const exactScore = detail ? detail.score : fallbackScore;
  const level = detail?.level || (displayedScore <= 30 ? 'low' : displayedScore <= 60 ? 'medium' : displayedScore <= 85 ? 'high' : 'critical');

  const channels = detail
    ? Object.entries(detail.breakdown || {})
        .filter(([key]) => key !== 'physical')
        .map(([key, ch]) => ({
          key,
          label: CHANNEL_LABELS[key] || key,
          weight: ch.weight ?? 0,
          contribution: ch.contribution ?? 0,
          meta:
            key === 'classifier'
              ? `${ch.label || 'unknown'} (${ch.confidence ?? 0}%)`
              : key === 'device_trust'
              ? `${ch.status || 'unknown'} (penalty ${ch.penalty ?? 0})`
              : `signal ${ch.score ?? 0}`,
        }))
    : [];

  const nonZeroEvents = (detail?.event_breakdown || []).filter((ev) => ev.points > 0);
  const adj = detail?.adjustments;
  const hasAnyFactor =
    channels.some((c) => c.contribution > 0) ||
    nonZeroEvents.length > 0 ||
    (adj?.asset_criticality_points ?? 0) > 0 ||
    (adj?.known_bad_ip_points ?? 0) > 0 ||
    (adj?.analyst_feedback_points ?? 0) !== 0;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Highest Live User Risk Details"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-lg border border-primary/30 bg-card text-foreground shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-primary" />
            <span className="text-sm font-semibold">Highest Live User Risk Breakdown</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close risk details"
            className="rounded p-1 text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[75vh] space-y-3 overflow-y-auto p-4 text-xs">
          {riskOrigin === 'unavailable' && !detail ? (
            <div className="rounded border border-border bg-background/60 p-3 text-muted-foreground">
              Live risk telemetry is currently unavailable.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-background/70 p-3">
                <div>
                  <div className="font-mono text-[10px] uppercase text-muted-foreground">
                    Current Risk Score {detail?.user_id ? `· User: ${detail.user_id}` : ''}
                  </div>
                  <div className="mt-0.5 font-mono text-2xl font-bold text-primary">
                    {displayedScore}/100
                    {detail && exactScore !== displayedScore && (
                      <span className="ml-1.5 text-xs font-normal text-muted-foreground">
                        (exact {exactScore})
                      </span>
                    )}
                  </div>
                </div>
                <div className="text-right">
                  <span
                    className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] uppercase ${
                      LEVEL_BADGE_CLASS[level] || LEVEL_BADGE_CLASS.medium
                    }`}
                  >
                    {level} risk
                  </span>
                  {detail?.thresholds && (
                    <div className="mt-1 font-mono text-[10px] text-muted-foreground">
                      Restrict &ge; {detail.thresholds.restrict} · Block &gt; {detail.thresholds.block}
                    </div>
                  )}
                </div>
              </div>

              {loading && (
                <div className="font-mono text-[11px] text-muted-foreground">Refreshing deterministic breakdown…</div>
              )}
              {error && (
                <div className="rounded border border-destructive/40 bg-destructive/10 p-2 text-[11px] text-destructive">
                  {error}
                </div>
              )}

              {detail && (
                <>
                  <div>
                    <div className="mb-1.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                      Contributing Factors &amp; Points
                    </div>
                    {!hasAnyFactor ? (
                      <div className="rounded border border-border bg-background/60 p-2.5 text-muted-foreground">
                        No risk factors contributed to this score.
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {channels.map((ch) => (
                          <div
                            key={ch.key}
                            className="flex items-center justify-between rounded border border-border/70 bg-background/50 px-2.5 py-1.5"
                          >
                            <div>
                              <span className="font-medium text-foreground">{ch.label}</span>
                              <span className="ml-2 font-mono text-[10px] text-muted-foreground">
                                {ch.meta} · w={ch.weight}
                              </span>
                            </div>
                            <span
                              className={`font-mono font-semibold ${
                                ch.contribution > 0 ? 'text-primary' : 'text-muted-foreground'
                              }`}
                            >
                              +{ch.contribution.toFixed(2)}
                            </span>
                          </div>
                        ))}

                        {nonZeroEvents.map((ev, idx) => (
                          <div
                            key={`${ev.event_type}-${idx}`}
                            className="flex items-center justify-between rounded border border-primary/30 bg-primary/5 px-2.5 py-1.5"
                          >
                            <div>
                              <span className="font-mono text-[11px] text-foreground">
                                {ev.event_type.replace(/_/g, ' ')}
                              </span>
                              <div className="text-[10px] text-muted-foreground">{ev.reason}</div>
                            </div>
                            <span className="font-mono font-semibold text-primary">+{ev.points.toFixed(1)}</span>
                          </div>
                        ))}

                        {adj && (adj.asset_criticality_points > 0 || adj.known_bad_ip_points > 0 || adj.analyst_feedback_points !== 0) && (
                          <div className="space-y-1 rounded border border-border/70 bg-background/50 px-2.5 py-1.5 font-mono text-[10px] text-muted-foreground">
                            {adj.asset_criticality_points > 0 && (
                              <div className="flex justify-between">
                                <span>Asset criticality ({adj.asset_criticality_source || 'policy'})</span>
                                <span className="text-primary">+{adj.asset_criticality_points}</span>
                              </div>
                            )}
                            {adj.known_bad_ip_points > 0 && (
                              <div className="flex justify-between">
                                <span>Known-bad IP indicator</span>
                                <span className="text-primary">+{adj.known_bad_ip_points}</span>
                              </div>
                            )}
                            {adj.analyst_feedback_points !== 0 && (
                              <div className="flex justify-between">
                                <span>Analyst verdict adjustment</span>
                                <span className="text-primary">
                                  {adj.analyst_feedback_points > 0 ? '+' : ''}
                                  {adj.analyst_feedback_points}
                                </span>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="rounded border border-border bg-background/60 p-2.5">
                    <div className="mb-1 flex items-center gap-1 font-mono text-[10px] uppercase text-muted-foreground">
                      <Info className="h-3 w-3 text-primary" />
                      <span>Risk Calculation</span>
                    </div>
                    <div className="font-mono text-[10px] text-muted-foreground">
                      base_score={adj?.base_score ?? 0} &times; sensitivity={adj?.sensitivity_multiplier ?? 1} + event_points={adj?.event_points ?? 0}
                    </div>
                    <div className="mt-1 break-words font-mono text-[10px] text-muted-foreground/80">
                      {detail.formula}
                    </div>
                  </div>

                  <div>
                    <div className="mb-1 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                      Why This User Received This Score
                    </div>
                    {detail.reasons && detail.reasons.length > 0 ? (
                      <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                        {detail.reasons.map((reason, idx) => (
                          <li key={idx}>{reason}</li>
                        ))}
                      </ul>
                    ) : (
                      <div className="text-muted-foreground">
                        No elevated risk indicators or event triggers recorded for this user.
                      </div>
                    )}
                  </div>
                </>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
