import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  GitBranch,
  Link2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import { fetchCampaignCorrelations } from '../services/emailApi.js';
import { hasAuthToken } from '../utils/investigationData.js';
import { getStoredRole } from '../utils/statusStyles.js';

function getStrengthTone(strength) {
  if (strength === 'strong') return 'danger';
  if (strength === 'moderate') return 'warning';
  return 'info';
}

function getRiskTone(category) {
  const upper = String(category || '').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH') return 'danger';
  if (upper === 'MEDIUM') return 'warning';
  return 'success';
}

function CampaignGraph({ members = [], edges = [], onSelectCase }) {
  if (members.length < 2) return null;

  const width = 560;
  const height = 220;
  const cx = width / 2;
  const cy = height / 2;
  const rx = Math.min(200, 110 + members.length * 14);
  const ry = Math.min(72, 48 + members.length * 4);

  const positions = new Map();
  members.forEach((m, idx) => {
    const angle = (2 * Math.PI * idx) / members.length - Math.PI / 2;
    positions.set(m.investigationId, {
      x: cx + rx * Math.cos(angle),
      y: cy + ry * Math.sin(angle),
    });
  });

  return (
    <div className="overflow-x-auto rounded-xl border border-sentinel-border bg-sentinel-bg/70 p-2">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="mx-auto h-52 w-full min-w-[420px]"
        role="img"
        aria-label="Campaign correlation relationship graph"
      >
        {edges.map((edge) => {
          const p1 = positions.get(edge.sourceId);
          const p2 = positions.get(edge.targetId);
          if (!p1 || !p2) return null;
          const mx = (p1.x + p2.x) / 2;
          const my = (p1.y + p2.y) / 2;
          return (
            <g key={`${edge.sourceId}-${edge.targetId}`}>
              <line
                x1={p1.x}
                y1={p1.y}
                x2={p2.x}
                y2={p2.y}
                stroke={edge.score >= 60 ? '#f87171' : edge.score >= 35 ? '#fbbf24' : '#60a5fa'}
                strokeWidth={edge.score >= 60 ? 2.5 : 1.75}
                strokeOpacity="0.85"
              />
              <rect
                x={mx - 20}
                y={my - 10}
                width="40"
                height="20"
                rx="6"
                fill="#0f172a"
                stroke="#334155"
              />
              <text
                x={mx}
                y={my + 4}
                textAnchor="middle"
                fill="#e2e8f0"
                fontSize="10"
                fontWeight="600"
              >
                {edge.score}
              </text>
            </g>
          );
        })}

        {members.map((m) => {
          const p = positions.get(m.investigationId);
          const shortId = m.investigationId.split('-').pop();
          const stroke =
            m.riskCategory === 'CRITICAL' || m.riskCategory === 'HIGH'
              ? '#ef4444'
              : m.riskCategory === 'MEDIUM'
                ? '#f59e0b'
                : '#10b981';
          return (
            <g
              key={m.investigationId}
              className="cursor-pointer"
              onClick={() => onSelectCase?.(m.investigationId)}
            >
              <circle cx={p.x} cy={p.y} r="22" fill="#111827" stroke={stroke} strokeWidth="2.5" />
              <text
                x={p.x}
                y={p.y + 3}
                textAnchor="middle"
                fill="#f8fafc"
                fontSize="9"
                fontFamily="monospace"
                fontWeight="700"
              >
                {shortId}
              </text>
              <text
                x={p.x}
                y={p.y + 35}
                textAnchor="middle"
                fill="#94a3b8"
                fontSize="9"
              >
                {m.riskCategory} ({m.riskScore})
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export default function CampaignIntelligencePage() {
  const navigate = useNavigate();
  const userRole = getStoredRole();
  const isOfficer = userRole === 'analyst' || userRole === 'authority';
  const [scope, setScope] = useState(isOfficer ? 'officer' : 'user');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadCorrelations = useCallback(async () => {
    if (!hasAuthToken()) {
      setLoading(false);
      setData(null);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await fetchCampaignCorrelations({ scope });
      setData(res);
    } catch (err) {
      setError(err.message || 'Failed to compute campaign correlations.');
    } finally {
      setLoading(false);
    }
  }, [scope]);

  useEffect(() => {
    loadCorrelations();
  }, [loadCorrelations]);

  if (!hasAuthToken()) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Campaign Intelligence"
          subtitle="Identify correlated phishing and fraud investigations using shared technical IOCs."
        />
        <Card>
          <div className="flex flex-col items-center justify-center py-14 text-center">
            <ShieldAlert className="mb-3 h-10 w-10 text-slate-600" />
            <h2 className="text-base font-semibold text-white">Sign In Required</h2>
            <p className="mt-1 max-w-md text-xs text-slate-400">
              Campaign correlation analyzes your saved investigations with strict privacy
              isolation. Sign in on Settings to continue.
            </p>
            <Button className="mt-5" onClick={() => window.dispatchEvent(new Event('mailsentinel-open-auth'))}>
              Sign In
            </Button>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Campaign Intelligence"
        subtitle="Spot related phishing and fraud investigations through shared indicators, domains, and relay IPs."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {isOfficer && (
              <>
                <Button
                  size="sm"
                  variant={scope === 'officer' ? 'primary' : 'secondary'}
                  onClick={() => setScope('officer')}
                >
                  Officer Queue
                </Button>
                <Button
                  size="sm"
                  variant={scope === 'user' ? 'primary' : 'secondary'}
                  onClick={() => setScope('user')}
                >
                  My Scans
                </Button>
              </>
            )}
            <Button size="sm" variant="secondary" onClick={loadCorrelations} disabled={loading}>
              <RefreshCw className="h-4 w-4" />
              Refresh
            </Button>
          </div>
        }
      />

      {error && (
        <ErrorAlert title="Correlation Error" message={error} onDismiss={() => setError('')} />
      )}

      <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-950/20 px-4 py-3 text-xs text-amber-200/90">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <span>
          {data?.disclaimer ||
            'Correlation identifies shared technical IOCs or textual patterns across investigations. It does NOT confirm that two emails were sent by the same attacker.'}
        </span>
      </div>

      {loading ? (
        <Card>
          <div className="py-12">
            <LoadingSpinner label="Analyzing shared IOCs and correlation clusters..." />
          </div>
        </Card>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Card>
              <span className="text-xs text-slate-400">Investigations Analyzed</span>
              <p className="mt-1 text-2xl font-bold text-white">
                {data?.totalInvestigationsAnalyzed ?? 0}
              </p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Correlated Clusters</span>
              <p className="mt-1 text-2xl font-bold text-purple-300">
                {data?.totalCampaigns ?? 0}
              </p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Linked Investigations</span>
              <p className="mt-1 text-2xl font-bold text-blue-300">
                {data?.correlatedInvestigations ?? 0}
              </p>
            </Card>
            <Card>
              <span className="text-xs text-slate-400">Standalone Cases</span>
              <p className="mt-1 text-2xl font-bold text-slate-200">
                {data?.uncorrelatedInvestigations ?? 0}
              </p>
            </Card>
          </div>

          {!data?.campaigns || data.campaigns.length === 0 ? (
            <Card>
              <div className="flex flex-col items-center justify-center py-12 text-center">
                <GitBranch className="mb-3 h-9 w-9 text-slate-600" />
                <h2 className="text-base font-semibold text-white">
                  No Correlated Campaigns Detected Yet
                </h2>
                <p className="mt-1 max-w-lg text-xs text-slate-400">
                  MailSentinel never fabricates campaigns. Correlated clusters appear automatically
                  when 2 or more investigations share malicious URLs, public relay IPs, domains,
                  brand impersonation cues, or strong subject similarity (min score:{' '}
                  {data?.minScoreThreshold ?? 20}).
                </p>
              </div>
            </Card>
          ) : (
            <div className="space-y-6">
              {data.campaigns.map((camp) => (
                <Card
                  key={camp.campaignId}
                  title={camp.title}
                  subtitle={`${camp.campaignId} • ${camp.memberCount} related investigations • Peak score ${camp.peakScore}/100 (Avg ${camp.averageScore}/100)`}
                  action={
                    <div className="flex flex-wrap gap-2">
                      <Badge tone={getStrengthTone(camp.strength)}>
                        {camp.strength} match
                      </Badge>
                      <Badge tone="info">Score {camp.peakScore}/100</Badge>
                    </div>
                  }
                >
                  <div className="space-y-5 text-xs">
                    <CampaignGraph
                      members={camp.members}
                      edges={camp.edges}
                      onSelectCase={(id) =>
                        navigate(`/reports?case=${encodeURIComponent(id)}${scope === 'officer' ? '&scope=officer' : ''}`)
                      }
                    />

                    <div>
                      <h3 className="mb-2 flex items-center gap-1.5 font-semibold uppercase tracking-wider text-slate-400">
                        <Link2 className="h-3.5 w-3.5 text-purple-400" />
                        Shared Indicators Driving This Cluster
                      </h3>
                      <div className="flex flex-wrap gap-2">
                        {camp.sharedIndicatorsSummary.map((ind) => (
                          <div
                            key={ind.type}
                            className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 px-3 py-2"
                          >
                            <span className="font-semibold text-slate-200">{ind.label}: </span>
                            <span className="break-all font-mono text-purple-300">
                              {ind.values.join(', ')}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="grid gap-4 lg:grid-cols-2">
                      <div>
                        <h3 className="mb-2 font-semibold uppercase tracking-wider text-slate-400">
                          Pairwise Match Explanations
                        </h3>
                        <ul className="space-y-2">
                          {camp.edges.map((edge) => (
                            <li
                              key={`${edge.sourceId}-${edge.targetId}`}
                              className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono text-blue-300">
                                  {edge.sourceId} ↔ {edge.targetId}
                                </span>
                                <Badge tone={getStrengthTone(edge.score >= 60 ? 'strong' : edge.score >= 35 ? 'moderate' : 'weak')}>
                                  {edge.score}/100
                                </Badge>
                              </div>
                              <p className="mt-1 text-slate-300">{edge.explanation}</p>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div>
                        <h3 className="mb-2 font-semibold uppercase tracking-wider text-slate-400">
                          Cluster Activity Timeline
                        </h3>
                        <ol className="space-y-2">
                          {camp.timeline.map((item) => (
                            <li
                              key={item.investigationId}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3"
                            >
                              <div className="min-w-0">
                                <button
                                  type="button"
                                  onClick={() =>
                                    navigate(
                                      `/reports?case=${encodeURIComponent(item.investigationId)}${scope === 'officer' ? '&scope=officer' : ''}`
                                    )
                                  }
                                  className="font-mono font-semibold text-blue-400 hover:underline"
                                >
                                  {item.investigationId}
                                </button>
                                <p className="truncate text-slate-300">{item.subject}</p>
                                <p className="text-[11px] text-slate-500">
                                  {item.timestamp ? new Date(item.timestamp).toUTCString() : 'N/A'}
                                </p>
                              </div>
                              <Badge tone={getRiskTone(item.riskCategory)}>
                                {item.riskCategory} ({item.riskScore})
                              </Badge>
                            </li>
                          ))}
                        </ol>
                      </div>
                    </div>
                  </div>
                </Card>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
