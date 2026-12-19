import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  Mail,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import StatCard from '../components/common/StatCard.jsx';
import ThreatDistributionChart from '../components/dashboard/ThreatDistributionChart.jsx';
import { fetchDashboardStats, fetchHealthStatus } from '../services/emailApi.js';
import {
  buildDashboardStatsFromSession,
  hasAuthToken,
} from '../utils/investigationData.js';
import { getSavedScans } from '../utils/scanSession.js';

function getRiskTone(category) {
  const upper = String(category || '').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH') return 'danger';
  if (upper === 'MEDIUM') return 'warning';
  return 'success';
}

export default function DashboardPage() {
  const navigate = useNavigate();
  const [health, setHealth] = useState(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [healthError, setHealthError] = useState('');

  const [stats, setStats] = useState(null);
  const [statsLoading, setStatsLoading] = useState(true);
  const [statsError, setStatsError] = useState('');

  const loadBackendHealth = useCallback(async () => {
    setHealthLoading(true);
    setHealthError('');
    try {
      const data = await fetchHealthStatus();
      setHealth(data);
    } catch (err) {
      setHealthError(err.message || 'Backend API unreachable.');
      setHealth(null);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  const loadDashboardData = useCallback(async () => {
    setStatsLoading(true);
    setStatsError('');
    if (hasAuthToken()) {
      try {
        const data = await fetchDashboardStats();
        setStats(data);
      } catch (err) {
        setStatsError(err.message || 'Failed to load persisted dashboard stats.');
        setStats(buildDashboardStatsFromSession(getSavedScans()));
      } finally {
        setStatsLoading(false);
      }
      return;
    }

    setStats(buildDashboardStatsFromSession(getSavedScans()));
    setStatsLoading(false);
  }, []);

  useEffect(() => {
    loadBackendHealth();
    loadDashboardData();
  }, [loadBackendHealth, loadDashboardData]);

  const metrics = stats?.metrics || {
    totalScanned: 0,
    phishingDetected: 0,
    safeEmails: 0,
    suspiciousEmails: 0,
    threatDetectionPct: 0,
  };
  const distribution = stats?.distribution || [
    { label: 'Critical Risk (80–100)', count: 0, color: '#ef4444' },
    { label: 'High Risk (60–79)', count: 0, color: '#f97316' },
    { label: 'Medium Risk (30–59)', count: 0, color: '#f59e0b' },
    { label: 'Low Risk (0–29)', count: 0, color: '#3b82f6' },
  ];
  const recentInvestigations = stats?.recentInvestigations || [];
  const recentActivity = stats?.recentActivity || [];
  const isPersisted = stats?.source === 'supabase';

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Dashboard"
        subtitle="Live email threat telemetry computed strictly from real scans (zero mock or fabricated metrics)."
        badgeText={isPersisted ? 'Supabase Live Data' : 'Session Real Scans'}
        actions={
          <>
            <Button
              variant="secondary"
              onClick={() => {
                loadBackendHealth();
                loadDashboardData();
              }}
              disabled={healthLoading || statsLoading}
            >
              <RefreshCw
                className={`h-4 w-4 ${healthLoading || statsLoading ? 'animate-spin' : ''}`}
              />
              Refresh
            </Button>
            <Button onClick={() => navigate('/scanner')}>
              <ScanSearch className="h-4 w-4" />
              Scan Email
            </Button>
          </>
        }
      />

      {!isPersisted && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-blue-500/30 bg-blue-950/25 px-4 py-3 text-xs text-blue-200">
          <div className="flex items-center gap-2.5">
            <Database className="h-4 w-4 shrink-0 text-blue-400" />
            <span>
              {metrics.totalScanned > 0
                ? 'Showing real scans from your current browser session. Add your Supabase JWT on Investigation History to view persisted cloud records.'
                : 'No persisted Supabase session connected yet. Scan an .eml file or connect your Supabase JWT on Investigation History.'}
            </span>
          </div>
          <Button size="sm" variant="secondary" onClick={() => navigate('/history')}>
            Connect Analyst Session
          </Button>
        </div>
      )}

      {healthError && (
        <ErrorAlert
          title="Backend Health Check"
          message={healthError}
          onDismiss={() => setHealthError('')}
        />
      )}

      {statsError && (
        <ErrorAlert
          title="Dashboard Telemetry Error"
          message={statsError}
          onDismiss={() => setStatsError('')}
        />
      )}

      {/* KPI Metrics Grid */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard
          title="Total Emails Scanned"
          value={metrics.totalScanned.toLocaleString()}
          subtitle={isPersisted ? 'Persisted in Supabase' : 'Current browser session'}
          icon={Mail}
          accent="blue"
        />
        <StatCard
          title="High / Critical / Phishing"
          value={metrics.phishingDetected.toLocaleString()}
          subtitle="Score 60+ or AI Phishing"
          icon={ShieldAlert}
          accent="danger"
        />
        <StatCard
          title="Low Risk Emails"
          value={metrics.safeEmails.toLocaleString()}
          subtitle="Risk score 0–29"
          icon={ShieldCheck}
          accent="success"
        />
        <StatCard
          title="Medium Risk Emails"
          value={metrics.suspiciousEmails.toLocaleString()}
          subtitle="Risk score 30–59"
          icon={AlertTriangle}
          accent="warning"
        />
        <StatCard
          title="Threat Detection %"
          value={`${metrics.threatDetectionPct}%`}
          subtitle="Medium + High + Critical rate"
          icon={Activity}
          accent="purple"
        />
      </div>

      {/* Chart + Recent Activity */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title="Threat Distribution"
          subtitle={
            isPersisted
              ? 'Deterministic risk category breakdown from Supabase'
              : 'Risk category breakdown from real session scans'
          }
          action={
            <Badge tone={isPersisted ? 'success' : 'info'}>
              {isPersisted ? 'Live DB' : 'Session Data'}
            </Badge>
          }
        >
          {statsLoading ? (
            <div className="py-10">
              <LoadingSpinner label="Loading real threat distribution..." />
            </div>
          ) : (
            <ThreatDistributionChart distribution={distribution} totalLabel="Total Scanned" />
          )}
        </Card>

        <Card
          title="Recent Activity"
          subtitle="Latest recorded forensic scans"
          action={
            healthLoading ? (
              <LoadingSpinner label="" size="sm" />
            ) : health ? (
              <Badge tone="success">
                API Online {health.integrations?.supabase?.connected ? '• DB Ready' : ''}
              </Badge>
            ) : (
              <Badge tone="danger">API Offline</Badge>
            )
          }
        >
          {recentActivity.length > 0 ? (
            <div className="space-y-3">
              {recentActivity.map((item) => (
                <div
                  key={item.id}
                  className="flex items-start gap-3 rounded-lg border border-sentinel-border/80 bg-sentinel-bg/60 p-3"
                >
                  <CheckCircle2
                    className={`mt-0.5 h-4 w-4 shrink-0 ${
                      item.severity === 'danger'
                        ? 'text-red-400'
                        : item.severity === 'warning'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                    }`}
                  />
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-medium text-slate-100">{item.event}</p>
                    <p className="mt-0.5 truncate text-[11px] text-slate-400">{item.detail}</p>
                    <p className="mt-1 text-[10px] text-slate-500">
                      {item.timestamp ? new Date(item.timestamp).toLocaleString() : 'N/A'}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="py-8 text-center text-xs text-slate-400">
              No forensic scans recorded yet. Upload an .eml file to populate live activity.
            </p>
          )}
        </Card>
      </div>

      {/* Recent Email Investigations */}
      <Card
        title="Recent Email Investigations"
        subtitle="Real scanned email queue — click Inspect to examine headers, custody hash, URLs, and relays"
        action={
          <Button variant="ghost" size="sm" onClick={() => navigate('/history')}>
            View All
            <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-sm">
            <thead>
              <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 font-medium">Investigation ID</th>
                <th className="pb-3 font-medium">Subject &amp; Sender</th>
                <th className="pb-3 font-medium">Risk</th>
                <th className="pb-3 font-medium">Status</th>
                <th className="pb-3 font-medium">Scanned At</th>
                <th className="pb-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-sentinel-border/60">
              {recentInvestigations.map((inv) => (
                <tr
                  key={inv.investigation_id}
                  className="transition-colors hover:bg-sentinel-surfaceHover/60"
                >
                  <td className="py-3.5 font-mono text-xs text-blue-300">
                    {inv.investigation_id}
                  </td>
                  <td className="py-3.5 pr-4">
                    <p className="line-clamp-1 font-medium text-slate-100">
                      {inv.subject || '(No Subject)'}
                    </p>
                    <p className="mt-0.5 font-mono text-xs text-slate-400">
                      {inv.sender || 'N/A'}
                    </p>
                  </td>
                  <td className="py-3.5">
                    <Badge tone={getRiskTone(inv.risk_category)}>
                      {inv.risk_category} ({inv.risk_score ?? 0})
                    </Badge>
                  </td>
                  <td className="py-3.5 text-xs text-slate-300">
                    {inv.investigation_status || 'Open'}
                  </td>
                  <td className="py-3.5 text-xs text-slate-400">
                    {inv.scanned_at ? new Date(inv.scanned_at).toLocaleString() : 'N/A'}
                  </td>
                  <td className="py-3.5 text-right">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => navigate(`/threat-analysis?id=${encodeURIComponent(inv.investigation_id)}`)}
                    >
                      Inspect
                    </Button>
                  </td>
                </tr>
              ))}
              {recentInvestigations.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-xs text-slate-400">
                    No real investigations yet. Run a scan in{' '}
                    <button
                      type="button"
                      onClick={() => navigate('/scanner')}
                      className="text-purple-300 underline hover:text-purple-200"
                    >
                      Email Scanner
                    </button>{' '}
                    to begin.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
