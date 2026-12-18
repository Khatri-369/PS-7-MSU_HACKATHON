import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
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
import SampleDataBanner from '../components/common/SampleDataBanner.jsx';
import StatCard from '../components/common/StatCard.jsx';
import ThreatDistributionChart from '../components/dashboard/ThreatDistributionChart.jsx';
import {
  SAMPLE_DASHBOARD_METRICS,
  SAMPLE_INVESTIGATIONS,
  SAMPLE_RECENT_ACTIVITY,
  SAMPLE_THREAT_DISTRIBUTION,
} from '../data/sampleForensicData.js';
import { fetchHealthStatus } from '../services/emailApi.js';

function getVerdictTone(verdict) {
  if (verdict === 'Phishing') return 'danger';
  if (verdict === 'Suspicious') return 'warning';
  return 'success';
}

export default function DashboardPage() {
  const navigate = useNavigate();
  const [health, setHealth] = useState(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [healthError, setHealthError] = useState('');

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

  useEffect(() => {
    loadBackendHealth();
  }, [loadBackendHealth]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Dashboard"
        subtitle="Real-time email threat telemetry, spoofing indicators, and forensic investigation status."
        badgeText="Sample Telemetry"
        actions={
          <>
            <Button
              variant="secondary"
              onClick={loadBackendHealth}
              disabled={healthLoading}
            >
              <RefreshCw
                className={`h-4 w-4 ${healthLoading ? 'animate-spin' : ''}`}
              />
              Check API
            </Button>
            <Button onClick={() => navigate('/scanner')}>
              <ScanSearch className="h-4 w-4" />
              Scan Email
            </Button>
          </>
        }
      />

      <SampleDataBanner />

      {healthError && (
        <ErrorAlert
          title="Backend Health Check"
          message={healthError}
          onDismiss={() => setHealthError('')}
        />
      )}

      {/* KPI Metrics Grid */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard
          title="Total Emails Scanned"
          value={SAMPLE_DASHBOARD_METRICS.totalScanned.toLocaleString()}
          subtitle="Sample 30-day volume"
          icon={Mail}
          accent="blue"
        />
        <StatCard
          title="Phishing Detected"
          value={SAMPLE_DASHBOARD_METRICS.phishingDetected.toLocaleString()}
          subtitle="High-confidence blocks"
          icon={ShieldAlert}
          accent="danger"
        />
        <StatCard
          title="Safe Emails"
          value={SAMPLE_DASHBOARD_METRICS.safeEmails.toLocaleString()}
          subtitle="Verified SPF/DKIM/DMARC"
          icon={ShieldCheck}
          accent="success"
        />
        <StatCard
          title="Suspicious Emails"
          value={SAMPLE_DASHBOARD_METRICS.suspiciousEmails.toLocaleString()}
          subtitle="Queued for SOC review"
          icon={AlertTriangle}
          accent="warning"
        />
        <StatCard
          title="Threat Detection %"
          value={`${SAMPLE_DASHBOARD_METRICS.threatDetectionPct}%`}
          subtitle="Phishing + Suspicious rate"
          icon={Activity}
          accent="purple"
        />
      </div>

      {/* Chart + Recent Activity */}
      <div className="grid gap-6 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title="Threat Distribution"
          subtitle="Sample classification breakdown across scanned emails"
          action={<Badge tone="info">Sample Data</Badge>}
        >
          <ThreatDistributionChart distribution={SAMPLE_THREAT_DISTRIBUTION} />
        </Card>

        <Card
          title="Recent Activity"
          subtitle="Latest forensic events & system status"
          action={
            healthLoading ? (
              <LoadingSpinner label="" size="sm" />
            ) : health ? (
              <Badge tone="success">API Online</Badge>
            ) : (
              <Badge tone="danger">API Offline</Badge>
            )
          }
        >
          <div className="space-y-3.5">
            {SAMPLE_RECENT_ACTIVITY.map((item) => (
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
                  <p className="text-xs font-medium text-slate-100">
                    {item.event}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-400">
                    {item.detail}
                  </p>
                  <p className="mt-1 text-[10px] text-slate-500">{item.time}</p>
                </div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Recent Email Investigations */}
      <Card
        title="Recent Email Investigations"
        subtitle="Sample forensic queue — click Inspect to view header, IP, and relay details"
        action={
          <Button
            variant="ghost"
            size="sm"
            onClick={() => navigate('/history')}
          >
            View All
            <ArrowRight className="h-3.5 w-3.5" />
          </Button>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-sm">
            <thead>
              <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                <th className="pb-3 font-medium">Case ID</th>
                <th className="pb-3 font-medium">Subject &amp; Sender</th>
                <th className="pb-3 font-medium">Verdict</th>
                <th className="pb-3 font-medium">Risk Score</th>
                <th className="pb-3 font-medium">Origin IP / Geo</th>
                <th className="pb-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-sentinel-border/60">
              {SAMPLE_INVESTIGATIONS.map((inv) => (
                <tr
                  key={inv.id}
                  className="transition-colors hover:bg-sentinel-surfaceHover/60"
                >
                  <td className="py-3.5 font-mono text-xs text-blue-300">
                    {inv.id}
                  </td>
                  <td className="py-3.5 pr-4">
                    <p className="line-clamp-1 font-medium text-slate-100">
                      {inv.subject}
                    </p>
                    <p className="mt-0.5 font-mono text-xs text-slate-400">
                      {inv.sender}
                    </p>
                  </td>
                  <td className="py-3.5">
                    <Badge tone={getVerdictTone(inv.verdict)}>
                      {inv.verdict}
                    </Badge>
                  </td>
                  <td className="py-3.5 font-semibold text-slate-200">
                    {inv.riskScore}/100
                  </td>
                  <td className="py-3.5 text-xs text-slate-300">
                    <span className="font-mono text-purple-300">
                      {inv.originIp}
                    </span>
                    <span className="block text-[11px] text-slate-400">
                      {inv.geoLocation}
                    </span>
                  </td>
                  <td className="py-3.5 text-right">
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => navigate(`/threat-analysis?id=${inv.id}`)}
                    >
                      Inspect
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
