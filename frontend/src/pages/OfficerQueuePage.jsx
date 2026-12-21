import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpRight,
  Fingerprint,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import StatCard from '../components/common/StatCard.jsx';
import {
  escalateCaseToAuthority,
  fetchOfficerQueue,
  verifyOfficerCaseHash,
} from '../services/emailApi.js';
import { getInvestigationStatusTone } from '../utils/statusStyles.js';

const STATUS_FILTERS = [
  'ALL',
  'REPORTED',
  'Open',
  'In Review',
  'Escalated',
  'Closed - Confirmed Threat',
  'Closed - False Positive',
];

function getRiskTone(category) {
  if (category === 'CRITICAL' || category === 'HIGH') return 'danger';
  if (category === 'MEDIUM') return 'warning';
  return 'success';
}

export default function OfficerQueuePage() {
  const navigate = useNavigate();
  const [items, setItems] = useState([]);
  const [summary, setSummary] = useState({
    totalVisible: 0,
    reportedByUsers: 0,
    inReview: 0,
    escalated: 0,
    confirmedThreat: 0,
    falsePositive: 0,
  });
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [escalatingId, setEscalatingId] = useState('');
  const [escalationReason, setEscalationReason] = useState('');
  const [escalateBusy, setEscalateBusy] = useState(false);
  const [hashVerifyResult, setHashVerifyResult] = useState(null);
  const [verifyingId, setVerifyingId] = useState('');

  async function handleVerifyHash(investigationId) {
    setVerifyingId(investigationId);
    setError('');
    try {
      const res = await verifyOfficerCaseHash(investigationId);
      setHashVerifyResult(res);
    } catch (err) {
      setError(err.message || 'Failed to verify portal SHA-256 hash.');
    } finally {
      setVerifyingId('');
    }
  }

  const loadQueue = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchOfficerQueue({ status: statusFilter, search, limit: 30 });
      setItems(data.items || []);
      setSummary(data.summary || summary);
    } catch (err) {
      setError(err.message || 'Unable to load Officer Queue.');
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, [statusFilter, search]);

  useEffect(() => {
    loadQueue();
  }, [loadQueue]);

  async function handleConfirmEscalate(e) {
    e.preventDefault();
    if (!escalatingId || !escalationReason.trim()) return;
    setEscalateBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await escalateCaseToAuthority(escalatingId, escalationReason.trim());
      setNotice(
        res?.escalationSha256
          ? `Case ${escalatingId} escalated to Authority Panel. Portal SHA-256: ${res.escalationSha256}`
          : `Case ${escalatingId} escalated to Authority / Department Panel.`
      );
      setEscalatingId('');
      setEscalationReason('');
      loadQueue();
    } catch (err) {
      setError(err.message || 'Escalation failed.');
    } finally {
      setEscalateBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cyber Officer Queue"
        subtitle="Triage user-reported suspicious emails (with masked reporter PII), inspect forensics, and escalate high-risk cases to Authority."
        badgeText="Officer Panel"
        actions={
          <Button variant="secondary" onClick={loadQueue} disabled={loading}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        }
      />

      {error && (
        <ErrorAlert title="Officer Queue" message={error} onDismiss={() => setError('')} />
      )}
      {notice && (
        <div className="break-all rounded-xl border border-emerald-500/40 bg-emerald-950/30 px-4 py-3 font-mono text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {hashVerifyResult && (
        <Card
          title={`Portal SHA-256 Verification — ${hashVerifyResult.investigationId}`}
          action={
            <Badge tone={hashVerifyResult.verified ? 'success' : 'danger'}>
              {hashVerifyResult.verified
                ? 'Verified (Unaltered)'
                : hashVerifyResult.hasSeal
                ? 'Mismatch / Altered'
                : 'No Seal'}
            </Badge>
          }
        >
          <div className="space-y-1.5 text-xs">
            <p className="text-slate-700">{hashVerifyResult.integrityNote}</p>
            <p className="break-all font-mono text-[11px] text-blue-700">
              Expected Seal: {hashVerifyResult.expectedSha256 || 'None'}
            </p>
            <p className="break-all font-mono text-[11px] text-purple-700">
              Computed Hash: {hashVerifyResult.computedSha256}
            </p>
          </div>
        </Card>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <StatCard title="Total Visible" value={summary.totalVisible} icon={Shield} accent="blue" />
        <StatCard title="Reported by Users" value={summary.reportedByUsers} icon={AlertTriangle} accent="purple" />
        <StatCard title="In Review" value={summary.inReview} accent="warning" />
        <StatCard title="Escalated" value={summary.escalated} accent="danger" />
        <StatCard title="Confirmed Threat" value={summary.confirmedThreat} accent="danger" />
      </div>

      {escalatingId && (
        <Card
          title={`Escalate ${escalatingId} to Authority / Department`}
          subtitle="Provide a concise forensic justification for the Senior Authority / Cyber Cell"
        >
          <form onSubmit={handleConfirmEscalate} className="space-y-3">
            <textarea
              required
              rows={3}
              value={escalationReason}
              onChange={(e) => setEscalationReason(e.target.value)}
              placeholder="e.g., Credential harvesting campaign targeting multiple staff with lookalike domain and failed DMARC..."
              className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg p-3 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
            <div className="flex justify-end gap-2">
              <Button
                type="button"
                size="sm"
                variant="secondary"
                onClick={() => {
                  setEscalatingId('');
                  setEscalationReason('');
                }}
              >
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={escalateBusy}>
                <ArrowUpRight className="h-3.5 w-3.5" />
                {escalateBusy ? 'Escalating...' : 'Confirm Escalation'}
              </Button>
            </div>
          </form>
        </Card>
      )}

      <Card>
        <div className="mb-4 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex flex-wrap gap-1.5">
            {STATUS_FILTERS.map((st) => (
              <Button
                key={st}
                size="sm"
                variant={statusFilter === st ? 'primary' : 'secondary'}
                onClick={() => setStatusFilter(st)}
              >
                {st}
              </Button>
            ))}
          </div>
          <div className="relative w-full md:w-64">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search ID, subject, sender..."
              className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg py-1.5 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
            />
          </div>
        </div>

        {loading ? (
          <div className="py-10">
            <LoadingSpinner label="Loading Cyber Officer triage queue..." />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[960px] text-left text-sm">
              <thead>
                <tr className="border-b border-sentinel-border text-xs uppercase tracking-wider text-slate-400">
                  <th className="pb-3 font-medium">Case ID</th>
                  <th className="pb-3 font-medium">Subject &amp; Sender</th>
                  <th className="pb-3 font-medium">Source</th>
                  <th className="pb-3 font-medium">Risk</th>
                  <th className="pb-3 font-medium">Status</th>
                  <th className="pb-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-sentinel-border/60">
                {items.map((row) => (
                  <tr key={row.id} className="hover:bg-sentinel-surfaceHover/60">
                    <td className="py-3 font-mono text-xs text-blue-300">
                      {row.investigation_id}
                    </td>
                    <td className="py-3 pr-3">
                      <p className="line-clamp-1 font-medium text-slate-100">
                        {row.subject || '(No Subject)'}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                        From: {row.sender || 'N/A'}
                        {row.reporter_masked ? ' • Reporter PII masked' : ''}
                      </p>
                    </td>
                    <td className="py-3 text-xs">
                      {row.reported_to_officer ? (
                        <Badge tone="purple">User Reported</Badge>
                      ) : (
                        <Badge tone="neutral">Officer Scan</Badge>
                      )}
                    </td>
                    <td className="py-3">
                      <Badge tone={getRiskTone(row.risk_category)}>
                        {row.risk_category} ({row.risk_score ?? 0})
                      </Badge>
                    </td>
                    <td className="py-3">
                      <Badge tone={getInvestigationStatusTone(row.investigation_status)}>
                        {row.investigation_status}
                      </Badge>
                    </td>
                    <td className="py-3 text-right">
                      <div className="flex justify-end gap-2">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={verifyingId === row.investigation_id}
                          onClick={() => handleVerifyHash(row.investigation_id)}
                        >
                          <Fingerprint className="h-3.5 w-3.5 text-purple-400" />
                          {verifyingId === row.investigation_id ? 'Verifying...' : 'Verify Hash'}
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() =>
                            navigate(`/reports?case=${encodeURIComponent(row.investigation_id)}&scope=officer`)
                          }
                        >
                          Report
                        </Button>
                        {!row.escalated_to_authority && (
                          <Button
                            size="sm"
                            onClick={() => {
                              setEscalatingId(row.investigation_id);
                              setEscalationReason('');
                            }}
                          >
                            <ArrowUpRight className="h-3.5 w-3.5" />
                            Escalate
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {items.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-10 text-center text-xs text-slate-400">
                      No cases in the Officer Queue matching this filter yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
