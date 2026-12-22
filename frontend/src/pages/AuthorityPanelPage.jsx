import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  ClipboardCheck,
  Fingerprint,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import StatCard from '../components/common/StatCard.jsx';
import {
  fetchAuthorityCaseDetail,
  fetchAuthorityEscalations,
  recordAuthorityDecision,
  verifyAuthorityCaseHash,
} from '../services/emailApi.js';
import { getInvestigationStatusTone } from '../utils/statusStyles.js';

const DECISIONS = [
  'Under Department Review',
  'Confirmed Threat - Action Taken',
  'Returned to Officer',
  'Closed - False Positive',
];

export default function AuthorityPanelPage() {
  const navigate = useNavigate();
  const [items, setItems] = useState([]);
  const [summary, setSummary] = useState({
    totalEscalated: 0,
    pendingReview: 0,
    confirmedThreat: 0,
    falsePositive: 0,
    returnedToOfficer: 0,
  });
  const [selectedId, setSelectedId] = useState('');
  const [detail, setDetail] = useState(null);
  const [decision, setDecision] = useState('Confirmed Threat - Action Taken');
  const [decisionNote, setDecisionNote] = useState('');
  const [loading, setLoading] = useState(true);
  const [verifyBusy, setVerifyBusy] = useState(false);
  const [manualHashInput, setManualHashInput] = useState('');
  const [portalCheck, setPortalCheck] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadEscalations = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await fetchAuthorityEscalations({ limit: 30 });
      setItems(data.items || []);
      setSummary(data.summary || summary);
      if (!selectedId && data.items?.length > 0) {
        setSelectedId(data.items[0].investigation_id);
      }
    } catch (err) {
      setError(err.message || 'Unable to load Authority escalations.');
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, [selectedId]);

  useEffect(() => {
    loadEscalations();
  }, [loadEscalations]);

  useEffect(() => {
    setPortalCheck(null);
    setManualHashInput('');
    if (!selectedId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    fetchAuthorityCaseDetail(selectedId)
      .then((res) => {
        if (!cancelled) {
          setDetail(res);
          setDecision(res.scan?.department_decision || 'Confirmed Threat - Action Taken');
          setDecisionNote(res.scan?.department_decision_note || '');
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err.message || 'Failed to load escalated dossier.');
          setDetail(null);
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  async function handleSubmitDecision(e) {
    e.preventDefault();
    if (!selectedId) return;
    setSubmitting(true);
    setError('');
    setNotice('');
    try {
      const res = await recordAuthorityDecision(selectedId, { decision, decisionNote });
      setNotice(`Official decision recorded for ${selectedId}: ${res.departmentDecision}`);
      if (decision === 'Returned to Officer') {
        setSelectedId('');
        setDetail(null);
      } else {
        const refreshed = await fetchAuthorityCaseDetail(selectedId);
        setDetail(refreshed);
      }
      loadEscalations();
    } catch (err) {
      setError(err.message || 'Failed to submit decision.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Authority & Department Escalation Panel"
        subtitle="Review escalated high-risk cases, inspect Chain of Custody & audit trails, and record official actions."
        badgeText="Authority Panel"
        actions={
          <Button variant="secondary" onClick={loadEscalations} disabled={loading}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        }
      />

      {error && (
        <ErrorAlert title="Authority Panel" message={error} onDismiss={() => setError('')} />
      )}
      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-950/30 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard title="Total Escalated" value={summary.totalEscalated} icon={ShieldAlert} accent="purple" />
        <StatCard title="Pending Decision" value={summary.pendingReview} accent="warning" />
        <StatCard title="Confirmed Threat" value={summary.confirmedThreat} icon={ClipboardCheck} accent="danger" />
        <StatCard title="False Positive" value={summary.falsePositive} accent="success" />
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card title="Escalated Cases" subtitle="Only cases escalated by Cyber Officers appear here">
          {loading ? (
            <div className="py-8">
              <LoadingSpinner label="Loading escalated dossiers..." />
            </div>
          ) : items.length === 0 ? (
            <p className="py-8 text-center text-xs text-slate-400">
              No escalated cases awaiting Authority review.
            </p>
          ) : (
            <div className="space-y-2.5">
              {items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedId(item.investigation_id)}
                  className={`w-full rounded-xl border p-3 text-left text-xs transition-colors ${
                    selectedId === item.investigation_id
                      ? 'border-purple-500/60 bg-purple-950/25'
                      : 'border-sentinel-border bg-sentinel-bg/60 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-blue-300">{item.investigation_id}</span>
                    <Badge tone={getInvestigationStatusTone(item.department_decision || item.investigation_status)}>
                      {item.risk_category} ({item.risk_score ?? 0})
                    </Badge>
                  </div>
                  <p className="mt-1 line-clamp-1 font-medium text-slate-100">{item.subject}</p>
                  <p className="mt-1 text-[11px] text-slate-400">
                    {item.department_decision || 'Under Department Review'}
                  </p>
                </button>
              ))}
            </div>
          )}
        </Card>

        <div className="space-y-6 lg:col-span-2">
          {detailLoading ? (
            <Card>
              <div className="py-12">
                <LoadingSpinner label="Loading official dossier..." />
              </div>
            </Card>
          ) : !detail?.scan ? (
            <Card>
              <p className="py-12 text-center text-xs text-slate-400">
                Select an escalated case on the left to inspect evidence and record an official decision.
              </p>
            </Card>
          ) : (
            <>
              <Card
                title={detail.scan.subject || '(No Subject)'}
                subtitle={`Case ${detail.scan.investigation_id} • Escalated ${detail.scan.escalated_at ? new Date(detail.scan.escalated_at).toUTCString() : 'N/A'}`}
                action={
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() =>
                      navigate(`/reports?case=${encodeURIComponent(detail.scan.investigation_id)}&scope=authority`)
                    }
                  >
                    Open Forensic Report
                  </Button>
                }
              >
                <div className="space-y-3 text-xs">
                  <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3">
                    <p className="font-semibold text-amber-300">Officer Escalation Justification</p>
                    <p className="mt-1 text-slate-200">
                      {detail.scan.escalation_reason || 'No escalation note provided.'}
                    </p>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                      <span className="text-slate-400">Sender</span>
                      <p className="mt-1 break-all font-mono text-blue-300">{detail.scan.sender || 'N/A'}</p>
                    </div>
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                      <span className="text-slate-400">Risk &amp; AI Classification</span>
                      <p className="mt-1 text-slate-100">
                        {detail.scan.risk_category} ({detail.scan.risk_score}/100) • AI:{' '}
                        {detail.scan.ai_classification || 'Unavailable'}
                      </p>
                    </div>
                  </div>

                  {detail.scan.sha256_hash && (
                    <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
                      <span className="flex items-center gap-1.5 font-semibold text-purple-300">
                        <Fingerprint className="h-3.5 w-3.5" />
                        Original .eml Chain of Custody SHA-256
                      </span>
                      <p className="mt-1 break-all font-mono text-[11px] text-slate-200">
                        {detail.scan.sha256_hash}
                      </p>
                    </div>
                  )}

                  {/* Portal Handoff SHA-256 Verification */}
                  <div className="space-y-2 rounded-lg border border-purple-300 bg-purple-50 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="flex items-center gap-1.5 font-semibold text-purple-800">
                        <Fingerprint className="h-3.5 w-3.5" />
                        Portal Handoff SHA-256 Integrity
                      </span>
                      <Badge
                        tone={
                          (portalCheck || detail.portalIntegrity)?.verified
                            ? 'success'
                            : (portalCheck || detail.portalIntegrity)?.hasSeal
                            ? 'danger'
                            : 'neutral'
                        }
                      >
                        {(portalCheck || detail.portalIntegrity)?.verified
                          ? 'Verified (Unaltered)'
                          : (portalCheck || detail.portalIntegrity)?.hasSeal
                          ? 'Mismatch / Altered'
                          : 'No Seal'}
                      </Badge>
                    </div>
                    <p className="text-[11px] text-slate-700">
                      {(portalCheck || detail.portalIntegrity)?.integrityNote}
                    </p>
                    <p className="break-all font-mono text-[11px] text-blue-700">
                      Expected Seal: {(portalCheck || detail.portalIntegrity)?.expectedSha256 || 'None'}
                    </p>
                    <p className="break-all font-mono text-[11px] text-purple-700">
                      Computed Hash: {(portalCheck || detail.portalIntegrity)?.computedSha256 || 'N/A'}
                    </p>
                    <div className="flex flex-col gap-2 pt-1 sm:flex-row">
                      <input
                        type="text"
                        value={manualHashInput}
                        onChange={(e) => setManualHashInput(e.target.value)}
                        placeholder="Optional: paste SHA-256 from sender to verify..."
                        className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-[11px] text-slate-900 placeholder-slate-400 focus:border-purple-500 focus:outline-none"
                      />
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={verifyBusy}
                        onClick={async () => {
                          setVerifyBusy(true);
                          setError('');
                          try {
                            const res = await verifyAuthorityCaseHash(
                              detail.scan.investigation_id,
                              manualHashInput.trim()
                            );
                            setPortalCheck(res);
                          } catch (err) {
                            setError(err.message || 'Failed to verify portal hash.');
                          } finally {
                            setVerifyBusy(false);
                          }
                        }}
                      >
                        <Fingerprint className="h-3.5 w-3.5 text-purple-400" />
                        {verifyBusy ? 'Verifying...' : 'Verify Hash'}
                      </Button>
                    </div>
                  </div>
                </div>
              </Card>

              <Card title="Official Department Decision" subtitle="Logged permanently in the immutable audit trail">
                <form onSubmit={handleSubmitDecision} className="space-y-3 text-xs">
                  <select
                    value={decision}
                    onChange={(e) => setDecision(e.target.value)}
                    className="w-full max-w-md rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-sm text-slate-100 focus:border-purple-500 focus:outline-none"
                  >
                    {DECISIONS.map((d) => (
                      <option key={d} value={d}>{d}</option>
                    ))}
                  </select>
                  <textarea
                    rows={3}
                    value={decisionNote}
                    onChange={(e) => setDecisionNote(e.target.value)}
                    placeholder="Document official action taken, blocklist tickets, legal coordination, or return instructions..."
                    className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg p-3 text-sm text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
                  />
                  <div className="flex justify-end">
                    <Button type="submit" disabled={submitting}>
                      {submitting ? 'Recording...' : 'Record Official Decision'}
                    </Button>
                  </div>
                </form>
              </Card>

              <Card title="Immutable Audit Trail" subtitle="Every report, escalation, and decision logged with role & timestamp">
                {detail.auditLogs?.length > 0 ? (
                  <ol className="space-y-2 text-xs">
                    {detail.auditLogs.map((log) => (
                      <li
                        key={log.id}
                        className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100">{log.action}</span>
                          <div className="flex items-center gap-2">
                            <Badge tone="info">{log.actor_role}</Badge>
                            <span className="text-[10px] text-slate-400">
                              {new Date(log.created_at).toLocaleString()}
                            </span>
                          </div>
                        </div>
                        {log.new_status && (
                          <p className="mt-1 text-[11px] text-purple-300">
                            Status: {log.previous_status || '—'} → {log.new_status}
                          </p>
                        )}
                        {log.note && <p className="mt-1 text-slate-300">{log.note}</p>}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className="text-xs text-slate-400">No audit trail entries recorded yet.</p>
                )}
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
