import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  CheckCircle2,
  Download,
  FileText,
  Printer,
  ScanSearch,
  ShieldAlert,
} from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import {
  DomainIntelligenceCard,
  InvestigationTimelineCard,
  IpIntelligenceCard,
} from '../components/forensics/Phase2IntelCards.jsx';
import {
  escalateCaseToAuthority,
  fetchAuditLog,
  fetchAuthorityCaseDetail,
  fetchInvestigationDetail,
  fetchOfficerCaseDetail,
  reportCaseToOfficer,
  saveInvestigationNote,
} from '../services/emailApi.js';
import {
  getInvestigationStatusTone,
  getStoredRole,
} from '../utils/statusStyles.js';
import {
  deriveRecommendedActions,
  exportForensicPdf,
} from '../utils/forensicPdfExport.js';
import {
  hasAuthToken,
  normalizeDbInvestigation,
} from '../utils/investigationData.js';
import {
  getCaseMetadata,
  getSavedDemoScans,
  getSavedScans,
  saveCaseMetadata,
} from '../utils/scanSession.js';

const INVESTIGATION_STATUSES = [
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

function getAuthTone(status) {
  if (status === 'PASS') return 'success';
  if (status === 'FAIL') return 'danger';
  if (status === 'NONE') return 'neutral';
  return 'warning';
}

export default function ReportsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const realScans = useMemo(() => getSavedScans(), []);
  const demoScans = useMemo(() => getSavedDemoScans(), []);
  const allScans = useMemo(
    () => [...realScans, ...demoScans],
    [realScans, demoScans]
  );

  const requestedId = searchParams.get('case');
  const requestedScope = searchParams.get('scope') || '';
  const userRole = getStoredRole();
  const isOfficer = userRole === 'analyst' || userRole === 'authority';

  const localMatch = useMemo(() => {
    if (allScans.length === 0) return null;
    if (requestedScope) return null;
    if (requestedId) {
      return allScans.find((s) => s.investigationId === requestedId) || null;
    }
    return allScans[0];
  }, [allScans, requestedId, requestedScope]);

  const [dbScan, setDbScan] = useState(null);
  const [loadingDb, setLoadingDb] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [auditLogs, setAuditLogs] = useState([]);
  const [workflowNotice, setWorkflowNotice] = useState('');
  const [workflowBusy, setWorkflowBusy] = useState(false);

  const targetId = requestedId || localMatch?.investigationId || '';

  useEffect(() => {
    let cancelled = false;
    async function fetchLatestFromDb() {
      // Skip DB fetch for explicit demo samples or unauthenticated sessions.
      if (!targetId || localMatch?.isDemo || !hasAuthToken()) {
        setDbScan(null);
        setLoadingDb(false);
        return;
      }
      setLoadingDb(true);
      setLoadError('');
      try {
        const detail =
          requestedScope === 'authority'
            ? await fetchAuthorityCaseDetail(targetId)
            : requestedScope === 'officer'
              ? await fetchOfficerCaseDetail(targetId)
              : await fetchInvestigationDetail(targetId);
        if (!cancelled) {
          setDbScan(normalizeDbInvestigation(detail));
          if (Array.isArray(detail.auditLogs)) {
            setAuditLogs(detail.auditLogs);
          } else {
            fetchAuditLog(targetId)
              .then((r) => !cancelled && setAuditLogs(r.items || []))
              .catch(() => {});
          }
        }
      } catch (err) {
        if (!cancelled) {
          if (!localMatch) {
            setLoadError(err.message || `Investigation ${targetId} not found.`);
          }
          setDbScan(null);
        }
      } finally {
        if (!cancelled) setLoadingDb(false);
      }
    }
    fetchLatestFromDb();
    return () => {
      cancelled = true;
    };
  }, [targetId, requestedScope, localMatch]);

  // Prefer live Supabase record over stale sessionStorage snapshot.
  const activeScan = dbScan || localMatch;

  const [status, setStatus] = useState('Open');
  const [analystNotes, setAnalystNotes] = useState('');
  const [notesSavedNotice, setNotesSavedNotice] = useState(false);
  const [notesSaveError, setNotesSaveError] = useState('');

  useEffect(() => {
    if (!activeScan?.investigationId) return;
    if (activeScan.source === 'supabase') {
      setStatus(activeScan.investigationStatus || 'Open');
      setAnalystNotes(activeScan.analystNotes || '');
      return;
    }
    const meta = getCaseMetadata(activeScan.investigationId);
    setStatus(meta.status || 'Open');
    setAnalystNotes(meta.analystNotes || '');
  }, [activeScan]);

  async function handleSaveNotesAndStatus(nextStatus = status, nextNotes = analystNotes) {
    if (!activeScan?.investigationId) return;
    setNotesSaveError('');
    saveCaseMetadata(activeScan.investigationId, {
      status: nextStatus,
      analystNotes: nextNotes,
    });
    if (hasAuthToken() && activeScan.source === 'supabase') {
      try {
        await saveInvestigationNote(activeScan.investigationId, {
          investigationStatus: nextStatus,
          noteText: nextNotes,
        });
      } catch (err) {
        setNotesSaveError(err.message || 'Failed to save notes.');
        return;
      }
    }
    setNotesSavedNotice(true);
    setTimeout(() => setNotesSavedNotice(false), 2000);
  }

  if (loadingDb) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Email Forensic Investigation Report"
          subtitle={`Loading investigation ${requestedId}...`}
        />
        <Card>
          <div className="py-14">
            <LoadingSpinner label="Fetching persisted forensic report..." />
          </div>
        </Card>
      </div>
    );
  }

  if (!activeScan) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Email Forensic Investigation Report"
          subtitle="Structured incident dossier generated strictly from real scanned .eml results."
        />
        {loadError && (
          <ErrorAlert title="Report Load Error" message={loadError} onDismiss={() => setLoadError('')} />
        )}

        <Card>
          <div className="flex flex-col items-center justify-center py-14 text-center">
            <FileText className="mb-3 h-10 w-10 text-slate-600" />
            <h2 className="text-base font-semibold text-white">
              No Scanned Email Selected
            </h2>
            <p className="mt-1 max-w-md text-xs text-slate-400">
              Scan an .eml file in the Email Scanner first. Reports are generated
              exclusively from actual backend scan results and never use
              fabricated evidence.
            </p>
            <Button className="mt-5" onClick={() => navigate('/scanner')}>
              <ScanSearch className="h-4 w-4" />
              Go to Email Scanner
            </Button>
          </div>
        </Card>
      </div>
    );
  }

  const ext = activeScan.headerForensics?.extracted || {};
  const auth = activeScan.headerForensics?.authentication || {};
  const urlResults = activeScan.urlIntelligence?.results || [];
  const attachments = activeScan.attachmentFilenames || [];
  const scoreData = activeScan.threatScore || {};
  const reasons = scoreData.breakdown?.reasons || [];
  const recommendedActions = deriveRecommendedActions(activeScan);

  return (
    <div className="space-y-6">
      <div className="no-print">
        <PageHeader
          title="Email Forensic Investigation Report"
          subtitle={`Investigation ${activeScan.investigationId} • Generated from backend scan telemetry`}
          badgeText={scoreData.riskCategory || 'LOW'}
          actions={
            <>
              <Button
                variant="secondary"
                onClick={() => window.print()}
              >
                <Printer className="h-4 w-4" />
                Print Report
              </Button>
              <Button
                onClick={() =>
                  exportForensicPdf(activeScan, { status, analystNotes, auditLogs })
                }
              >
                <Download className="h-4 w-4" />
                Download PDF Report
              </Button>
            </>
          }
        />
      </div>

      {/* Scan Switcher (separating Real Investigations from Demo Samples) */}
      {(realScans.length > 0 || demoScans.length > 0) && (
        <div className="no-print flex flex-wrap items-center gap-2">
          {realScans.length > 0 && (
            <>
              <span className="text-xs font-medium text-slate-400">
                Real Scans:
              </span>
              {realScans.map((scan) => (
                <Button
                  key={scan.investigationId}
                  size="sm"
                  variant={
                    scan.investigationId === activeScan.investigationId
                      ? 'primary'
                      : 'secondary'
                  }
                  onClick={() => setSearchParams({ case: scan.investigationId })}
                >
                  {scan.investigationId}
                </Button>
              ))}
            </>
          )}
          {demoScans.length > 0 && (
            <>
              <span className="ml-2 text-xs font-medium text-purple-300">
                Demo Samples:
              </span>
              {demoScans.map((scan) => (
                <Button
                  key={scan.investigationId}
                  size="sm"
                  variant={
                    scan.investigationId === activeScan.investigationId
                      ? 'primary'
                      : 'secondary'
                  }
                  onClick={() => setSearchParams({ case: scan.investigationId })}
                >
                  {scan.investigationId} (Demo)
                </Button>
              ))}
            </>
          )}
        </div>
      )}

      {/* Case Header & Score Summary */}
      <Card
        className="print-surface"
        title={`Case ${activeScan.investigationId}`}
        subtitle={`Scanned at ${activeScan.scannedAt ? new Date(activeScan.scannedAt).toUTCString() : 'N/A'}`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            {activeScan.isDemo && (
              <Badge tone="purple">DEMO SAMPLE DATA</Badge>
            )}
            <Badge tone={getInvestigationStatusTone(status)}>Status: {status}</Badge>
            <Badge tone={getRiskTone(scoreData.riskCategory)}>
              {scoreData.riskCategory || 'LOW'} ({scoreData.riskScore ?? 0}/100)
            </Badge>
          </div>
        }
      >
        <div className="grid gap-4 text-xs sm:grid-cols-5">
          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <span className="text-slate-400">Overall Threat Score</span>
            <p className="mt-1 text-xl font-bold text-white">
              {scoreData.riskScore ?? 0}/100
            </p>
          </div>
          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <span className="text-slate-400">Risk Classification</span>
            <p className="mt-1 text-xl font-bold text-purple-300">
              {scoreData.riskCategory || 'LOW'}
            </p>
          </div>
          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <span className="text-slate-400">Verified Malicious</span>
            <p className="mt-1 text-xl font-bold text-red-300">
              +{scoreData.breakdown?.verifiedScore ?? 0} pts
            </p>
          </div>
          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <span className="text-slate-400">Heuristic / MTA</span>
            <p className="mt-1 text-xl font-bold text-blue-300">
              +{scoreData.breakdown?.heuristicScore ?? scoreData.breakdown?.verifiedTechnicalScore ?? 0} pts
            </p>
          </div>
          <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3">
            <span className="text-slate-400">AI Contribution</span>
            <p className="mt-1 text-xl font-bold text-slate-200">
              +{scoreData.breakdown?.aiContributionScore ?? 0} pts
            </p>
          </div>
        </div>
        {activeScan.chainOfCustody?.originalFileHash && (
          <div className="mt-3 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3 text-[11px]">
            <span className="font-semibold text-purple-300">
              Chain of Custody ({activeScan.chainOfCustody.hashAlgorithm || 'SHA-256'}):{' '}
            </span>
            <span className="break-all font-mono text-slate-200">
              {activeScan.chainOfCustody.originalFileHash}
            </span>
            <p className="mt-1 text-slate-400">
              Parser: {activeScan.chainOfCustody.parserVersion || 'N/A'} • Upload:{' '}
              {activeScan.chainOfCustody.uploadTimestamp || 'N/A'} • Raw .eml retained: No
            </p>
          </div>
        )}
        <p className="mt-3 text-xs text-slate-300">
          {scoreData.analystExplanation}
        </p>
      </Card>

      {/* 1. Email Metadata & 2. Sender Authentication */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card className="print-surface" title="1. Email Metadata">
          <dl className="space-y-2 text-xs">
            {[
              ['Subject', activeScan.subject],
              ['Sender (From)', activeScan.sender || 'N/A'],
              ['Recipient (To)', activeScan.recipient || 'N/A'],
              ['Reply-To', activeScan.replyTo || 'N/A'],
              [
                'Date',
                activeScan.date
                  ? new Date(activeScan.date).toUTCString()
                  : 'N/A',
              ],
              ['Message-ID', activeScan.messageId || 'N/A'],
              ['Sender Domain', ext.senderDomain || 'N/A'],
              ['Return-Path', ext.returnPath || 'N/A'],
              [
                'Source File',
                `${activeScan.fileName || 'N/A'} (${activeScan.fileSize ?? 0} bytes)`,
              ],
            ].map(([label, val]) => (
              <div
                key={label}
                className="flex flex-col justify-between gap-1 border-b border-sentinel-border/60 pb-1.5 sm:flex-row"
              >
                <dt className="text-slate-400">{label}</dt>
                <dd className="break-all font-mono text-slate-200 sm:text-right">
                  {val}
                </dd>
              </div>
            ))}
          </dl>
        </Card>

        <Card
          className="print-surface"
          title="2. Sender Authentication Results"
          subtitle="Header-reported MTA claims (not cryptographically verified offline)"
        >
          <div className="space-y-3 text-xs">
            {['spf', 'dkim', 'dmarc'].map((mech) => (
              <div
                key={mech}
                className="flex items-center justify-between rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3"
              >
                <div>
                  <span className="font-semibold uppercase text-slate-200">
                    {mech}
                  </span>
                  <p className="text-[11px] text-slate-400">
                    Source: {auth[mech]?.sourceHeader || 'none'} (raw:{' '}
                    {auth[mech]?.rawStatus || 'absent'})
                  </p>
                </div>
                <Badge tone={getAuthTone(auth[mech]?.status)}>
                  {auth[mech]?.status || 'UNKNOWN'}
                </Badge>
              </div>
            ))}
            <p className="text-[11px] text-slate-400">
              {activeScan.headerForensics?.summary?.epistemicNote}
            </p>
          </div>
        </Card>
      </div>

      {/* 3. URL Analysis & 4. Attachment Information */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          className="print-surface"
          title="3. URL Analysis Results"
          subtitle={`${urlResults.length} URL(s) inspected`}
        >
          {urlResults.length > 0 ? (
            <div className="space-y-2.5 text-xs">
              {urlResults.map((u) => (
                <div
                  key={u.url}
                  className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-slate-200">
                      {u.domain} ({u.protocol.toUpperCase()})
                    </span>
                    <div className="flex gap-1.5">
                      <Badge
                        tone={getRiskTone(u.riskLevel.toUpperCase())}
                      >
                        {u.riskLevel}
                      </Badge>
                      <Badge
                        tone={
                          u.threatIntel?.status === 'malicious'
                            ? 'danger'
                            : u.threatIntel?.status === 'not-listed'
                            ? 'success'
                            : 'neutral'
                        }
                      >
                        URLhaus: {u.threatIntel?.status || 'unavailable'}
                      </Badge>
                    </div>
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] text-purple-300">
                    {u.url}
                  </p>
                  <p className="mt-1 text-slate-300">
                    {(u.detectionReasons || []).join('; ')}
                  </p>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-400">
              No HTTP/HTTPS URLs detected in this email.
            </p>
          )}
        </Card>

        <Card
          className="print-surface"
          title="4. Attachment Information"
          subtitle="Metadata only — attachments are never executed"
        >
          {attachments.length > 0 ? (
            <ul className="space-y-2 text-xs">
              {attachments.map((name, idx) => (
                <li
                  key={`${name}-${idx}`}
                  className="flex items-center justify-between rounded-lg border border-sentinel-border bg-sentinel-bg/70 px-3 py-2 font-mono text-slate-200"
                >
                  <span>{name}</span>
                  <Badge tone="neutral">Metadata Only</Badge>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-400">
              No attachments present in this email.
            </p>
          )}
        </Card>
      </div>

      {/* 5. AI Threat Analysis */}
      <Card
        className="print-surface"
        title="5. AI Threat Analysis"
        subtitle="AI behavioral assessment (strictly separated from verified technical findings)"
        action={
          activeScan.aiAnalysis?.status === 'completed' ? (
            <Badge
              tone={
                activeScan.aiAnalysis.result?.classification === 'PHISHING'
                  ? 'danger'
                  : activeScan.aiAnalysis.result?.classification === 'SUSPICIOUS'
                  ? 'warning'
                  : 'success'
              }
            >
              {activeScan.aiAnalysis.result?.classification}
            </Badge>
          ) : (
            <Badge tone="neutral">Unavailable</Badge>
          )
        }
      >
        {activeScan.aiAnalysis?.status === 'completed' &&
        activeScan.aiAnalysis?.result ? (
          <div className="space-y-3 text-xs">
            <p className="text-slate-200">
              {activeScan.aiAnalysis.result.summary}
            </p>
            <p className="text-slate-400">
              Confidence: {activeScan.aiAnalysis.result.confidence}% • AI Risk
              Score: {activeScan.aiAnalysis.result.risk_score}/100
            </p>
          </div>
        ) : (
          <p className="text-xs text-slate-400">
            {activeScan.aiAnalysis?.reason ||
              'AI analysis was unavailable during this scan.'}
          </p>
        )}
      </Card>

      {/* 6. Evidence Supporting Every Finding & 7. Recommended Actions */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          className="print-surface"
          title="6. Evidence Supporting Every Finding"
          subtitle="Deterministic scoring rules and observed evidence"
        >
          {reasons.length > 0 ? (
            <ul className="space-y-2 text-xs">
              {reasons.map((r) => (
                <li
                  key={r.ruleId}
                  className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-blue-300">{r.ruleId}</span>
                    <Badge
                      tone={
                        r.evidenceType === 'verified-malicious'
                          ? 'danger'
                          : r.evidenceType === 'ai-suspicion'
                          ? 'purple'
                          : 'warning'
                      }
                    >
                      +{r.points} pts ({r.evidenceType})
                    </Badge>
                  </div>
                  <p className="mt-1 text-slate-200">{r.reason}</p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-400">
              No threat scoring rules were triggered.
            </p>
          )}
        </Card>

        <Card
          className="print-surface"
          title="7. Recommended Actions"
          subtitle="Derived from actual technical and AI findings"
        >
          <ul className="space-y-2 text-xs">
            {recommendedActions.map((act) => (
              <li
                key={act}
                className="flex items-start gap-2 rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3 text-slate-200"
              >
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-purple-400" />
                <span>{act}</span>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      {/* Phase 2: IP/ASN Intelligence, Live DNS & Investigation Timeline */}
      <div className="grid gap-6 lg:grid-cols-2">
        <IpIntelligenceCard ipIntelligence={activeScan.ipIntelligence} />
        <DomainIntelligenceCard domainIntelligence={activeScan.domainIntelligence} />
      </div>
      <InvestigationTimelineCard timeline={activeScan.timeline} />

      {/* 8. Case Status & Notes (Read-only for Reporters; Editable for Cyber Officers & Authority) */}
      <Card
        className="print-surface"
        title={isOfficer ? '8. Analyst Notes & Investigation Status' : '8. Investigation Status & Cyber Officer Review'}
        subtitle={
          isOfficer
            ? 'Included in PDF export and printed report'
            : 'Status and review notes are updated by the Cyber Officer / Authority Department'
        }
      >
        <div className="space-y-4 text-xs">
          {!isOfficer ? (
            <>
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-slate-400">Current Status:</span>
                <Badge tone={getInvestigationStatusTone(status)}>{status}</Badge>
                {activeScan.reportedToOfficer && (
                  <Badge tone="purple">Reported to Cyber Officer</Badge>
                )}
              </div>

              {analystNotes?.trim() && (
                <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-3 text-slate-200">
                  <p className="mb-1 text-[11px] font-semibold text-blue-300">
                    Cyber Officer Review Note
                  </p>
                  <p>{analystNotes}</p>
                </div>
              )}

              {activeScan.departmentDecision && (
                <div className="rounded-lg border border-purple-500/30 bg-purple-950/20 p-3 text-slate-200">
                  <p className="text-[11px] font-semibold text-purple-300">
                    Authority Decision: {activeScan.departmentDecision}
                  </p>
                  {activeScan.departmentDecisionNote && (
                    <p className="mt-1">{activeScan.departmentDecisionNote}</p>
                  )}
                </div>
              )}

              {activeScan.source === 'supabase' && !activeScan.reportedToOfficer && (
                <div className="no-print space-y-2">
                  <p className="text-slate-300">
                    Want a Cyber Officer to investigate this email? Submit it below.
                  </p>
                  <Button
                    size="sm"
                    disabled={workflowBusy}
                    onClick={async () => {
                      setWorkflowBusy(true);
                      setWorkflowNotice('');
                      setNotesSaveError('');
                      try {
                        const res = await reportCaseToOfficer(
                          activeScan.investigationId,
                          'Submitted by user from Forensic Report.'
                        );
                        setWorkflowNotice(
                          res?.handoffSha256
                            ? `Reported to Cyber Officer Queue. Portal SHA-256: ${res.handoffSha256}`
                            : 'Reported to Cyber Officer Queue.'
                        );
                        setStatus((prev) => (prev === 'Open' ? 'In Review' : prev));
                        const a = await fetchAuditLog(activeScan.investigationId);
                        setAuditLogs(a.items || []);
                      } catch (err) {
                        setNotesSaveError(err.message || 'Failed to report case.');
                      } finally {
                        setWorkflowBusy(false);
                      }
                    }}
                  >
                    {workflowBusy ? 'Reporting...' : 'Report to Cyber Officer'}
                  </Button>
                </div>
              )}
              {workflowNotice && (
                <p className="text-xs text-emerald-400">{workflowNotice}</p>
              )}
              {notesSaveError && (
                <p className="text-xs text-red-400">{notesSaveError}</p>
              )}
            </>
          ) : (
            <>
              <div>
                <label className="mb-1.5 block font-medium text-slate-300">
                  Investigation Status
                </label>
                <select
                  value={status}
                  onChange={(e) => {
                    const next = e.target.value;
                    setStatus(next);
                    handleSaveNotesAndStatus(next, analystNotes);
                  }}
                  className="w-full max-w-xs rounded-lg border border-sentinel-border bg-sentinel-bg px-3 py-2 text-sm text-slate-100 focus:border-purple-500 focus:outline-none"
                >
                  {INVESTIGATION_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1.5 block font-medium text-slate-300">
                  Analyst Notes
                </label>
                <textarea
                  rows={4}
                  value={analystNotes}
                  onChange={(e) => setAnalystNotes(e.target.value)}
                  placeholder="Document containment actions, escalation tickets, or forensic observations..."
                  className="w-full rounded-lg border border-sentinel-border bg-sentinel-bg p-3 text-sm text-slate-100 placeholder-slate-500 focus:border-purple-500 focus:outline-none"
                />
              </div>

              <div className="no-print flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  {activeScan.source === 'supabase' && !activeScan.escalatedToAuthority && (
                    <Button
                      size="sm"
                      disabled={workflowBusy}
                      onClick={async () => {
                        setWorkflowBusy(true);
                        setWorkflowNotice('');
                        setNotesSaveError('');
                        try {
                          const res = await escalateCaseToAuthority(
                            activeScan.investigationId,
                            analystNotes.trim() || 'Escalated from Forensic Report for Authority review.'
                          );
                          setStatus('Escalated');
                          setWorkflowNotice(
                            res?.escalationSha256
                              ? `Escalated to Authority Panel. Portal SHA-256: ${res.escalationSha256}`
                              : 'Escalated to Authority / Department Panel.'
                          );
                          const a = await fetchAuditLog(activeScan.investigationId);
                          setAuditLogs(a.items || []);
                        } catch (err) {
                          setNotesSaveError(err.message || 'Failed to escalate case.');
                        } finally {
                          setWorkflowBusy(false);
                        }
                      }}
                    >
                      Escalate to Authority
                    </Button>
                  )}
                  {workflowNotice && (
                    <span className="text-xs text-emerald-400">{workflowNotice}</span>
                  )}
                </div>
                <div className="flex items-center gap-3">
                  {notesSaveError && (
                    <span className="text-xs text-red-400">{notesSaveError}</span>
                  )}
                  {notesSavedNotice && (
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <CheckCircle2 className="h-4 w-4" />
                      {activeScan.source === 'supabase' ? 'Saved' : 'Saved to session'}
                    </span>
                  )}
                  <Button
                    variant="secondary"
                    onClick={() => handleSaveNotesAndStatus(status, analystNotes)}
                  >
                    Save Analyst Notes
                  </Button>
                </div>
              </div>
            </>
          )}
        </div>
      </Card>

      {auditLogs.length > 0 && (
        <Card
          className="print-surface"
          title="9. Chain-of-Action Audit Trail"
          subtitle="Immutable log of user reports, escalations, and Authority decisions"
        >
          <ol className="space-y-2 text-xs">
            {auditLogs.map((log) => (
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
                    {log.previous_status || '—'} → {log.new_status}
                  </p>
                )}
                {log.note && <p className="mt-1 text-slate-300">{log.note}</p>}
              </li>
            ))}
          </ol>
        </Card>
      )}
    </div>
  );
}
