import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Globe,
  Link2,
  ScanSearch,
  Server,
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
  fetchInvestigationDetail,
  fetchInvestigationHistory,
  reportCaseToOfficer,
} from '../services/emailApi.js';
import {
  hasAuthToken,
  normalizeDbInvestigation,
} from '../utils/investigationData.js';
import { getSavedScans } from '../utils/scanSession.js';
import {
  getInvestigationStatusTone,
  getStoredRole,
} from '../utils/statusStyles.js';

function getAuthTone(status) {
  if (status === 'PASS') return 'success';
  if (status === 'FAIL') return 'danger';
  if (status === 'NONE') return 'neutral';
  return 'warning';
}

function getRiskTone(category) {
  const upper = String(category || '').toUpperCase();
  if (upper === 'CRITICAL' || upper === 'HIGH') return 'danger';
  if (upper === 'MEDIUM') return 'warning';
  return 'success';
}

export default function ThreatAnalysisPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const requestedId = searchParams.get('id') || '';

  const sessionScans = useMemo(() => getSavedScans(), []);
  const [dbList, setDbList] = useState([]);
  const [activeRecord, setActiveRecord] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');

    let availableDb = [];
    if (hasAuthToken()) {
      try {
        const res = await fetchInvestigationHistory({ page: 1, limit: 10 });
        availableDb = res.items || [];
        setDbList(availableDb);
      } catch (err) {
        setError(err.message || 'Unable to load persisted investigations.');
      }
    } else {
      setDbList([]);
    }

    const targetId =
      requestedId ||
      availableDb[0]?.investigation_id ||
      sessionScans[0]?.investigationId ||
      '';

    if (!targetId) {
      setActiveRecord(null);
      setLoading(false);
      return;
    }

    // Prefer local session match if not found in DB list or unauthenticated
    const sessionMatch = sessionScans.find((s) => s.investigationId === targetId);
    if (hasAuthToken() && (availableDb.some((r) => r.investigation_id === targetId) || requestedId)) {
      try {
        const detail = await fetchInvestigationDetail(targetId);
        setActiveRecord(normalizeDbInvestigation(detail));
        setLoading(false);
        return;
      } catch (err) {
        if (!sessionMatch) {
          setError(err.message || `Investigation ${targetId} not found.`);
          setActiveRecord(null);
          setLoading(false);
          return;
        }
      }
    }

    setActiveRecord(sessionMatch ? { ...sessionMatch, source: 'session' } : null);
    setLoading(false);
  }, [requestedId, sessionScans]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const selectorItems = useMemo(() => {
    const seen = new Set();
    const list = [];
    for (const r of dbList) {
      if (!seen.has(r.investigation_id)) {
        seen.add(r.investigation_id);
        list.push({
          id: r.investigation_id,
          label: `${r.investigation_id} (${r.risk_category})`,
          source: 'db',
        });
      }
    }
    for (const s of sessionScans) {
      if (!seen.has(s.investigationId)) {
        seen.add(s.investigationId);
        list.push({
          id: s.investigationId,
          label: `${s.investigationId} (Session)`,
          source: 'session',
        });
      }
    }
    return list;
  }, [dbList, sessionScans]);

  if (loading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Threat Analysis"
          subtitle="Forensic breakdown of real scanned headers, IOCs, relay chains, and custody integrity."
        />
        <Card>
          <div className="py-12">
            <LoadingSpinner label="Loading forensic investigation..." />
          </div>
        </Card>
      </div>
    );
  }

  if (!activeRecord) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Threat Analysis"
          subtitle="Forensic breakdown of real scanned headers, IOCs, relay chains, and custody integrity."
        />
        {error && (
          <ErrorAlert title="Threat Analysis" message={error} onDismiss={() => setError('')} />
        )}
        <Card>
          <div className="flex flex-col items-center justify-center py-14 text-center">
            <ShieldAlert className="mb-3 h-10 w-10 text-slate-600" />
            <h2 className="text-base font-semibold text-white">No Real Investigation Selected</h2>
            <p className="mt-1 max-w-md text-xs text-slate-400">
              Scan an .eml file in Email Scanner or sign in on Settings to inspect saved cases.
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-3">
              <Button onClick={() => navigate('/scanner')}>
                <ScanSearch className="h-4 w-4" />
                Go to Email Scanner
              </Button>
              <Button variant="secondary" onClick={() => navigate('/history')}>
                Investigation History
              </Button>
            </div>
          </div>
        </Card>
      </div>
    );
  }

  const ext = activeRecord.headerForensics?.extracted || {};
  const auth = activeRecord.headerForensics?.authentication || {};
  const findings = activeRecord.headerForensics?.findings || [];
  const relayChain = ext.receivedChain || [];
  const urlResults = activeRecord.urlIntelligence?.results || [];
  const scoreData = activeRecord.threatScore || {};
  const publicIps = relayChain.filter((h) => h?.ip && h.ipClassification?.eligibleForGeolocation);
  const userRole = getStoredRole();
  const isOfficerView = userRole === 'analyst' || userRole === 'authority';
  const riskCategory = String(scoreData.riskCategory || 'LOW').toUpperCase();

  // Simplified plain-language view for regular users (Reporters)
  if (!isOfficerView) {
    const isDanger = riskCategory === 'CRITICAL' || riskCategory === 'HIGH';
    const isSuspicious = riskCategory === 'MEDIUM';
    const verdictTitle = isDanger
      ? 'Danger: Likely Phishing / Fraud Email'
      : isSuspicious
        ? 'Be Careful: Suspicious Email'
        : 'Looks Safe (Low Risk)';
    const verdictAdvice = isDanger
      ? [
          'Do NOT click any links or download attachments in this email.',
          'Do NOT reply or share your password, OTP, or bank details.',
          'Report this email to the Cyber Officer so they can warn and protect others.',
        ]
      : isSuspicious
        ? [
            'Verify the sender using an official phone number or website before taking action.',
            'Be cautious with urgent payment, password, or account verification requests.',
            'If unsure, report this email to the Cyber Officer for review.',
          ]
        : [
            'No major phishing warning signs were detected.',
            'Still double-check unexpected links or money requests.',
          ];

    const senderMismatch =
      activeRecord.sender &&
      activeRecord.replyTo &&
      activeRecord.sender.toLowerCase() !== activeRecord.replyTo.toLowerCase();

    return (
      <div className="space-y-6">
        <PageHeader
          title="Email Safety Check"
          subtitle="Simple plain-language summary of your scanned email."
          badgeText={`Status: ${activeRecord.investigationStatus || 'Open'}`}
          actions={
            <Button
              variant="secondary"
              onClick={() => navigate(`/reports?case=${encodeURIComponent(activeRecord.investigationId)}`)}
            >
              View Full Report
            </Button>
          }
        />

        {selectorItems.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {selectorItems.map((item) => (
              <Button
                key={item.id}
                size="sm"
                variant={item.id === activeRecord.investigationId ? 'primary' : 'secondary'}
                onClick={() => setSearchParams({ id: item.id })}
              >
                {item.id}
              </Button>
            ))}
          </div>
        )}

        <div
          className={`rounded-2xl border p-6 ${
            isDanger
              ? 'border-red-500/40 bg-red-950/25'
              : isSuspicious
                ? 'border-amber-500/40 bg-amber-950/25'
                : 'border-emerald-500/40 bg-emerald-950/25'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              {isDanger ? (
                <ShieldAlert className="mt-0.5 h-7 w-7 shrink-0 text-red-400" />
              ) : isSuspicious ? (
                <AlertTriangle className="mt-0.5 h-7 w-7 shrink-0 text-amber-400" />
              ) : (
                <CheckCircle2 className="mt-0.5 h-7 w-7 shrink-0 text-emerald-400" />
              )}
              <div>
                <h2 className="text-lg font-bold text-white">{verdictTitle}</h2>
                <p className="mt-1 text-xs text-slate-300">
                  Subject: <span className="font-medium text-white">{activeRecord.subject || '(No Subject)'}</span>
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Badge tone={getRiskTone(riskCategory)}>Risk {scoreData.riskScore ?? 0}/100</Badge>
              <Badge tone={getInvestigationStatusTone(activeRecord.investigationStatus || 'Open')}>
                {activeRecord.investigationStatus || 'Open'}
              </Badge>
            </div>
          </div>

          <ul className="mt-4 space-y-1.5 text-xs text-slate-200">
            {verdictAdvice.map((tip) => (
              <li key={tip}>• {tip}</li>
            ))}
          </ul>

          {activeRecord.source === 'supabase' && !activeRecord.reportedToOfficer && (
            <div className="mt-5">
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    await reportCaseToOfficer(activeRecord.investigationId, 'Reported from Email Safety Check.');
                    loadData();
                  } catch (err) {
                    setError(err.message || 'Could not report case.');
                  }
                }}
              >
                Report to Cyber Officer
              </Button>
            </div>
          )}
          {activeRecord.reportedToOfficer && (
            <p className="mt-4 text-xs font-medium text-emerald-300">
              Reported to Cyber Officer — they will review and update this case status.
            </p>
          )}
        </div>

        <div className="grid gap-6 md:grid-cols-2">
          <Card title="Why This Email Was Flagged" subtitle="Easy-to-read summary">
            <div className="space-y-2.5 text-xs text-slate-200">
              {senderMismatch && (
                <p className="rounded-lg border border-red-500/30 bg-red-950/20 p-3 text-red-200">
                  Replies go to a different email address ({activeRecord.replyTo}) than the sender ({activeRecord.sender}).
                </p>
              )}
              {findings.length > 0 ? (
                <ul className="space-y-2">
                  {findings.map((f, idx) => (
                    <li
                      key={`${f.id}-${idx}`}
                      className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3"
                    >
                      {f.explanation || f.title}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-slate-400">No suspicious warning signs were detected in this email.</p>
              )}
            </div>
          </Card>

          <Card title="Links Found in Email" subtitle="Do not click risky links">
            {urlResults.length > 0 ? (
              <ul className="space-y-2 text-xs">
                {urlResults.map((u) => {
                  const risky = u.riskLevel === 'critical' || u.riskLevel === 'high';
                  const warn = u.riskLevel === 'medium';
                  return (
                    <li
                      key={u.url}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3"
                    >
                      <span className="break-all font-mono text-[11px] text-slate-200">
                        {u.domain || u.url}
                      </span>
                      <Badge tone={risky ? 'danger' : warn ? 'warning' : 'success'}>
                        {risky ? 'Risky Link' : warn ? 'Be Careful' : 'Looks Safe'}
                      </Badge>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <p className="text-xs text-slate-400">No web links were found in this email.</p>
            )}
          </Card>
        </div>

        <Card title="AI Summary" subtitle="Simple explanation generated by MailSentinel AI">
          <p className="text-xs leading-relaxed text-slate-200">
            {activeRecord.aiAnalysis?.result?.summary ||
              'AI summary is not available for this email.'}
          </p>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Analysis"
        subtitle="Detailed forensic breakdown of headers, IOCs, relay hops, and integrity metadata."
        badgeText={activeRecord.source === 'supabase' ? 'Saved Case' : 'Session Scan'}
        actions={
          <Button
            variant="secondary"
            onClick={() => navigate(`/reports?case=${encodeURIComponent(activeRecord.investigationId)}`)}
          >
            Generate Report
          </Button>
        }
      />

      {error && (
        <ErrorAlert title="Threat Analysis" message={error} onDismiss={() => setError('')} />
      )}

      {selectorItems.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {selectorItems.map((item) => (
            <Button
              key={item.id}
              size="sm"
              variant={item.id === activeRecord.investigationId ? 'primary' : 'secondary'}
              onClick={() => setSearchParams({ id: item.id })}
            >
              {item.label}
            </Button>
          ))}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title={activeRecord.subject || '(No Subject)'}
          subtitle={`Case ${activeRecord.investigationId} • ${activeRecord.scannedAt ? new Date(activeRecord.scannedAt).toUTCString() : 'N/A'}`}
          action={
            <Badge tone={getRiskTone(scoreData.riskCategory)}>
              {scoreData.riskCategory || 'LOW'} ({scoreData.riskScore ?? 0}/100)
            </Badge>
          }
        >
          <div className="space-y-4 text-xs">
            <div className="grid gap-3 rounded-lg border border-sentinel-border bg-sentinel-bg/70 p-4 sm:grid-cols-2">
              <div>
                <span className="text-slate-400">From Address</span>
                <p className="mt-0.5 break-all font-mono text-blue-300">
                  {activeRecord.sender || 'N/A'}
                </p>
              </div>
              <div>
                <span className="text-slate-400">Reply-To Address</span>
                <p className="mt-0.5 break-all font-mono text-purple-300">
                  {activeRecord.replyTo || 'Same as Sender / Not set'}
                </p>
              </div>
              <div>
                <span className="text-slate-400">Return-Path</span>
                <p className="mt-0.5 break-all font-mono text-slate-200">
                  {ext.returnPath || 'N/A'}
                </p>
              </div>
              <div>
                <span className="text-slate-400">Sender Domain</span>
                <p className="mt-0.5 break-all font-mono text-slate-200">
                  {ext.senderDomain || 'N/A'}
                </p>
              </div>
            </div>

            {activeRecord.chainOfCustody?.originalFileHash && (
              <div className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3">
                <span className="flex items-center gap-1.5 font-semibold text-purple-300">
                  <Fingerprint className="h-3.5 w-3.5" />
                  Chain of Custody ({activeRecord.chainOfCustody.hashAlgorithm || 'SHA-256'})
                </span>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-200">
                  {activeRecord.chainOfCustody.originalFileHash}
                </p>
              </div>
            )}

            <div>
              <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <ShieldAlert className="h-4 w-4 text-purple-400" />
                Detected Findings ({findings.length})
              </h3>
              {findings.length > 0 ? (
                <ul className="space-y-2">
                  {findings.map((f, idx) => (
                    <li
                      key={`${f.id}-${idx}`}
                      className="space-y-1 rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2.5 text-slate-200"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold">{f.title}</span>
                        <div className="flex gap-1.5">
                          <Badge tone="neutral">{f.classification}</Badge>
                          {f.confidence && <Badge tone="info">conf: {f.confidence}</Badge>}
                        </div>
                      </div>
                      <p className="break-all font-mono text-[11px] text-purple-300">
                        {f.evidence}
                      </p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-3 text-slate-400">
                  No header or threat findings triggered for this investigation.
                </p>
              )}
            </div>

            <div>
              <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Link2 className="h-4 w-4 text-blue-400" />
                URL Intelligence ({urlResults.length})
              </h3>
              {urlResults.length > 0 ? (
                <ul className="space-y-2">
                  {urlResults.map((u) => (
                    <li
                      key={u.url}
                      className="space-y-1 rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-slate-200">{u.domain || u.url}</span>
                        <div className="flex gap-1.5">
                          <Badge tone={getRiskTone(u.riskLevel)}>{u.riskLevel}</Badge>
                          <Badge tone="neutral">URLhaus: {u.threatIntel?.status || 'unavailable'}</Badge>
                        </div>
                      </div>
                      <p className="break-all font-mono text-[11px] text-purple-300">{u.url}</p>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-3 text-slate-400">
                  No HTTP/HTTPS URLs detected in this email.
                </p>
              )}
            </div>

            <div>
              <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Server className="h-4 w-4 text-blue-400" />
                Probable SMTP Relay Chain ({relayChain.length})
              </h3>
              {relayChain.length > 0 ? (
                <ol className="space-y-2">
                  {relayChain.map((hop, idx) => (
                    <li
                      key={`${hop.hop || idx}-${idx}`}
                      className="space-y-1 rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2 font-mono text-slate-300"
                    >
                      <div className="flex flex-wrap items-center gap-2 font-sans">
                        <Badge tone="info">Hop {hop.hop || idx + 1}</Badge>
                        {hop.trustStatus && (
                          <Badge
                            tone={
                              hop.trustStatus === 'trusted-boundary'
                                ? 'success'
                                : hop.trustStatus === 'untrusted-or-forged'
                                  ? 'danger'
                                  : 'warning'
                            }
                          >
                            {hop.trustStatus}
                          </Badge>
                        )}
                        {hop.ipClassification && (
                          <Badge tone="neutral">IP: {hop.ipClassification.category}</Badge>
                        )}
                      </div>
                      <p className="break-all text-[11px]">{hop.raw}</p>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-3 text-slate-400">
                  No Received headers found in this email.
                </p>
              )}
            </div>
          </div>
        </Card>

        <div className="space-y-6">
          <Card title="Protocol Authentication" subtitle="Header-reported MTA claims (not verified offline)">
            <div className="space-y-3 text-xs">
              {[
                { label: 'SPF Alignment', status: auth.spf?.status || 'UNKNOWN' },
                { label: 'DKIM Signature', status: auth.dkim?.status || 'UNKNOWN' },
                { label: 'DMARC Policy', status: auth.dmarc?.status || 'UNKNOWN' },
              ].map((row) => (
                <div
                  key={row.label}
                  className="flex items-center justify-between rounded-lg border border-sentinel-border bg-sentinel-bg/60 px-3 py-2.5"
                >
                  <span className="text-slate-300">{row.label}</span>
                  <Badge tone={getAuthTone(row.status)}>{row.status}</Badge>
                </div>
              ))}
            </div>
          </Card>

          <Card title="Observed Relay IPs" subtitle="Fallback summary when live IP enrichment is unavailable">
            <div className="space-y-2.5 text-xs">
              {publicIps.length > 0 ? (
                publicIps.map((hop) => (
                  <div
                    key={`${hop.hop}-${hop.ip}`}
                    className="rounded-lg border border-sentinel-border bg-sentinel-bg/60 p-3"
                  >
                    <div className="flex items-center gap-2 text-slate-200">
                      <Globe className="h-4 w-4 text-purple-400" />
                      <span className="font-mono text-purple-300">{hop.ip}</span>
                    </div>
                    <p className="mt-1 text-[11px] text-slate-400">
                      Eligible public IP ({hop.ipClassification.reason}).
                    </p>
                  </div>
                ))
              ) : (
                <p className="text-slate-400">
                  No public routable relay IPs extracted from Received headers. Private, loopback,
                  reserved, and invalid IPs are never sent to external geolocation services.
                </p>
              )}
            </div>
          </Card>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <IpIntelligenceCard ipIntelligence={activeRecord.ipIntelligence} />
        <DomainIntelligenceCard domainIntelligence={activeRecord.domainIntelligence} />
      </div>
      <InvestigationTimelineCard timeline={activeRecord.timeline} />
    </div>
  );
}
