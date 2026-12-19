import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Fingerprint, Globe, Link2, ScanSearch, Server, ShieldAlert } from 'lucide-react';
import Badge from '../components/common/Badge.jsx';
import Button from '../components/common/Button.jsx';
import Card from '../components/common/Card.jsx';
import ErrorAlert from '../components/common/ErrorAlert.jsx';
import LoadingSpinner from '../components/common/LoadingSpinner.jsx';
import PageHeader from '../components/common/PageHeader.jsx';
import {
  fetchInvestigationDetail,
  fetchInvestigationHistory,
} from '../services/emailApi.js';
import {
  hasAuthToken,
  normalizeDbInvestigation,
} from '../utils/investigationData.js';
import { getSavedScans } from '../utils/scanSession.js';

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
              All sample mock investigations have been removed. Scan an .eml file in Email Scanner
              or connect your Supabase Analyst Token on Investigation History to inspect real records.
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

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Analysis"
        subtitle="Forensic breakdown of real scanned headers, IOCs, relay hops, and custody metadata."
        badgeText={activeRecord.source === 'supabase' ? 'Supabase Record' : 'Session Scan'}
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

          <Card title="Observed Relay IPs" subtitle="No fabricated geolocation — Phase 2 adds ASN/GeoIP">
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
                      Eligible public IP ({hop.ipClassification.reason}). Geolocation lookup will
                      be enabled in Phase 2 (approximate network location only).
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
    </div>
  );
}
