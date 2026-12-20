/**
 * Builds a chronological, evidence-based investigation timeline.
 * Strictly distinguishes email-reported timestamps from platform processing timestamps.
 * Never invents missing timestamps.
 */
export function buildInvestigationTimeline(scanResult = {}, auditLogs = []) {
  const events = [];

  const pushIfValid = ({ id, event, timestamp, timestampType, source, finding, evidenceCategory, confidence }) => {
    if (!timestamp) return;
    const ms = Date.parse(timestamp);
    if (Number.isNaN(ms)) return;
    events.push({
      id,
      event,
      timestamp: new Date(ms).toISOString(),
      sortMs: ms,
      timestampType, // 'email-reported' | 'platform-processing' | 'workflow-audit'
      source,
      finding,
      evidenceCategory, // 'Reported MTA claim' | 'Verified technical evidence' | 'Heuristic indicator' | 'AI-generated interpretation'
      confidence: confidence || 'medium',
    });
  };

  // 1. Email Date header (sender-controlled, reported in email)
  pushIfValid({
    id: 'evt-email-date',
    event: 'Email Date Header (Reported by Sender)',
    timestamp: scanResult.date,
    timestampType: 'email-reported',
    source: 'Email Date header',
    finding: `Subject: ${scanResult.subject || '(No Subject)'}`,
    evidenceCategory: 'Reported MTA claim',
    confidence: 'low',
  });

  // 2. Received relay hops (oldest first naturally once sorted)
  const hops = scanResult.headerForensics?.extracted?.receivedChain || [];
  for (const hop of hops) {
    pushIfValid({
      id: `evt-hop-${hop.hop}`,
      event: `SMTP Relay Hop #${hop.hop}`,
      timestamp: hop.timestamp,
      timestampType: 'email-reported',
      source: `Received header #${hop.hop} (${hop.trustStatus || 'unverified-boundary'})`,
      finding: `From ${hop.fromHost || 'unknown'} by ${hop.byHost || 'unknown'}${hop.ip ? ` [${hop.ip}]` : ''}`,
      evidenceCategory: hop.trustStatus === 'trusted-boundary' ? 'Verified technical evidence' : 'Reported MTA claim',
      confidence: hop.confidence || 'low',
    });
  }

  // 3. Platform upload timestamp
  const custody = scanResult.chainOfCustody || {};
  pushIfValid({
    id: 'evt-upload',
    event: 'Evidence Uploaded & SHA-256 Computed',
    timestamp: custody.uploadTimestamp,
    timestampType: 'platform-processing',
    source: 'MailSentinel Ingestion',
    finding: custody.originalFileHash
      ? `SHA-256: ${custody.originalFileHash.slice(0, 16)}… (${custody.fileSize ?? scanResult.fileSize ?? 0} bytes)`
      : `File ingested (${scanResult.fileSize ?? 0} bytes)`,
    evidenceCategory: 'Verified technical evidence',
    confidence: 'high',
  });

  // 4. URLhaus Threat Intelligence lookup
  const urlSummary = scanResult.urlIntelligence?.summary || {};
  if (custody.urlIntelTimestamp) {
    pushIfValid({
      id: 'evt-url-intel',
      event: 'URL Threat Intelligence Lookup',
      timestamp: custody.urlIntelTimestamp,
      timestampType: 'platform-processing',
      source: 'URLhaus API & URL Heuristics',
      finding: `${urlSummary.totalUrls ?? 0} URL(s) inspected (critical: ${urlSummary.critical ?? 0}, high: ${urlSummary.high ?? 0})`,
      evidenceCategory: 'Verified technical evidence',
      confidence: 'high',
    });
  }

  // 5. IP Geolocation / ASN Intelligence lookup
  if (scanResult.ipIntelligence?.lookupTimestamp) {
    const ipSum = scanResult.ipIntelligence.summary || {};
    pushIfValid({
      id: 'evt-ip-intel',
      event: 'IP Classification & Geolocation Lookup',
      timestamp: scanResult.ipIntelligence.lookupTimestamp,
      timestampType: 'platform-processing',
      source: 'IP Intelligence Service',
      finding: `${ipSum.totalIps ?? 0} IP(s) checked (${ipSum.resolved ?? 0} public resolved, ${ipSum.nonPublicIps ?? 0} non-public skipped)`,
      evidenceCategory: 'Heuristic indicator',
      confidence: ipSum.resolved > 0 ? 'medium' : 'low',
    });
  }

  // 6. Live DNS / MX Domain lookup
  if (scanResult.domainIntelligence?.lookupTimestamp) {
    const di = scanResult.domainIntelligence;
    pushIfValid({
      id: 'evt-domain-intel',
      event: 'Live DNS / MX / SPF / DMARC Check',
      timestamp: di.lookupTimestamp,
      timestampType: 'platform-processing',
      source: di.source || 'dns-live-lookup',
      finding: `Domain ${di.domain || 'N/A'}: status=${di.status}, MX=${di.mxRecords?.length || 0}, SPF=${di.spfRecord ? 'present' : 'absent'}, DMARC=${di.dmarcPolicy || (di.dmarcRecord ? 'present' : 'absent')}`,
      evidenceCategory: di.status === 'resolved' ? 'Verified technical evidence' : 'Heuristic indicator',
      confidence: di.status === 'resolved' ? 'high' : 'low',
    });
  }

  // 7. Scan & Threat Scoring completion
  pushIfValid({
    id: 'evt-scan-complete',
    event: 'Scan, AI Analysis & Deterministic Scoring Completed',
    timestamp: custody.scanTimestamp || scanResult.scannedAt,
    timestampType: 'platform-processing',
    source: custody.aiModel ? `MailSentinel + ${custody.aiModel}` : 'MailSentinel Engine',
    finding: `Risk ${scanResult.threatScore?.riskCategory || 'LOW'} (${scanResult.threatScore?.riskScore ?? 0}/100)${scanResult.aiAnalysis?.result?.classification ? ` • AI: ${scanResult.aiAnalysis.result.classification}` : ''}`,
    evidenceCategory: scanResult.aiAnalysis?.status === 'completed' ? 'AI-generated interpretation' : 'Heuristic indicator',
    confidence: 'high',
  });

  // 8. Workflow / Audit log events (user reports, officer escalations, authority decisions)
  for (const log of auditLogs || []) {
    pushIfValid({
      id: `evt-audit-${log.id}`,
      event: `Workflow: ${log.action}`,
      timestamp: log.created_at,
      timestampType: 'workflow-audit',
      source: `Audit Log (${log.actor_role || 'user'})`,
      finding: log.note || `${log.previous_status || '—'} → ${log.new_status || '—'}`,
      evidenceCategory: 'Verified technical evidence',
      confidence: 'high',
    });
  }

  return events
    .sort((a, b) => a.sortMs - b.sortMs)
    .map(({ sortMs: _ignore, ...rest }) => rest);
}
