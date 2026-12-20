import { jsPDF } from 'jspdf';

function addWrappedSection(doc, title, lines, state) {
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 14;
  const maxWidth = pageWidth - margin * 2;

  const ensureSpace = (needed = 12) => {
    if (state.y + needed > pageHeight - 16) {
      doc.addPage();
      state.y = 18;
    }
  };

  ensureSpace(16);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(30, 58, 138);
  doc.text(title, margin, state.y);
  state.y += 2;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, state.y, pageWidth - margin, state.y);
  state.y += 5;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.setTextColor(15, 23, 42);

  for (const line of lines) {
    const wrapped = doc.splitTextToSize(String(line), maxWidth);
    for (const part of wrapped) {
      ensureSpace(5.5);
      doc.text(part, margin, state.y);
      state.y += 4.4;
    }
    state.y += 1;
  }
  state.y += 2.6;
}

function mapEvidenceLabel(evidenceType = '') {
  if (evidenceType === 'verified-malicious') return 'Verified technical evidence';
  if (evidenceType === 'ai-suspicion') return 'AI-generated interpretation';
  if (evidenceType === 'reported-mta-claim') return 'Reported MTA claim';
  return 'Heuristic indicator';
}

export function deriveRecommendedActions(scanResult) {
  const actions = [];
  const aiActions = scanResult?.aiAnalysis?.result?.recommended_actions || [];
  for (const a of aiActions) {
    actions.push(`[AI-generated interpretation] ${a}`);
  }

  const score = scanResult?.threatScore?.riskScore ?? 0;
  const auth = scanResult?.headerForensics?.authentication || {};
  const urlResults = scanResult?.urlIntelligence?.results || [];
  const attachments = scanResult?.attachmentFilenames || [];

  if (score >= 60) {
    actions.push('[Verified technical evidence] Quarantine message and block user interaction pending SOC review.');
  }
  if (auth.spf?.status === 'FAIL' || auth.dmarc?.status === 'FAIL') {
    actions.push('[Reported MTA claim] Investigate sender IP/domain for spoofing due to reported SPF/DMARC failure.');
  }
  if (urlResults.some((u) => u.threatIntel?.status === 'malicious')) {
    actions.push('[Verified technical evidence] Block URLhaus-listed malicious URLs at secure web gateway and email proxy.');
  }
  if (attachments.length > 0) {
    actions.push('[Heuristic indicator] Detonate or hash-check attachments in an isolated sandbox before permitting delivery.');
  }
  if (actions.length === 0) {
    actions.push('[Verified technical evidence] No automated threat escalations triggered. Retain record per policy.');
  }

  return actions;
}

export function exportForensicPdf(scanResult, caseMeta = {}) {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const state = { y: 18 };

  // Header Banner
  doc.setFillColor(11, 18, 36);
  doc.rect(0, 0, pageWidth, 32, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(255, 255, 255);
  doc.text('MailSentinel - Forensic Investigation Report', 14, 12.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.setTextColor(196, 181, 253);
  doc.text(
    `Investigation ID: ${scanResult.investigationId || 'N/A'}   |   Status: ${caseMeta.status || 'Open'}`,
    14,
    19.5
  );
  doc.text(
    `Scan Timestamp: ${scanResult.scannedAt ? new Date(scanResult.scannedAt).toUTCString() : 'N/A'}   |   Generated: ${new Date().toUTCString()}`,
    14,
    25.5
  );

  state.y = 39;

  const scoreData = scanResult.threatScore || {};
  const bd = scoreData.breakdown || {};
  addWrappedSection(
    doc,
    'Executive Threat Assessment (Deterministic Scoring)',
    [
      `Overall Threat Score: ${scoreData.riskScore ?? 'N/A'}/100   |   Risk Classification: ${scoreData.riskCategory ?? 'N/A'}`,
      `Verified Malicious: +${bd.verifiedScore ?? 0} pts   |   Heuristic / MTA: +${bd.heuristicScore ?? bd.verifiedTechnicalScore ?? 0} pts   |   AI Contribution: +${bd.aiContributionScore ?? 0} pts`,
      `Note: Score is deterministic (not a calibrated probability).`,
      `Summary: ${scoreData.analystExplanation || 'N/A'}`,
    ],
    state
  );

  const custody = scanResult.chainOfCustody || {};
  addWrappedSection(
    doc,
    '1. Digital Forensic Chain of Custody',
    [
      `Hash Algorithm: ${custody.hashAlgorithm || 'SHA-256'}`,
      `Original File Hash: ${custody.originalFileHash || 'Not recorded'}`,
      `File Name: ${custody.fileName || scanResult.fileName || 'N/A'} (${custody.fileSize ?? scanResult.fileSize ?? 0} bytes)`,
      `Upload Timestamp: ${custody.uploadTimestamp || 'N/A'}   |   Scan Timestamp: ${custody.scanTimestamp || scanResult.scannedAt || 'N/A'}`,
      `Parser Version: ${custody.parserVersion || 'N/A'}   |   AI Model: ${custody.aiModel || 'Unavailable / Not run'}`,
      `URL Intel Timestamp: ${custody.urlIntelTimestamp || 'None queried'}   |   Raw .eml Retained: No (deleted after scan)`,
      `Integrity Disclaimer: ${custody.integrityDisclaimer || 'SHA-256 verifies file integrity relative to uploaded bytes only; it does not prove sender authenticity.'}`,
    ],
    state
  );

  const ext = scanResult.headerForensics?.extracted || {};
  addWrappedSection(
    doc,
    '2. Email Metadata & Sender Identity',
    [
      `Subject: ${scanResult.subject || '(No Subject)'}`,
      `Sender (From): ${scanResult.sender || 'N/A'}`,
      `Recipient (To): ${scanResult.recipient || 'N/A'}`,
      `Reply-To: ${scanResult.replyTo || 'N/A'}`,
      `Email Date (reported): ${scanResult.date ? new Date(scanResult.date).toUTCString() : 'N/A'}`,
      `Message-ID: ${scanResult.messageId || 'N/A'}`,
      `Sender Domain: ${ext.senderDomain || 'N/A'}   |   Return-Path: ${ext.returnPath || 'N/A'}`,
    ],
    state
  );

  const auth = scanResult.headerForensics?.authentication || {};
  addWrappedSection(
    doc,
    '3. Header Authentication Findings (Reported MTA Claims)',
    [
      `SPF: ${auth.spf?.status || 'UNKNOWN'} (raw: ${auth.spf?.rawStatus || 'absent'}, source: ${auth.spf?.sourceHeader || 'none'})`,
      `DKIM: ${auth.dkim?.status || 'UNKNOWN'} (raw: ${auth.dkim?.rawStatus || 'absent'}, source: ${auth.dkim?.sourceHeader || 'none'})`,
      `DMARC: ${auth.dmarc?.status || 'UNKNOWN'} (raw: ${auth.dmarc?.rawStatus || 'absent'}, source: ${auth.dmarc?.sourceHeader || 'none'})`,
      `Trust Note: ${scanResult.headerForensics?.summary?.epistemicNote || 'Header claims are not cryptographically verified offline.'}`,
    ],
    state
  );

  const relays = ext.receivedChain || [];
  addWrappedSection(
    doc,
    '4. Probable SMTP Relay Observations & IP Intelligence',
    [
      ext.routeDisclaimer || 'Reconstructed relay routes are probable indicators, not definitive origin proof.',
      ...(relays.length > 0
        ? relays.map((h) => `Hop #${h.hop} [${h.trustStatus || 'unverified-boundary'}] from=${h.fromHost || 'unknown'} by=${h.byHost || 'unknown'} ip=${h.ip || 'none'} (${h.ipClassification?.category || 'n/a'})`)
        : ['No Received headers present.']),
      ...(scanResult.ipIntelligence?.results?.length > 0
        ? scanResult.ipIntelligence.results.map((ip) =>
            ip.status === 'resolved'
              ? `IP Intel ${ip.ip}: Approx. ${[ip.location?.city, ip.location?.region, ip.location?.country].filter(Boolean).join(', ')} | ASN/ISP: ${[ip.network?.asn, ip.network?.isp].filter(Boolean).join(' ')} | Source: ${ip.source}`
              : `IP Intel ${ip.ip}: ${ip.status} (${ip.reason || 'unavailable'})`
          )
        : []),
      `Disclaimer: IP geolocation identifies an approximate ISP/network location, not the exact attacker physical location.`,
    ],
    state
  );

  const di = scanResult.domainIntelligence;
  addWrappedSection(
    doc,
    '5. Live Domain DNS / MX / SPF / DMARC Intelligence',
    di
      ? [
          `Domain: ${di.domain || 'N/A'} | Status: ${di.status} | Source: ${di.source}`,
          `MX Records: ${di.mxRecords?.length ? di.mxRecords.map((m) => `[${m.priority}] ${m.exchange}`).join(', ') : 'None resolved'}`,
          `DNS SPF: ${di.spfRecord || 'Not published / unavailable'}`,
          `DNS DMARC: ${di.dmarcRecord || 'Not published / unavailable'}${di.dmarcPolicy ? ` (policy: ${di.dmarcPolicy})` : ''}`,
        ]
      : ['Live DNS domain intelligence was not recorded for this scan.'],
    state
  );

  const urlResults = scanResult.urlIntelligence?.results || [];
  addWrappedSection(
    doc,
    '6. URL Intelligence Results',
    urlResults.length > 0
      ? urlResults.map(
          (u, idx) =>
            `${idx + 1}. ${u.url} | Risk: ${u.riskLevel.toUpperCase()} | URLhaus: ${u.threatIntel?.status || 'unavailable'} | Reasons: ${(u.detectionReasons || []).join('; ')}`
        )
      : ['No HTTP/HTTPS URLs were found in this email.'],
    state
  );

  const attachments = scanResult.attachmentFilenames || [];
  addWrappedSection(
    doc,
    '7. Attachment Information (Metadata Only)',
    attachments.length > 0
      ? attachments.map((name, idx) => `${idx + 1}. ${name} (not executed or scanned)`)
      : ['No attachments present in this email.'],
    state
  );

  const ai = scanResult.aiAnalysis;
  addWrappedSection(
    doc,
    '8. AI Behavioral Findings (AI-generated interpretation)',
    ai?.status === 'completed' && ai?.result
      ? [
          `Classification: ${ai.result.classification} | Model Confidence: ${ai.result.confidence}% (not a calibrated probability)`,
          `Summary: ${ai.result.summary}`,
          `Findings: ${(ai.result.findings || []).join('; ') || 'None'}`,
        ]
      : [`AI Analysis Unavailable (${ai?.reason || 'AI API not configured'})`],
    state
  );

  const reasons = bd.reasons || [];
  addWrappedSection(
    doc,
    '9. Evidence Breakdown by Rule & Source',
    reasons.length > 0
      ? reasons.map((r, idx) => `${idx + 1}. [${r.ruleId}] (+${r.points} pts | ${mapEvidenceLabel(r.evidenceType)}) ${r.reason}`)
      : ['No threat scoring rules were triggered.'],
    state
  );

  const timeline = scanResult.timeline || [];
  addWrappedSection(
    doc,
    '10. Evidence-Based Investigation Timeline',
    timeline.length > 0
      ? timeline.map(
          (t, idx) =>
            `${idx + 1}. [${t.timestampType}] ${new Date(t.timestamp).toUTCString()} — ${t.event} (${t.source}): ${t.finding}`
        )
      : ['No chronological timeline events recorded.'],
    state
  );

  addWrappedSection(
    doc,
    '11. Recommended Actions',
    deriveRecommendedActions(scanResult),
    state
  );

  addWrappedSection(
    doc,
    '12. Analyst Notes & Audit Summary',
    [
      `Analyst Notes: ${caseMeta.analystNotes?.trim() || 'No analyst notes recorded.'}`,
      ...(Array.isArray(caseMeta.auditLogs) && caseMeta.auditLogs.length > 0
        ? caseMeta.auditLogs.map((l) => `Audit [${l.actor_role}] ${new Date(l.created_at).toUTCString()}: ${l.action} — ${l.note || ''}`)
        : []),
    ],
    state
  );

  doc.save(`${scanResult.investigationId || 'MailSentinel-Report'}.pdf`);
}
