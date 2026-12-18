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
  doc.setFontSize(9);
  doc.setTextColor(15, 23, 42);

  for (const line of lines) {
    const wrapped = doc.splitTextToSize(String(line), maxWidth);
    for (const part of wrapped) {
      ensureSpace(6);
      doc.text(part, margin, state.y);
      state.y += 4.6;
    }
    state.y += 1.2;
  }
  state.y += 3;
}

export function deriveRecommendedActions(scanResult) {
  const actions = [];
  const aiActions = scanResult?.aiAnalysis?.result?.recommended_actions || [];
  for (const a of aiActions) {
    actions.push(`[AI Recommendation] ${a}`);
  }

  const score = scanResult?.threatScore?.riskScore ?? 0;
  const auth = scanResult?.headerForensics?.authentication || {};
  const urlResults = scanResult?.urlIntelligence?.results || [];
  const attachments = scanResult?.attachmentFilenames || [];

  if (score >= 60) {
    actions.push(
      '[Technical] Quarantine message and block user interaction pending SOC review.'
    );
  }
  if (auth.spf?.status === 'FAIL' || auth.dmarc?.status === 'FAIL') {
    actions.push(
      '[Technical] Investigate sender IP/domain for spoofing due to reported SPF/DMARC failure.'
    );
  }
  if (urlResults.some((u) => u.threatIntel?.status === 'malicious')) {
    actions.push(
      '[Technical] Block URLhaus-listed malicious URLs at secure web gateway and email proxy.'
    );
  }
  if (attachments.length > 0) {
    actions.push(
      '[Technical] Detonate or hash-check attachments in an isolated sandbox before permitting delivery.'
    );
  }
  if (actions.length === 0) {
    actions.push(
      '[Technical] No automated threat escalations triggered. Retain record per institutional policy.'
    );
  }

  return actions;
}

export function exportForensicPdf(scanResult, caseMeta = {}) {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const state = { y: 18 };

  // Header Banner
  doc.setFillColor(11, 18, 36);
  doc.rect(0, 0, pageWidth, 30, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.setTextColor(255, 255, 255);
  doc.text('MailSentinel - Email Forensic Investigation Report', 14, 13);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(196, 181, 253);
  doc.text(
    `Investigation ID: ${scanResult.investigationId || 'N/A'}   |   Status: ${caseMeta.status || 'Open'}`,
    14,
    20
  );
  doc.text(
    `Scan Timestamp: ${scanResult.scannedAt ? new Date(scanResult.scannedAt).toUTCString() : 'N/A'}`,
    14,
    25.5
  );

  state.y = 38;

  const score = scanResult.threatScore?.riskScore ?? 'N/A';
  const category = scanResult.threatScore?.riskCategory ?? 'N/A';

  addWrappedSection(
    doc,
    'Executive Threat Assessment',
    [
      `Overall Threat Score: ${score}/100   |   Risk Classification: ${category}`,
      `Technical / Verified Score: +${scanResult.threatScore?.breakdown?.verifiedTechnicalScore ?? 0} pts   |   AI Contribution: +${scanResult.threatScore?.breakdown?.aiContributionScore ?? 0} pts`,
      `Summary: ${scanResult.threatScore?.analystExplanation || 'N/A'}`,
    ],
    state
  );

  const ext = scanResult.headerForensics?.extracted || {};
  addWrappedSection(
    doc,
    '1. Email Metadata',
    [
      `Subject: ${scanResult.subject || '(No Subject)'}`,
      `Sender (From): ${scanResult.sender || 'N/A'}`,
      `Recipient (To): ${scanResult.recipient || 'N/A'}`,
      `Reply-To: ${scanResult.replyTo || 'N/A'}`,
      `Email Date: ${scanResult.date ? new Date(scanResult.date).toUTCString() : 'N/A'}`,
      `Message-ID: ${scanResult.messageId || 'N/A'}`,
      `Source File: ${scanResult.fileName || 'N/A'} (${scanResult.fileSize ?? 0} bytes)`,
      `Sender Domain: ${ext.senderDomain || 'N/A'}   |   Return-Path: ${ext.returnPath || 'N/A'}`,
    ],
    state
  );

  const auth = scanResult.headerForensics?.authentication || {};
  addWrappedSection(
    doc,
    '2. Sender Authentication Results (Header-Reported)',
    [
      `SPF: ${auth.spf?.status || 'UNKNOWN'} (raw: ${auth.spf?.rawStatus || 'absent'}, source: ${auth.spf?.sourceHeader || 'none'})`,
      `DKIM: ${auth.dkim?.status || 'UNKNOWN'} (raw: ${auth.dkim?.rawStatus || 'absent'}, source: ${auth.dkim?.sourceHeader || 'none'})`,
      `DMARC: ${auth.dmarc?.status || 'UNKNOWN'} (raw: ${auth.dmarc?.rawStatus || 'absent'}, source: ${auth.dmarc?.sourceHeader || 'none'})`,
      `Verification Note: ${scanResult.headerForensics?.summary?.epistemicNote || 'Header claims are not cryptographically verified offline.'}`,
    ],
    state
  );

  const urlResults = scanResult.urlIntelligence?.results || [];
  addWrappedSection(
    doc,
    '3. URL Analysis Results',
    urlResults.length > 0
      ? urlResults.map(
          (u, idx) =>
            `${idx + 1}. ${u.url} | Domain: ${u.domain} (${u.protocol.toUpperCase()}) | Risk: ${u.riskLevel.toUpperCase()} | URLhaus: ${u.threatIntel?.status || 'unavailable'} | Reasons: ${(u.detectionReasons || []).join('; ')} | Evidence: ${(u.sourceOfEvidence || []).join(', ')}`
        )
      : ['No HTTP/HTTPS URLs were found in this email.'],
    state
  );

  const attachments = scanResult.attachmentFilenames || [];
  addWrappedSection(
    doc,
    '4. Attachment Information (Metadata Only)',
    attachments.length > 0
      ? attachments.map((name, idx) => `${idx + 1}. ${name} (not executed)`)
      : ['No attachments present in this email.'],
    state
  );

  const ai = scanResult.aiAnalysis;
  const aiLines =
    ai?.status === 'completed' && ai?.result
      ? [
          `Classification: ${ai.result.classification} | Confidence: ${ai.result.confidence}% | AI Risk Score: ${ai.result.risk_score}/100`,
          `AI Summary: ${ai.result.summary}`,
          `AI Findings: ${(ai.result.findings || []).join('; ') || 'None'}`,
          `AI Referenced Evidence: ${(ai.result.evidence || []).join('; ') || 'None'}`,
        ]
      : [
          `AI Analysis Status: Unavailable (${ai?.reason || 'AI API not configured'})`,
        ];
  addWrappedSection(
    doc,
    '5. AI Behavioral Threat Analysis (Separate from Verified Evidence)',
    aiLines,
    state
  );

  const reasons = scanResult.threatScore?.breakdown?.reasons || [];
  addWrappedSection(
    doc,
    '6. Evidence Supporting Every Finding',
    reasons.length > 0
      ? reasons.map(
          (r, idx) =>
            `${idx + 1}. [${r.ruleId}] (+${r.points} pts, ${r.evidenceType}) ${r.reason}`
        )
      : ['No threat scoring rules were triggered.'],
    state
  );

  addWrappedSection(
    doc,
    '7. Recommended Actions',
    deriveRecommendedActions(scanResult),
    state
  );

  addWrappedSection(
    doc,
    '8. Analyst Notes',
    [caseMeta.analystNotes?.trim() || 'No analyst notes recorded.'],
    state
  );

  doc.save(`${scanResult.investigationId || 'MailSentinel-Report'}.pdf`);
}
