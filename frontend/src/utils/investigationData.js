export function hasAuthToken() {
  return Boolean((localStorage.getItem('mailsentinel_auth_token') || '').trim());
}

/**
 * Computes real dashboard telemetry from local browser-session scans
 * (used strictly when the user is not signed in with a Supabase JWT).
 */
export function buildDashboardStatsFromSession(scans = []) {
  const rows = Array.isArray(scans) ? scans : [];
  const totalScanned = rows.length;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let phishingDetected = 0;

  for (const s of rows) {
    const cat = String(s.threatScore?.riskCategory || 'LOW').toUpperCase();
    const aiCls = String(s.aiAnalysis?.result?.classification || '').toUpperCase();

    if (cat === 'CRITICAL') criticalCount += 1;
    else if (cat === 'HIGH') highCount += 1;
    else if (cat === 'MEDIUM') mediumCount += 1;
    else lowCount += 1;

    if (aiCls === 'PHISHING' || cat === 'CRITICAL' || cat === 'HIGH') {
      phishingDetected += 1;
    }
  }

  const suspiciousEmails = mediumCount;
  const safeEmails = Math.max(0, totalScanned - phishingDetected - suspiciousEmails);
  const threatDetectionPct =
    totalScanned > 0
      ? Math.round(((phishingDetected + suspiciousEmails) / totalScanned) * 1000) / 10
      : 0;

  return {
    source: 'session',
    metrics: {
      totalScanned,
      phishingDetected,
      safeEmails,
      suspiciousEmails,
      threatDetectionPct,
    },
    distribution: [
      { label: 'Critical Risk (80–100)', count: criticalCount, color: '#ef4444' },
      { label: 'High Risk (60–79)', count: highCount, color: '#f97316' },
      { label: 'Medium Risk (30–59)', count: mediumCount, color: '#f59e0b' },
      { label: 'Low Risk (0–29)', count: lowCount, color: '#3b82f6' },
    ],
    recentInvestigations: rows.slice(0, 6).map((s) => ({
      id: s.investigationId,
      investigation_id: s.investigationId,
      subject: s.subject,
      sender: s.sender,
      risk_score: s.threatScore?.riskScore ?? 0,
      risk_category: s.threatScore?.riskCategory || 'LOW',
      ai_classification: s.aiAnalysis?.result?.classification || null,
      investigation_status: 'Session Only',
      scanned_at: s.scannedAt,
    })),
    recentActivity: rows.slice(0, 5).map((s) => {
      const cat = String(s.threatScore?.riskCategory || 'LOW').toUpperCase();
      return {
        id: s.investigationId,
        event: `${cat} scan recorded (${s.investigationId})`,
        detail: `${s.subject || '(No Subject)'} — Score ${s.threatScore?.riskScore ?? 0}/100`,
        timestamp: s.scannedAt,
        severity: cat === 'CRITICAL' || cat === 'HIGH' ? 'danger' : cat === 'MEDIUM' ? 'warning' : 'success',
      };
    }),
  };
}

/**
 * Extracts real deduplicated IOCs from local browser-session scans
 * (used strictly when the user is not signed in with a Supabase JWT).
 */
export function buildIocsFromSession(scans = [], search = '') {
  const iocMap = new Map();

  const record = ({ indicator, type, threatType, status, source, investigationId, timestamp }) => {
    if (!indicator) return;
    const key = `${type}:${String(indicator).toLowerCase()}`;
    const existing = iocMap.get(key);
    if (!existing) {
      iocMap.set(key, {
        id: key,
        indicator,
        type,
        threatType,
        status,
        source,
        occurrences: investigationId ? 1 : 0,
        investigationIds: investigationId ? [investigationId] : [],
        firstSeen: timestamp || null,
        lastSeen: timestamp || null,
      });
      return;
    }
    if (investigationId && !existing.investigationIds.includes(investigationId)) {
      existing.investigationIds.push(investigationId);
      existing.occurrences = existing.investigationIds.length;
    }
  };

  for (const s of scans || []) {
    const invId = s.investigationId;
    const ts = s.scannedAt;
    for (const u of s.urlIntelligence?.results || []) {
      const tiStatus = String(u.threatIntel?.status || 'unavailable').toLowerCase();
      const risk = String(u.riskLevel || 'safe').toLowerCase();
      const status =
        tiStatus === 'malicious'
          ? 'Malicious'
          : risk === 'critical' || risk === 'high'
            ? 'High Risk'
            : risk === 'medium'
              ? 'Suspicious'
              : tiStatus === 'not-listed'
                ? 'Not Listed'
                : 'Observed';

      record({
        indicator: u.url,
        type: 'URL',
        threatType: tiStatus === 'malicious' ? 'URLhaus Malicious URL' : u.detectionReasons?.[0] || 'Extracted URL',
        status,
        source: (u.sourceOfEvidence || []).join(', ') || 'url-analysis',
        investigationId: invId,
        timestamp: ts,
      });
      if (u.domain) {
        record({
          indicator: u.domain,
          type: 'Domain',
          threatType: tiStatus === 'malicious' ? 'Malicious URL Domain' : 'URL Host Domain',
          status,
          source: tiStatus === 'malicious' ? 'urlhaus-api' : 'url-structure-analysis',
          investigationId: invId,
          timestamp: ts,
        });
      }
    }

    const senderDomain = s.headerForensics?.extracted?.senderDomain;
    if (senderDomain) {
      const cat = String(s.threatScore?.riskCategory || 'LOW').toUpperCase();
      record({
        indicator: senderDomain,
        type: 'Sender Domain',
        threatType: 'Observed From Domain',
        status: cat === 'CRITICAL' || cat === 'HIGH' ? 'High Risk' : cat === 'MEDIUM' ? 'Suspicious' : 'Observed',
        source: 'email-headers',
        investigationId: invId,
        timestamp: ts,
      });
    }

    for (const hop of s.headerForensics?.extracted?.receivedChain || []) {
      if (!hop?.ip) continue;
      const ipCat = hop.ipClassification?.category || 'unknown';
      const version = hop.ipClassification?.version === 6 ? 'IPv6' : 'IPv4';
      record({
        indicator: hop.ip,
        type: version,
        threatType: `Observed Relay IP (${ipCat})`,
        status: ipCat === 'public' ? 'Observed' : `Non-Public (${ipCat})`,
        source: `received-header:${hop.trustStatus || 'unverified-boundary'}`,
        investigationId: invId,
        timestamp: hop.timestamp || ts,
      });
    }
  }

  let items = [...iocMap.values()];
  const q = String(search || '').trim().toLowerCase();
  if (q) {
    items = items.filter(
      (i) =>
        i.indicator.toLowerCase().includes(q) ||
        i.type.toLowerCase().includes(q) ||
        i.threatType.toLowerCase().includes(q) ||
        i.status.toLowerCase().includes(q)
    );
  }

  return {
    source: 'session',
    total: items.length,
    items,
  };
}

/**
 * Normalizes a persisted Supabase investigation detail payload into the same
 * structure returned by POST /api/emails/scan so ThreatAnalysisPage & ReportsPage
 * can render both seamlessly.
 */
export function normalizeDbInvestigation(detail) {
  if (!detail?.scan) return null;
  const { scan, headers, urls = [], findings = [], analystNote, reportPayload = null } = detail;

  const verifiedScore = findings
    .filter((f) => f.evidence_type === 'verified-malicious')
    .reduce((sum, f) => sum + (f.points || 0), 0);
  const heuristicScore = findings
    .filter((f) => f.evidence_type === 'heuristic-indicator' || f.evidence_type === 'technical-indicator')
    .reduce((sum, f) => sum + (f.points || 0), 0);
  const aiScore = findings
    .filter((f) => f.evidence_type === 'ai-suspicion')
    .reduce((sum, f) => sum + (f.points || 0), 0);

  const normalizedUrls = urls.map((u) => ({
    url: u.url,
    domain: u.domain,
    protocol: u.protocol || 'unknown',
    riskLevel: u.risk_level || 'safe',
    threatIntel: u.threat_intel_details || { status: u.threat_intel_status || 'unavailable' },
    detectionReasons: Array.isArray(u.detection_reasons) ? u.detection_reasons : [],
    sourceOfEvidence: Array.isArray(u.source_of_evidence) ? u.source_of_evidence : [],
  }));

  const normalizedReasons = findings.map((f) => ({
    ruleId: f.rule_id,
    category: f.category,
    points: f.points || 0,
    evidenceType: f.evidence_type,
    reason: f.explanation || f.evidence || f.title,
  }));

  const custody =
    scan.chain_of_custody && Object.keys(scan.chain_of_custody).length > 0
      ? scan.chain_of_custody
      : {
          investigationId: scan.investigation_id,
          hashAlgorithm: scan.hash_algorithm || 'SHA-256',
          originalFileHash: scan.sha256_hash || null,
          fileName: scan.file_name,
          fileSize: scan.file_size,
          uploadTimestamp: scan.upload_timestamp,
          scanTimestamp: scan.scanned_at,
          parserVersion: scan.parser_version,
          aiModel: scan.ai_model,
          urlIntelTimestamp: scan.url_intel_timestamp,
          analysisStatus: scan.analysis_status,
          rawFileRetained: false,
        };

  return {
    source: 'supabase',
    isDemo: false,
    investigationId: scan.investigation_id,
    scannedAt: scan.scanned_at,
    fileName: scan.file_name,
    fileSize: scan.file_size,
    sender: scan.sender || '',
    recipient: scan.recipient || '',
    replyTo: scan.reply_to || '',
    subject: scan.subject || '(No Subject)',
    date: scan.email_date || null,
    messageId: scan.message_id || '',
    body: scan.body_preview || '',
    attachmentFilenames: Array.isArray(scan.attachment_filenames) ? scan.attachment_filenames : [],
    investigationStatus: analystNote?.investigation_status || scan.investigation_status || 'Open',
    analystNotes: analystNote?.note_text || '',
    reportedToOfficer: Boolean(scan.reported_to_officer),
    reportedAt: scan.reported_at || null,
    reportedNote: scan.reported_note || '',
    escalatedToAuthority: Boolean(scan.escalated_to_authority),
    escalatedAt: scan.escalated_at || null,
    escalationReason: scan.escalation_reason || '',
    departmentDecision: scan.department_decision || '',
    departmentDecisionNote: scan.department_decision_note || '',
    departmentDecidedAt: scan.department_decided_at || null,
    auditLogs: Array.isArray(detail.auditLogs) ? detail.auditLogs : [],
    headerForensics: {
      extracted: {
        fromAddress: headers?.from_address || null,
        replyToAddress: headers?.reply_to_address || null,
        returnPath: headers?.return_path || null,
        senderDomain: headers?.sender_domain || null,
        messageIdDomain: headers?.message_id_domain || null,
        receivedChain: Array.isArray(headers?.received_chain) ? headers.received_chain : [],
        routeConfidence: 'probable',
      },
      authentication: {
        spf: { status: headers?.spf_status || 'UNKNOWN', sourceHeader: 'stored-record', verified: false },
        dkim: { status: headers?.dkim_status || 'UNKNOWN', sourceHeader: 'stored-record', verified: false },
        dmarc: { status: headers?.dmarc_status || 'UNKNOWN', sourceHeader: 'stored-record', verified: false },
      },
      findings: findings.map((f) => ({
        id: f.rule_id,
        title: f.title || f.rule_id,
        category: f.category,
        severity: f.severity || 'info',
        classification: f.evidence_type,
        evidence: f.evidence || '',
        explanation: f.explanation || '',
        source: 'stored-investigation',
      })),
    },
    urlIntelligence: {
      summary: {
        totalUrls: normalizedUrls.length,
        critical: normalizedUrls.filter((u) => u.riskLevel === 'critical').length,
        high: normalizedUrls.filter((u) => u.riskLevel === 'high').length,
        medium: normalizedUrls.filter((u) => u.riskLevel === 'medium').length,
        low: normalizedUrls.filter((u) => u.riskLevel === 'low').length,
        safe: normalizedUrls.filter((u) => u.riskLevel === 'safe').length,
      },
      results: normalizedUrls,
    },
    aiAnalysis: scan.ai_classification
      ? {
          status: 'completed',
          model: scan.ai_model || null,
          result: {
            classification: scan.ai_classification,
            confidence: scan.ai_confidence ?? 0,
            summary: scan.ai_summary || '',
          },
        }
      : { status: 'unavailable', reason: 'No AI analysis stored for this investigation.', result: null },
    threatScore: {
      riskScore: scan.risk_score ?? 0,
      riskCategory: scan.risk_category || 'LOW',
      isCalibratedProbability: false,
      breakdown: {
        verifiedScore,
        heuristicScore,
        verifiedTechnicalScore: verifiedScore + heuristicScore,
        aiContributionScore: aiScore,
        aiScore,
        finalScore: scan.risk_score ?? 0,
        reasons: normalizedReasons,
      },
      analystExplanation: `Persisted score ${scan.risk_score ?? 0}/100 (${scan.risk_category || 'LOW'}) loaded from Supabase PostgreSQL.`,
    },
    chainOfCustody: custody,
    ipIntelligence: reportPayload?.ipIntelligence || null,
    domainIntelligence: reportPayload?.domainIntelligence || null,
    timeline: Array.isArray(reportPayload?.timeline) ? reportPayload.timeline : [],
  };
}
