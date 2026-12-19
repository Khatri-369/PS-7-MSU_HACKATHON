const HIGH_RISK_ATTACHMENT_EXT = /\.(exe|scr|bat|cmd|ps1|vbs|js|jar|msi|apk|iso|img|hta)$/i;
const MEDIUM_RISK_ATTACHMENT_EXT = /\.(docm|xlsm|pptm|zip|rar|7z|html|htm)$/i;

export function getRiskCategory(score) {
  if (score >= 80) return 'CRITICAL';
  if (score >= 60) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

/**
 * Deterministic, explainable Email Threat Scoring Engine.
 * Avoids double-counting, prioritizes verified malicious evidence,
 * and separates AI suspicions from technical findings.
 */
export function calculateThreatScore(scanData = {}) {
  const firedRules = new Set();
  const reasons = [];

  const addReason = ({ ruleId, category, points, evidenceType, reason }) => {
    if (points <= 0 || firedRules.has(ruleId)) return;
    firedRules.add(ruleId);
    reasons.push({
      ruleId,
      category,
      points,
      evidenceType, // 'verified-malicious' | 'technical-indicator' | 'ai-suspicion'
      reason,
    });
  };

  // 1. Authentication Findings (capped at 30 pts total; UNKNOWN/NONE never penalized)
  const auth = scanData.headerForensics?.authentication || {};
  let authPoints = 0;
  const authChecks = [
    { key: 'dmarc', label: 'DMARC', pts: 15 },
    { key: 'spf', label: 'SPF', pts: 12 },
    { key: 'dkim', label: 'DKIM', pts: 12 },
  ];

  for (const { key, label, pts } of authChecks) {
    if (auth[key]?.status === 'FAIL') {
      const remaining = 30 - authPoints;
      const awarded = Math.min(pts, remaining);
      if (awarded > 0) {
        authPoints += awarded;
        addReason({
          ruleId: `AUTH_${label}_FAIL`,
          category: 'authentication',
          points: awarded,
          evidenceType: 'technical-indicator',
          reason: `${label} authentication reported FAIL (${auth[key].rawStatus}) in ${auth[key].sourceHeader}.`,
        });
      }
    }
  }

  // 2. Sender Identity Mismatches (deduplicated by finding ID)
  const headerFindings = scanData.headerForensics?.findings || [];
  const hasReplyToMismatch = headerFindings.some(
    (f) => f.id === 'HDR-REPLYTO-MISMATCH'
  );
  if (hasReplyToMismatch) {
    const f = headerFindings.find((x) => x.id === 'HDR-REPLYTO-MISMATCH');
    addReason({
      ruleId: 'SENDER_REPLYTO_MISMATCH',
      category: 'sender-identity',
      points: f.severity === 'high' ? 20 : 10,
      evidenceType: 'technical-indicator',
      reason: `${f.title}: ${f.evidence}`,
    });
  }

  const hasReturnPathMismatch = headerFindings.some(
    (f) => f.id === 'HDR-RETURNPATH-MISMATCH'
  );
  if (hasReturnPathMismatch) {
    addReason({
      ruleId: 'SENDER_RETURNPATH_MISMATCH',
      category: 'sender-identity',
      points: 8,
      evidenceType: 'technical-indicator',
      reason: 'Sender domain differs from Return-Path domain.',
    });
  }

  // 3. Domain Reputation & Impersonation (avoid double-counting domain + display for same brand)
  const impDomainFinding = headerFindings.find((f) =>
    f.id?.startsWith('IMP-DOMAIN-')
  );
  const impDisplayFinding = headerFindings.find((f) =>
    f.id?.startsWith('IMP-DISPLAY-')
  );

  if (impDomainFinding) {
    addReason({
      ruleId: 'DOMAIN_BRAND_IMPERSONATION',
      category: 'domain-reputation',
      points: 25,
      evidenceType: 'technical-indicator',
      reason: `${impDomainFinding.title}: ${impDomainFinding.evidence}`,
    });
  } else if (impDisplayFinding) {
    addReason({
      ruleId: 'DISPLAY_BRAND_SPOOFING',
      category: 'domain-reputation',
      points: 18,
      evidenceType: 'technical-indicator',
      reason: `${impDisplayFinding.title}: ${impDisplayFinding.evidence}`,
    });
  }

  if (headerFindings.some((f) => f.id === 'DOM-PUNYCODE')) {
    addReason({
      ruleId: 'DOMAIN_PUNYCODE',
      category: 'domain-reputation',
      points: 20,
      evidenceType: 'technical-indicator',
      reason: 'Sender uses Punycode (IDN) domain, a common homograph attack indicator.',
    });
  }

  if (headerFindings.some((f) => f.id === 'DOM-RISKY-TLD')) {
    addReason({
      ruleId: 'DOMAIN_RISKY_TLD',
      category: 'domain-reputation',
      points: 12,
      evidenceType: 'technical-indicator',
      reason: 'Sender domain uses a high-risk TLD frequently associated with phishing.',
    });
  }

  if (headerFindings.some((f) => f.id === 'RCV-TIMESTAMP-INVERSION')) {
    addReason({
      ruleId: 'RELAY_TIMESTAMP_INVERSION',
      category: 'header-relay',
      points: 10,
      evidenceType: 'technical-indicator',
      reason: 'Received header chain exhibits out-of-order timestamps.',
    });
  }

  // 4. URL Intelligence Results (prioritize verified URLhaus hits; avoid double-counting same URL)
  const urlResults = scanData.urlIntelligence?.results || [];
  const verifiedMaliciousUrls = urlResults.filter(
    (u) => u.threatIntel?.status === 'malicious'
  );

  if (verifiedMaliciousUrls.length > 0) {
    const primary = verifiedMaliciousUrls[0];
    const extraCount = verifiedMaliciousUrls.length - 1;
    const pts = Math.min(55, 45 + extraCount * 10);
    addReason({
      ruleId: 'URL_VERIFIED_MALICIOUS',
      category: 'url-intelligence',
      points: pts,
      evidenceType: 'verified-malicious',
      reason: `Verified malicious URL on URLhaus (${primary.url}${extraCount > 0 ? ` + ${extraCount} more` : ''}).`,
    });
  } else {
    // Score highest structural URL risk once (with small cap for multiple risky URLs)
    const highOrCriticalUrls = urlResults.filter(
      (u) => u.riskLevel === 'critical' || u.riskLevel === 'high'
    );
    const mediumUrls = urlResults.filter((u) => u.riskLevel === 'medium');

    if (highOrCriticalUrls.length > 0) {
      const top = highOrCriticalUrls[0];
      addReason({
        ruleId: 'URL_HIGH_RISK_STRUCTURE',
        category: 'url-intelligence',
        points: top.riskLevel === 'critical' ? 30 : 22,
        evidenceType: 'technical-indicator',
        reason: `High-risk URL structure detected (${top.domain}): ${top.detectionReasons?.[0] || 'suspicious pattern'}.`,
      });
    } else if (mediumUrls.length > 0) {
      const top = mediumUrls[0];
      addReason({
        ruleId: 'URL_MEDIUM_RISK_STRUCTURE',
        category: 'url-intelligence',
        points: 12,
        evidenceType: 'technical-indicator',
        reason: `Suspicious URL structure (${top.domain}): ${top.detectionReasons?.[0] || 'review recommended'}.`,
      });
    }
  }

  // 5. Attachment Metadata (no execution; filename extension risk only)
  const attachments = scanData.attachmentFilenames || [];
  const highRiskAttachments = attachments.filter((name) =>
    HIGH_RISK_ATTACHMENT_EXT.test(name)
  );
  const mediumRiskAttachments = attachments.filter((name) =>
    MEDIUM_RISK_ATTACHMENT_EXT.test(name)
  );

  if (highRiskAttachments.length > 0) {
    addReason({
      ruleId: 'ATTACHMENT_HIGH_RISK_EXT',
      category: 'attachments',
      points: 30,
      evidenceType: 'heuristic-indicator',
      reason: `High-risk executable/script attachment filename extension detected (not scanned/executed): ${highRiskAttachments.join(', ')}.`,
    });
  } else if (mediumRiskAttachments.length > 0) {
    addReason({
      ruleId: 'ATTACHMENT_MEDIUM_RISK_EXT',
      category: 'attachments',
      points: 15,
      evidenceType: 'heuristic-indicator',
      reason: `Potentially risky archive/macro/HTML attachment filename extension detected (not scanned/executed): ${mediumRiskAttachments.join(', ')}.`,
    });
  }

  // 6. AI Analysis Findings (strictly separated & bounded so AI alone cannot dominate)
  const ai = scanData.aiAnalysis;
  if (ai?.status === 'completed' && ai?.result) {
    const cls = ai.result.classification;
    const confFactor = Math.max(0.4, Math.min(1, (ai.result.confidence || 75) / 100));

    if (cls === 'PHISHING') {
      const aiPts = Math.round(20 * confFactor);
      addReason({
        ruleId: 'AI_PHISHING_SUSPICION',
        category: 'ai-analysis',
        points: aiPts,
        evidenceType: 'ai-suspicion',
        reason: `AI behavioral analysis classified email as PHISHING (${ai.result.confidence}% confidence): ${ai.result.summary}`,
      });
    } else if (cls === 'SUSPICIOUS') {
      const aiPts = Math.round(10 * confFactor);
      addReason({
        ruleId: 'AI_SUSPICIOUS_BEHAVIOR',
        category: 'ai-analysis',
        points: aiPts,
        evidenceType: 'ai-suspicion',
        reason: `AI behavioral analysis classified email as SUSPICIOUS (${ai.result.confidence}% confidence): ${ai.result.summary}`,
      });
    }
  }

  const verifiedTechnicalReasons = reasons.filter(
    (r) => r.evidenceType !== 'ai-suspicion'
  );
  const verifiedMaliciousReasons = reasons.filter(
    (r) => r.evidenceType === 'verified-malicious'
  );
  const heuristicReasons = reasons.filter(
    (r) =>
      r.evidenceType === 'heuristic-indicator' ||
      r.evidenceType === 'technical-indicator'
  );
  const aiSuspicionReasons = reasons.filter(
    (r) => r.evidenceType === 'ai-suspicion'
  );

  const rawVerifiedScore = verifiedMaliciousReasons.reduce(
    (sum, r) => sum + r.points,
    0
  );
  const rawHeuristicScore = heuristicReasons.reduce(
    (sum, r) => sum + r.points,
    0
  );
  const rawTechnicalScore = verifiedTechnicalReasons.reduce(
    (sum, r) => sum + r.points,
    0
  );
  const rawAiScore = aiSuspicionReasons.reduce((sum, r) => sum + r.points, 0);

  const riskScore = Math.max(0, Math.min(100, rawTechnicalScore + rawAiScore));
  const riskCategory = getRiskCategory(riskScore);

  const analystExplanation =
    reasons.length === 0
      ? 'No technical threat indicators or AI behavioral suspicions were triggered. Assigned LOW risk.'
      : `Assigned ${riskCategory} (${riskScore}/100) from ${verifiedMaliciousReasons.length} verified malicious signal(s) (${rawVerifiedScore} pts), ${heuristicReasons.length} heuristic/MTA indicator(s) (${rawHeuristicScore} pts), and ${aiSuspicionReasons.length} AI behavioral signal(s) (${rawAiScore} pts). Score is deterministic, not a calibrated probability.`;

  return {
    riskScore,
    riskCategory,
    isCalibratedProbability: false,
    breakdown: {
      verifiedScore: Math.min(100, rawVerifiedScore),
      heuristicScore: Math.min(100, rawHeuristicScore),
      verifiedTechnicalScore: Math.min(100, rawTechnicalScore),
      aiContributionScore: rawAiScore,
      aiScore: rawAiScore,
      finalScore: riskScore,
      reasons,
      verifiedTechnicalReasons,
      verifiedMaliciousReasons,
      heuristicReasons,
      aiSuspicionReasons,
    },
    analystExplanation,
  };
}
