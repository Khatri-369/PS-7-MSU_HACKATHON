import assert from 'node:assert/strict';
import test from 'node:test';
import {
  calculateThreatScore,
  getRiskCategory,
} from '../src/services/threatScoringService.js';

test('legitimate email receives LOW risk (0-29) with 0 triggered threats', () => {
  const result = calculateThreatScore({
    headerForensics: {
      authentication: {
        spf: { status: 'PASS' },
        dkim: { status: 'PASS' },
        dmarc: { status: 'PASS' },
      },
      findings: [],
    },
    urlIntelligence: {
      results: [
        {
          url: 'https://docs.github.com/en',
          domain: 'docs.github.com',
          riskLevel: 'safe',
          threatIntel: { status: 'not-listed' },
          detectionReasons: [],
        },
      ],
    },
    attachmentFilenames: ['agenda.pdf'],
    aiAnalysis: {
      status: 'completed',
      result: {
        classification: 'SAFE',
        confidence: 95,
        risk_score: 5,
        summary: 'Routine meeting agenda.',
      },
    },
  });

  assert.equal(result.riskScore, 0);
  assert.equal(result.riskCategory, 'LOW');
  assert.equal(result.breakdown.reasons.length, 0);
});

test('suspicious email receives MEDIUM risk (30-59) with separated AI and technical reasons', () => {
  const result = calculateThreatScore({
    headerForensics: {
      authentication: {
        spf: { status: 'FAIL', rawStatus: 'softfail', sourceHeader: 'Authentication-Results' },
        dkim: { status: 'UNKNOWN' },
        dmarc: { status: 'NONE' },
      },
      findings: [
        {
          id: 'DOM-RISKY-TLD',
          title: 'Sender uses high-risk TLD (.xyz)',
          severity: 'medium',
          evidence: 'Sender domain: billing-portal.xyz',
        },
        {
          id: 'HDR-RETURNPATH-MISMATCH',
          title: 'Sender domain differs from Return-Path domain',
          severity: 'low',
          evidence: 'From domain: billing-portal.xyz | Return-Path domain: mailer.net',
        },
      ],
    },
    urlIntelligence: { results: [] },
    attachmentFilenames: [],
    aiAnalysis: {
      status: 'completed',
      result: {
        classification: 'SUSPICIOUS',
        confidence: 80,
        risk_score: 55,
        summary: 'Unusual payment reminder phrasing.',
      },
    },
  });

  assert.ok(result.riskScore >= 30 && result.riskScore <= 59);
  assert.equal(result.riskCategory, 'MEDIUM');
  assert.equal(result.breakdown.verifiedTechnicalReasons.length, 3);
  assert.equal(result.breakdown.aiSuspicionReasons.length, 1);
  assert.equal(result.breakdown.aiContributionScore, 8);
});

test('confirmed phishing URL via URLhaus receives high verified weight without double-counting', () => {
  const result = calculateThreatScore({
    headerForensics: {
      authentication: {
        spf: { status: 'UNKNOWN' },
        dkim: { status: 'NONE' },
        dmarc: { status: 'UNKNOWN' },
      },
      findings: [],
    },
    urlIntelligence: {
      results: [
        {
          url: 'http://198.51.100.42/payload.exe',
          domain: '198.51.100.42',
          riskLevel: 'critical',
          threatIntel: { status: 'malicious', threat: 'malware_download' },
          detectionReasons: ['Listed as malicious on URLhaus'],
        },
      ],
    },
    attachmentFilenames: [],
    aiAnalysis: { status: 'unavailable', result: null },
  });

  assert.equal(result.riskScore, 45);
  assert.equal(result.riskCategory, 'MEDIUM');
  assert.equal(result.breakdown.reasons.length, 1);
  assert.equal(result.breakdown.reasons[0].ruleId, 'URL_VERIFIED_MALICIOUS');
  assert.equal(result.breakdown.reasons[0].evidenceType, 'verified-malicious');
});

test('sender impersonation scores Reply-To mismatch and domain lookalike without double-counting display spoofing', () => {
  const result = calculateThreatScore({
    headerForensics: {
      authentication: {
        spf: { status: 'FAIL', rawStatus: 'fail', sourceHeader: 'Authentication-Results' },
        dkim: { status: 'NONE' },
        dmarc: { status: 'FAIL', rawStatus: 'fail', sourceHeader: 'Authentication-Results' },
      },
      findings: [
        {
          id: 'HDR-REPLYTO-MISMATCH',
          title: 'Cross-domain From and Reply-To mismatch',
          severity: 'high',
          evidence: 'From: alert@micr0soft-help.xyz | Reply-To: drop@evil.net',
        },
        {
          id: 'IMP-DOMAIN-MICROSOFT',
          title: 'Possible Microsoft domain impersonation',
          severity: 'high',
          evidence: 'Sender domain "micr0soft-help.xyz" resembles Microsoft',
        },
        {
          id: 'IMP-DISPLAY-MICROSOFT',
          title: 'Possible Microsoft display-name spoofing',
          severity: 'medium',
          evidence: 'Display name references Microsoft',
        },
      ],
    },
    urlIntelligence: { results: [] },
    attachmentFilenames: [],
    aiAnalysis: { status: 'unavailable', result: null },
  });

  // 15 (DMARC) + 12 (SPF) + 20 (Reply-To) + 25 (IMP-DOMAIN) = 72 (HIGH)
  assert.equal(result.riskScore, 72);
  assert.equal(result.riskCategory, 'HIGH');
  assert.equal(
    result.breakdown.reasons.some((r) => r.ruleId === 'DISPLAY_BRAND_SPOOFING'),
    false
  );
});

test('multiple threat indicators yield CRITICAL (80-100) deterministically', () => {
  const payload = {
    headerForensics: {
      authentication: {
        spf: { status: 'FAIL', rawStatus: 'fail', sourceHeader: 'Authentication-Results' },
        dkim: { status: 'FAIL', rawStatus: 'fail', sourceHeader: 'Authentication-Results' },
        dmarc: { status: 'FAIL', rawStatus: 'fail', sourceHeader: 'Authentication-Results' },
      },
      findings: [
        {
          id: 'HDR-REPLYTO-MISMATCH',
          title: 'Cross-domain From and Reply-To mismatch',
          severity: 'high',
          evidence: 'From: ceo@corp-financc.xyz | Reply-To: pay@drop.net',
        },
        {
          id: 'DOM-RISKY-TLD',
          title: 'Sender uses high-risk TLD (.xyz)',
          severity: 'medium',
          evidence: 'corp-financc.xyz',
        },
      ],
    },
    urlIntelligence: {
      results: [
        {
          url: 'https://evil-phish.xyz/login',
          domain: 'evil-phish.xyz',
          riskLevel: 'critical',
          threatIntel: { status: 'malicious', threat: 'phishing' },
          detectionReasons: ['Listed on URLhaus'],
        },
      ],
    },
    attachmentFilenames: ['invoice-update.exe'],
    aiAnalysis: {
      status: 'completed',
      result: {
        classification: 'PHISHING',
        confidence: 95,
        risk_score: 96,
        summary: 'BEC wire transfer lure with malicious payload.',
      },
    },
  };

  const first = calculateThreatScore(payload);
  const second = calculateThreatScore(payload);

  assert.deepEqual(first, second);
  assert.equal(first.riskScore, 100);
  assert.equal(first.riskCategory, 'CRITICAL');
  assert.equal(getRiskCategory(29), 'LOW');
  assert.equal(getRiskCategory(30), 'MEDIUM');
  assert.equal(getRiskCategory(60), 'HIGH');
  assert.equal(getRiskCategory(80), 'CRITICAL');
});
