import crypto from 'node:crypto';
import { getSupabaseClient } from '../config/supabase.js';
import { isSupabaseConfigured } from '../config/env.js';
import { classifyIpAddress } from './headerForensicsService.js';
import { maskEmailAddress } from './workflowService.js';
import { AppError } from '../middleware/errorHandler.js';

const FREE_MAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'yahoo.com',
  'yahoo.in',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'icloud.com',
  'proton.me',
  'protonmail.com',
  'aol.com',
  'zoho.com',
]);

const SUBJECT_STOPWORDS = new Set([
  'your',
  'with',
  'from',
  'that',
  'this',
  'have',
  'been',
  'will',
  'please',
  'about',
  'into',
  'over',
  'under',
  'update',
  'notice',
  'email',
  'message',
  'notification',
  'important',
  'urgent',
  'action',
  'required',
]);

export const CORRELATION_DISCLAIMER =
  'Campaign correlation identifies shared technical IOCs or textual patterns across investigations. It does NOT confirm that two emails were sent by the same attacker or threat actor.';

export const CORRELATION_WEIGHTS = {
  maliciousUrl: { perMatch: 45, max: 60, label: 'Shared verified/high-risk malicious URL' },
  exactUrl: { perMatch: 30, max: 45, label: 'Shared exact URL' },
  publicIp: { perMatch: 28, max: 40, label: 'Shared public SMTP relay IP' },
  urlDomain: { perMatch: 18, max: 30, label: 'Shared URL domain' },
  senderDomain: { perMatch: 16, max: 16, label: 'Shared non-free sender domain' },
  brandIndicator: { perMatch: 15, max: 25, label: 'Shared brand impersonation indicator' },
  subjectSimilarity: { max: 12, minJaccard: 0.4, label: 'Subject token similarity' },
};

function normalizeUrl(raw) {
  const clean = String(raw || '').trim();
  if (!clean) return null;
  try {
    const parsed = new URL(clean);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    parsed.hash = '';
    return parsed.toString().toLowerCase().replace(/\/$/, '');
  } catch {
    return null;
  }
}

function normalizeDomain(raw) {
  const clean = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
  if (!clean || !clean.includes('.')) return null;
  return clean;
}

function tokenizeSubject(subject) {
  const cleaned = String(subject || '')
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ');
  const tokens = cleaned
    .split(/\s+/)
    .filter((t) => t.length >= 4 && !SUBJECT_STOPWORDS.has(t));
  return new Set(tokens);
}

function jaccardSimilarity(setA, setB) {
  if (!setA.size || !setB.size) return 0;
  let intersection = 0;
  for (const token of setA) {
    if (setB.has(token)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function intersectSets(a, b) {
  const shared = [];
  for (const val of a) {
    if (b.has(val)) shared.push(val);
  }
  return shared.sort();
}

function extractIndicators(record) {
  const maliciousUrls = new Set();
  const exactUrls = new Set();
  const urlDomains = new Set();
  const publicIps = new Set();
  const brandIndicators = new Set();

  for (const u of record.urls || []) {
    const normUrl = normalizeUrl(u.url);
    if (!normUrl) continue;
    exactUrls.add(normUrl);
    const domain = normalizeDomain(u.domain);
    if (domain) urlDomains.add(domain);

    const risk = String(u.risk_level || u.riskLevel || '').toLowerCase();
    const intelStatus = String(
      u.threat_intel_status || u.threatIntel?.status || ''
    ).toLowerCase();
    if (intelStatus === 'malicious' || risk === 'critical' || risk === 'high') {
      maliciousUrls.add(normUrl);
    }
  }

  const rawSenderDomain = normalizeDomain(record.senderDomain);
  const senderDomain =
    rawSenderDomain && !FREE_MAIL_DOMAINS.has(rawSenderDomain) ? rawSenderDomain : null;

  for (const hop of record.receivedChain || []) {
    const candidates = Array.isArray(hop?.ips) && hop.ips.length > 0
      ? hop.ips
      : hop?.ip
        ? [hop.ip]
        : [];
    for (const candidate of candidates) {
      const cls = classifyIpAddress(candidate);
      if (cls.eligibleForGeolocation && cls.ip) {
        publicIps.add(cls.ip);
      }
    }
  }

  for (const f of record.findings || []) {
    const ruleId = String(f.rule_id || f.ruleId || '').toUpperCase();
    const title = String(f.title || '').toLowerCase();
    if (ruleId.includes('BRAND') || ruleId.includes('IMPERSONAT') || title.includes('brand impersonat')) {
      const label = (f.evidence || f.title || '').toLowerCase().slice(0, 60).trim();
      if (label) brandIndicators.add(label);
    }
  }

  return {
    investigationId: record.investigationId,
    subject: record.subject || '(No Subject)',
    sender: record.sender || '',
    riskScore: Number(record.riskScore ?? 0),
    riskCategory: record.riskCategory || 'LOW',
    status: record.status || 'Open',
    scannedAt: record.scannedAt || null,
    maliciousUrls,
    exactUrls,
    urlDomains,
    senderDomain,
    publicIps,
    brandIndicators,
    subjectTokens: tokenizeSubject(record.subject),
  };
}

function comparePair(a, b) {
  const sharedIndicators = [];
  let totalPoints = 0;

  // 1. Exact shared malicious / URLhaus URLs (HIGHEST WEIGHT)
  const sharedMaliciousUrls = intersectSets(a.maliciousUrls, b.maliciousUrls);
  if (sharedMaliciousUrls.length > 0) {
    const pts = Math.min(
      CORRELATION_WEIGHTS.maliciousUrl.max,
      sharedMaliciousUrls.length * CORRELATION_WEIGHTS.maliciousUrl.perMatch
    );
    totalPoints += pts;
    sharedIndicators.push({
      type: 'malicious_url',
      label: CORRELATION_WEIGHTS.maliciousUrl.label,
      weight: pts,
      severity: 'high',
      values: sharedMaliciousUrls,
    });
  }

  // 2. Other exact shared URLs (avoid double-counting malicious URLs already counted)
  const nonMaliciousA = new Set([...a.exactUrls].filter((u) => !a.maliciousUrls.has(u)));
  const nonMaliciousB = new Set([...b.exactUrls].filter((u) => !b.maliciousUrls.has(u)));
  const sharedOtherUrls = intersectSets(nonMaliciousA, nonMaliciousB);
  if (sharedOtherUrls.length > 0) {
    const pts = Math.min(
      CORRELATION_WEIGHTS.exactUrl.max,
      sharedOtherUrls.length * CORRELATION_WEIGHTS.exactUrl.perMatch
    );
    totalPoints += pts;
    sharedIndicators.push({
      type: 'exact_url',
      label: CORRELATION_WEIGHTS.exactUrl.label,
      weight: pts,
      severity: 'medium',
      values: sharedOtherUrls,
    });
  }

  // 3. Shared public SMTP relay IPs (private/reserved/loopback NEVER included)
  const sharedPublicIps = intersectSets(a.publicIps, b.publicIps);
  if (sharedPublicIps.length > 0) {
    const pts = Math.min(
      CORRELATION_WEIGHTS.publicIp.max,
      sharedPublicIps.length * CORRELATION_WEIGHTS.publicIp.perMatch
    );
    totalPoints += pts;
    sharedIndicators.push({
      type: 'public_ip',
      label: CORRELATION_WEIGHTS.publicIp.label,
      weight: pts,
      severity: 'high',
      values: sharedPublicIps,
    });
  }

  // 4. Shared URL domains
  const sharedUrlDomains = intersectSets(a.urlDomains, b.urlDomains);
  if (sharedUrlDomains.length > 0) {
    const pts = Math.min(
      CORRELATION_WEIGHTS.urlDomain.max,
      sharedUrlDomains.length * CORRELATION_WEIGHTS.urlDomain.perMatch
    );
    totalPoints += pts;
    sharedIndicators.push({
      type: 'url_domain',
      label: CORRELATION_WEIGHTS.urlDomain.label,
      weight: pts,
      severity: 'medium',
      values: sharedUrlDomains,
    });
  }

  // 5. Shared non-free sender domain
  if (a.senderDomain && b.senderDomain && a.senderDomain === b.senderDomain) {
    const pts = CORRELATION_WEIGHTS.senderDomain.max;
    totalPoints += pts;
    sharedIndicators.push({
      type: 'sender_domain',
      label: CORRELATION_WEIGHTS.senderDomain.label,
      weight: pts,
      severity: 'medium',
      values: [a.senderDomain],
    });
  }

  // 6. Shared brand impersonation indicators
  const sharedBrands = intersectSets(a.brandIndicators, b.brandIndicators);
  if (sharedBrands.length > 0) {
    const pts = Math.min(
      CORRELATION_WEIGHTS.brandIndicator.max,
      sharedBrands.length * CORRELATION_WEIGHTS.brandIndicator.perMatch
    );
    totalPoints += pts;
    sharedIndicators.push({
      type: 'brand_impersonation',
      label: CORRELATION_WEIGHTS.brandIndicator.label,
      weight: pts,
      severity: 'medium',
      values: sharedBrands,
    });
  }

  // 7. Subject token similarity (explicitly lower weight than IOC matches)
  const sim = jaccardSimilarity(a.subjectTokens, b.subjectTokens);
  if (sim >= CORRELATION_WEIGHTS.subjectSimilarity.minJaccard) {
    const pts = Math.max(4, Math.round(sim * CORRELATION_WEIGHTS.subjectSimilarity.max));
    totalPoints += pts;
    const sharedTokens = intersectSets(a.subjectTokens, b.subjectTokens);
    sharedIndicators.push({
      type: 'subject_similarity',
      label: `${CORRELATION_WEIGHTS.subjectSimilarity.label} (${Math.round(sim * 100)}%)`,
      weight: pts,
      severity: 'low',
      values: sharedTokens,
    });
  }

  const score = Math.min(100, totalPoints);
  return { score, sharedIndicators };
}

function getClusterStrength(peakScore) {
  if (peakScore >= 60) return 'strong';
  if (peakScore >= 35) return 'moderate';
  return 'weak';
}

/**
 * Pure, deterministic campaign correlation engine.
 * Groups investigations sharing technical IOCs or textual patterns into explainable clusters.
 */
export function correlateInvestigations(records = [], options = {}) {
  const minScore = options.minScore ?? 20;
  const extracted = (records || []).map(extractIndicators).filter((r) => r.investigationId);

  const edges = [];
  const adjacency = new Map();
  for (const item of extracted) {
    adjacency.set(item.investigationId, []);
  }

  for (let i = 0; i < extracted.length; i += 1) {
    for (let j = i + 1; j < extracted.length; j += 1) {
      const a = extracted[i];
      const b = extracted[j];
      const { score, sharedIndicators } = comparePair(a, b);
      if (score >= minScore && sharedIndicators.length > 0) {
        const edge = {
          sourceId: a.investigationId,
          targetId: b.investigationId,
          score,
          sharedIndicators,
          explanation: sharedIndicators
            .map((ind) => `${ind.label} (+${ind.weight} pts: ${ind.values.slice(0, 3).join(', ')})`)
            .join('; '),
        };
        edges.push(edge);
        adjacency.get(a.investigationId).push(b.investigationId);
        adjacency.get(b.investigationId).push(a.investigationId);
      }
    }
  }

  const byId = new Map(extracted.map((e) => [e.investigationId, e]));
  const visited = new Set();
  const campaigns = [];

  for (const item of extracted) {
    if (visited.has(item.investigationId)) continue;
    const neighbors = adjacency.get(item.investigationId) || [];
    if (neighbors.length === 0) continue;

    // BFS connected component
    const componentIds = [];
    const queue = [item.investigationId];
    visited.add(item.investigationId);
    while (queue.length > 0) {
      const current = queue.shift();
      componentIds.push(current);
      for (const next of adjacency.get(current) || []) {
        if (!visited.has(next)) {
          visited.add(next);
          queue.push(next);
        }
      }
    }

    componentIds.sort();
    const memberSet = new Set(componentIds);
    const clusterEdges = edges.filter(
      (e) => memberSet.has(e.sourceId) && memberSet.has(e.targetId)
    );
    const peakScore = Math.max(...clusterEdges.map((e) => e.score));
    const avgScore = Math.round(
      clusterEdges.reduce((sum, e) => sum + e.score, 0) / clusterEdges.length
    );

    const indicatorMap = new Map();
    for (const edge of clusterEdges) {
      for (const ind of edge.sharedIndicators) {
        const existing = indicatorMap.get(ind.type) || {
          type: ind.type,
          label: ind.label.replace(/\s*\(\d+%\)$/, ''),
          severity: ind.severity,
          values: new Set(),
        };
        for (const v of ind.values) existing.values.add(v);
        indicatorMap.set(ind.type, existing);
      }
    }

    const sharedIndicatorsSummary = [...indicatorMap.values()].map((i) => ({
      type: i.type,
      label: i.label,
      severity: i.severity,
      values: [...i.values].sort(),
    }));

    const members = componentIds
      .map((id) => byId.get(id))
      .map((m) => ({
        investigationId: m.investigationId,
        subject: m.subject,
        sender: m.sender,
        riskScore: m.riskScore,
        riskCategory: m.riskCategory,
        status: m.status,
        scannedAt: m.scannedAt,
      }))
      .sort((a, b) => Date.parse(a.scannedAt || 0) - Date.parse(b.scannedAt || 0));

    const campaignHash = crypto
      .createHash('sha256')
      .update(componentIds.join('|'))
      .digest('hex')
      .slice(0, 8)
      .toUpperCase();

    const primaryIndicator =
      sharedIndicatorsSummary.find((i) => i.type === 'malicious_url') ||
      sharedIndicatorsSummary.find((i) => i.type === 'public_ip') ||
      sharedIndicatorsSummary.find((i) => i.type === 'url_domain') ||
      sharedIndicatorsSummary.find((i) => i.type === 'sender_domain') ||
      sharedIndicatorsSummary[0];

    campaigns.push({
      campaignId: `CMP-${campaignHash}`,
      title: primaryIndicator
        ? `Shared ${primaryIndicator.label.replace(/^Shared\s+/i, '')}: ${primaryIndicator.values[0]}`
        : `Correlated Investigation Cluster (${members.length} cases)`,
      strength: getClusterStrength(peakScore),
      peakScore,
      averageScore: avgScore,
      memberCount: members.length,
      members,
      edges: clusterEdges,
      sharedIndicatorsSummary,
      timeline: members.map((m) => ({
        investigationId: m.investigationId,
        subject: m.subject,
        riskCategory: m.riskCategory,
        riskScore: m.riskScore,
        timestamp: m.scannedAt,
      })),
      disclaimer: CORRELATION_DISCLAIMER,
    });
  }

  campaigns.sort((a, b) => b.peakScore - a.peakScore || b.memberCount - a.memberCount);

  return {
    totalInvestigationsAnalyzed: extracted.length,
    totalCampaigns: campaigns.length,
    correlatedInvestigations: campaigns.reduce((sum, c) => sum + c.memberCount, 0),
    uncorrelatedInvestigations:
      extracted.length - campaigns.reduce((sum, c) => sum + c.memberCount, 0),
    weights: CORRELATION_WEIGHTS,
    minScoreThreshold: minScore,
    disclaimer: CORRELATION_DISCLAIMER,
    campaigns,
  };
}

function hydrateScans(scans = [], headers = [], urls = [], findings = [], { maskPii = false } = {}) {
  const headerByScan = new Map();
  for (const h of headers) headerByScan.set(h.scan_id, h);

  const urlsByScan = new Map();
  for (const u of urls) {
    const arr = urlsByScan.get(u.scan_id) || [];
    arr.push(u);
    urlsByScan.set(u.scan_id, arr);
  }

  const findingsByScan = new Map();
  for (const f of findings) {
    const arr = findingsByScan.get(f.scan_id) || [];
    arr.push(f);
    findingsByScan.set(f.scan_id, arr);
  }

  return scans.map((s) => {
    const hdr = headerByScan.get(s.id) || {};
    return {
      investigationId: s.investigation_id,
      subject: s.subject || '(No Subject)',
      sender: maskPii ? maskEmailAddress(s.sender || '') : s.sender || '',
      senderDomain: hdr.sender_domain || null,
      receivedChain: Array.isArray(hdr.received_chain) ? hdr.received_chain : [],
      urls: urlsByScan.get(s.id) || [],
      findings: findingsByScan.get(s.id) || [],
      riskScore: s.risk_score ?? 0,
      riskCategory: s.risk_category || 'LOW',
      status: s.investigation_status || 'Open',
      scannedAt: s.scanned_at || s.created_at || null,
    };
  });
}

/**
 * Strictly user-scoped campaign correlation loader.
 * Never reads or leaks another user's investigation data.
 */
export async function loadUserScopedCorrelations(userId, options = {}) {
  if (!userId) {
    throw new AppError('Authentication required for campaign correlation.', 401, 'AUTH_REQUIRED');
  }
  if (!isSupabaseConfigured()) {
    throw new AppError('Supabase is not configured on the backend.', 503, 'SUPABASE_NOT_CONFIGURED');
  }

  const supabase = getSupabaseClient();
  const limit = Math.min(200, Math.max(2, Number(options.limit) || 100));

  const { data: scans, error: scanErr } = await supabase
    .from('email_scans')
    .select('id, investigation_id, subject, sender, risk_score, risk_category, investigation_status, scanned_at, created_at')
    .eq('user_id', userId)
    .order('scanned_at', { ascending: false })
    .limit(limit);

  if (scanErr) {
    throw new AppError(`Failed to load investigations: ${scanErr.message}`, 500, 'DB_READ_ERROR');
  }

  if (!scans || scans.length === 0) {
    return {
      scope: 'user',
      ...correlateInvestigations([], options),
    };
  }

  const scanIds = scans.map((s) => s.id);
  const [hdrRes, urlRes, findRes] = await Promise.all([
    supabase
      .from('email_headers')
      .select('scan_id, sender_domain, received_chain')
      .eq('user_id', userId)
      .in('scan_id', scanIds),
    supabase
      .from('url_analysis')
      .select('scan_id, url, domain, risk_level, threat_intel_status')
      .eq('user_id', userId)
      .in('scan_id', scanIds),
    supabase
      .from('threat_findings')
      .select('scan_id, rule_id, title, evidence')
      .eq('user_id', userId)
      .in('scan_id', scanIds),
  ]);

  if (hdrRes.error || urlRes.error || findRes.error) {
    const msg = hdrRes.error?.message || urlRes.error?.message || findRes.error?.message;
    throw new AppError(`Failed to load correlation indicators: ${msg}`, 500, 'DB_READ_ERROR');
  }

  const hydrated = hydrateScans(
    scans,
    hdrRes.data || [],
    urlRes.data || [],
    findRes.data || []
  );

  return {
    scope: 'user',
    ...correlateInvestigations(hydrated, options),
  };
}

/**
 * Officer / Authority campaign correlation across ONLY reported or escalated cases.
 * Reporter PII is masked; private unreported user scans are never included.
 */
export async function loadOfficerQueueCorrelations(options = {}) {
  if (!isSupabaseConfigured()) {
    throw new AppError('Supabase is not configured on the backend.', 503, 'SUPABASE_NOT_CONFIGURED');
  }

  const supabase = getSupabaseClient();
  const limit = Math.min(200, Math.max(2, Number(options.limit) || 100));

  const { data: scans, error: scanErr } = await supabase
    .from('email_scans')
    .select('id, investigation_id, subject, sender, risk_score, risk_category, investigation_status, scanned_at, created_at')
    .or('reported_to_officer.eq.true,escalated_to_authority.eq.true')
    .order('scanned_at', { ascending: false })
    .limit(limit);

  if (scanErr) {
    throw new AppError(`Failed to load officer cases: ${scanErr.message}`, 500, 'DB_READ_ERROR');
  }

  if (!scans || scans.length === 0) {
    return {
      scope: 'officer',
      ...correlateInvestigations([], options),
    };
  }

  const scanIds = scans.map((s) => s.id);
  const [hdrRes, urlRes, findRes] = await Promise.all([
    supabase
      .from('email_headers')
      .select('scan_id, sender_domain, received_chain')
      .in('scan_id', scanIds),
    supabase
      .from('url_analysis')
      .select('scan_id, url, domain, risk_level, threat_intel_status')
      .in('scan_id', scanIds),
    supabase
      .from('threat_findings')
      .select('scan_id, rule_id, title, evidence')
      .in('scan_id', scanIds),
  ]);

  if (hdrRes.error || urlRes.error || findRes.error) {
    const msg = hdrRes.error?.message || urlRes.error?.message || findRes.error?.message;
    throw new AppError(`Failed to load officer correlation indicators: ${msg}`, 500, 'DB_READ_ERROR');
  }

  const hydrated = hydrateScans(
    scans,
    hdrRes.data || [],
    urlRes.data || [],
    findRes.data || [],
    { maskPii: true }
  );

  return {
    scope: 'officer',
    ...correlateInvestigations(hydrated, options),
  };
}
