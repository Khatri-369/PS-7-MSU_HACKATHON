import dns from 'node:dns/promises';
import net from 'node:net';
import env from '../config/env.js';

const DNS_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const MAX_CACHE_ENTRIES = 500;
const DOMAIN_REGEX = /^(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;
const SKIPPED_TLDS = new Set(['local', 'localhost', 'invalid', 'test', 'example', 'internal']);

const domainIntelCache = new Map();

export function clearDomainIntelCache() {
  domainIntelCache.clear();
}

function setCachedDomainIntel(domain, value) {
  if (domainIntelCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = domainIntelCache.keys().next().value;
    if (oldestKey !== undefined) domainIntelCache.delete(oldestKey);
  }
  domainIntelCache.set(domain, {
    value,
    expiresAt: Date.now() + DNS_CACHE_TTL_MS,
  });
}

async function withTimeout(promise, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS lookup timed out')), timeoutMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function isEligibleDomain(rawDomain) {
  const clean = String(rawDomain || '').trim().toLowerCase().replace(/\.$/, '');
  if (!clean || net.isIP(clean) !== 0 || !DOMAIN_REGEX.test(clean)) {
    return { ok: false, domain: clean, reason: 'Invalid or non-domain hostname.' };
  }
  const tld = clean.split('.').pop();
  if (SKIPPED_TLDS.has(tld)) {
    return { ok: false, domain: clean, reason: `Reserved/example TLD (.${tld}) skipped for live DNS lookup.` };
  }
  return { ok: true, domain: clean, reason: null };
}

/**
 * Performs safe, read-only live DNS lookups (MX, TXT SPF, TXT DMARC, A) for the sender domain.
 * Never fabricates DNS records when lookup fails or is unavailable.
 */
export async function lookupDomainIntelligence(rawDomain, options = {}) {
  const lookupTimestamp = new Date().toISOString();
  const check = isEligibleDomain(rawDomain);
  if (!check.ok) {
    return {
      domain: check.domain || null,
      status: 'skipped',
      reason: check.reason,
      source: 'dns-live-lookup',
      lookupTimestamp,
      cached: false,
      mxRecords: [],
      aRecords: [],
      spfRecord: null,
      dmarcRecord: null,
      dmarcPolicy: null,
    };
  }

  const enabled = options.enabled ?? env.domainIntel?.enabled ?? true;
  if (!enabled) {
    return {
      domain: check.domain,
      status: 'unavailable',
      reason: 'Live DNS intelligence is disabled via DOMAIN_INTEL_ENABLED.',
      source: 'disabled',
      lookupTimestamp,
      cached: false,
      mxRecords: [],
      aRecords: [],
      spfRecord: null,
      dmarcRecord: null,
      dmarcPolicy: null,
    };
  }

  const cached = domainIntelCache.get(check.domain);
  if (cached && cached.expiresAt > Date.now()) {
    return { ...cached.value, cached: true };
  }

  const resolver = options.resolver || dns;
  const timeoutMs = options.timeoutMs || env.domainIntel?.timeoutMs || 3500;

  const safeResolve = async (fn) => {
    try {
      return await withTimeout(fn(), timeoutMs);
    } catch {
      return null;
    }
  };

  const [mxRaw, txtRaw, dmarcTxtRaw, aRaw] = await Promise.all([
    safeResolve(() => resolver.resolveMx(check.domain)),
    safeResolve(() => resolver.resolveTxt(check.domain)),
    safeResolve(() => resolver.resolveTxt(`_dmarc.${check.domain}`)),
    safeResolve(() => resolver.resolve4(check.domain)),
  ]);

  const mxRecords = Array.isArray(mxRaw)
    ? [...mxRaw]
        .sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))
        .slice(0, 8)
        .map((r) => ({ exchange: r.exchange, priority: r.priority }))
    : [];

  const txtLines = Array.isArray(txtRaw)
    ? txtRaw.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)))
    : [];
  const spfRecord = txtLines.find((t) => /^v=spf1\b/i.test(t.trim())) || null;

  const dmarcLines = Array.isArray(dmarcTxtRaw)
    ? dmarcTxtRaw.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)))
    : [];
  const dmarcRecord = dmarcLines.find((t) => /^v=dmarc1\b/i.test(t.trim())) || null;
  const dmarcPolicyMatch = dmarcRecord ? dmarcRecord.match(/\bp\s*=\s*(none|quarantine|reject)\b/i) : null;
  const dmarcPolicy = dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : null;

  const aRecords = Array.isArray(aRaw) ? aRaw.slice(0, 6) : [];
  const anySucceeded = mxRaw !== null || txtRaw !== null || dmarcTxtRaw !== null || aRaw !== null;

  const result = {
    domain: check.domain,
    status: anySucceeded ? 'resolved' : 'unavailable',
    reason: anySucceeded ? null : 'DNS records could not be resolved (offline, blocked, or NXDOMAIN).',
    source: 'dns-live-lookup',
    lookupTimestamp,
    cached: false,
    mxRecords,
    aRecords,
    spfRecord,
    dmarcRecord,
    dmarcPolicy,
  };

  if (anySucceeded) {
    setCachedDomainIntel(check.domain, result);
  }
  return result;
}
