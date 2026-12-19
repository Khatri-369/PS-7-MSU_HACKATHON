import net from 'node:net';
import env from '../config/env.js';
import { classifyIpAddress } from './headerForensicsService.js';

const URLHAUS_API_URL = 'https://urlhaus-api.abuse.ch/v1/url/';
const CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const MAX_CACHE_ENTRIES = 500;

const urlIntelCache = new Map();

/**
 * Validates that an external API destination uses HTTPS and does not target
 * localhost, private, loopback, or reserved IP addresses (SSRF defense).
 */
export function isSafeExternalApiUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
      return false;
    }
    if (net.isIP(host) !== 0) {
      return classifyIpAddress(host).eligibleForGeolocation;
    }
    return true;
  } catch {
    return false;
  }
}

function setCacheEntry(key, value) {
  if (urlIntelCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = urlIntelCache.keys().next().value;
    if (oldestKey !== undefined) urlIntelCache.delete(oldestKey);
  }
  urlIntelCache.set(key, {
    value,
    expiresAt: Date.now() + CACHE_TTL_MS,
  });
}

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'rebrand.ly',
  'lnkd.in',
  'tiny.cc',
  's.id',
]);

const RISKY_TLDS = new Set([
  'xyz',
  'top',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'click',
  'icu',
  'zip',
  'mov',
  'work',
  'support',
]);

const BRAND_LOOKALIKES = [
  { brand: 'Microsoft', regex: /micr[o0]s[o0]ft|m365|off[i1]ce365|outl[o0]{2}k/i, official: ['microsoft.com', 'office.com', 'outlook.com', 'live.com'] },
  { brand: 'PayPal', regex: /paypa[l1]/i, official: ['paypal.com'] },
  { brand: 'Google', regex: /g[o0]{2}gle|gma[i1]l/i, official: ['google.com', 'gmail.com', 'googleapis.com'] },
  { brand: 'Apple', regex: /app[l1]e|ic[l1]oud/i, official: ['apple.com', 'icloud.com'] },
  { brand: 'Amazon', regex: /amaz[o0]n|aws/i, official: ['amazon.com', 'amazonaws.com'] },
  { brand: 'DocuSign', regex: /d[o0]cus[i1]gn/i, official: ['docusign.com', 'docusign.net'] },
];

const DANGEROUS_PATH_EXTENSIONS = /\.(exe|scr|bat|cmd|ps1|vbs|js|jar|msi|apk|iso|img|zip|rar|7z)(\?|$)/i;
const CREDENTIAL_PATH_KEYWORDS = /\/(login|signin|verify|webscr|auth|password|reset-password|account-update|sso)\b/i;

export function clearUrlIntelCache() {
  urlIntelCache.clear();
}

function isOfficialDomain(hostname, officialList) {
  return officialList.some(
    (d) => hostname === d || hostname.endsWith(`.${d}`)
  );
}

function isIpHostname(hostname) {
  const cleaned = hostname.replace(/^\[|\]$/g, '');
  return net.isIP(cleaned) !== 0;
}

/**
 * Queries URLhaus API with caching and graceful degradation.
 * Never visits or executes the target URL itself.
 */
export async function queryUrlhaus(targetUrl, fetchImpl = globalThis.fetch) {
  if (!env.urlIntel.enabled) {
    return {
      provider: 'URLhaus',
      status: 'unavailable',
      reason: 'URL threat intelligence lookup is disabled via URL_INTEL_ENABLED.',
      cached: false,
    };
  }

  const cached = urlIntelCache.get(targetUrl);
  if (cached && cached.expiresAt > Date.now()) {
    return { ...cached.value, cached: true };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), env.urlIntel.timeoutMs);

  try {
    const headers = {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    };
    if (env.urlIntel.urlhausAuthKey) {
      headers['Auth-Key'] = env.urlIntel.urlhausAuthKey;
    }

    if (!isSafeExternalApiUrl(URLHAUS_API_URL)) {
      return {
        provider: 'URLhaus',
        status: 'unavailable',
        reason: 'Configured URLhaus API destination failed SSRF validation.',
        cached: false,
      };
    }

    const body = new URLSearchParams({ url: targetUrl }).toString();
    const response = await fetchImpl(URLHAUS_API_URL, {
      method: 'POST',
      headers,
      body,
      signal: controller.signal,
    });

    if (!response.ok) {
      const result = {
        provider: 'URLhaus',
        status: 'unavailable',
        reason: `URLhaus API returned HTTP ${response.status}`,
        cached: false,
      };
      return result;
    }

    const data = await response.json();
    let result;

    if (data?.query_status === 'ok') {
      result = {
        provider: 'URLhaus',
        status: 'malicious',
        urlStatus: data.url_status || 'unknown',
        threat: data.threat || 'malware_download',
        tags: Array.isArray(data.tags) ? data.tags : [],
        reference: data.urlhaus_reference || null,
        cached: false,
      };
    } else if (data?.query_status === 'no_results') {
      result = {
        provider: 'URLhaus',
        status: 'not-listed',
        threat: null,
        tags: [],
        reference: null,
        cached: false,
      };
    } else {
      result = {
        provider: 'URLhaus',
        status: 'unavailable',
        reason: `Unexpected URLhaus status: ${data?.query_status || 'unknown'}`,
        cached: false,
      };
    }

    setCacheEntry(targetUrl, result);

    return result;
  } catch (error) {
    return {
      provider: 'URLhaus',
      status: 'unavailable',
      reason:
        error.name === 'AbortError'
          ? 'URLhaus API request timed out'
          : `URLhaus API unreachable: ${error.message}`,
      cached: false,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Evaluates a single URL across structural heuristics and external threat intel.
 */
export async function analyzeSingleUrl(rawUrl, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      url: rawUrl,
      domain: '',
      protocol: 'unknown',
      riskLevel: 'medium',
      threatIntel: {
        provider: 'URLhaus',
        status: 'unavailable',
        reason: 'Malformed URL',
        cached: false,
      },
      detectionReasons: ['Malformed or unparseable URL syntax'],
      sourceOfEvidence: ['url-structure-analysis'],
    };
  }

  const domain = parsed.hostname.toLowerCase();
  const protocol = parsed.protocol.replace(':', '').toLowerCase();
  const detectionReasons = [];
  const sourceOfEvidence = ['url-structure-analysis'];
  let score = 0;

  // 1 & 2. Protocol check
  if (protocol === 'http') {
    score += 10;
    detectionReasons.push('Unencrypted HTTP protocol (no TLS)');
  }

  // 3. IP-address-based URL
  const isIp = isIpHostname(domain);
  if (isIp) {
    score += 35;
    detectionReasons.push(`IP-address-based URL (${domain}) instead of a registered domain`);
  }

  // 4. URL shortener detection
  if (URL_SHORTENERS.has(domain)) {
    score += 25;
    detectionReasons.push(`Uses URL shortener (${domain}) which masks final destination`);
  }

  // 5. Suspicious subdomains
  const labels = domain.split('.');
  if (!isIp && labels.length >= 4) {
    score += 15;
    detectionReasons.push(`Deeply nested subdomain structure (${labels.length} labels)`);
  }

  // 6 & 7. Misleading domain names, punycode, risky TLD, lookalikes
  const tld = labels[labels.length - 1];
  if (!isIp && RISKY_TLDS.has(tld)) {
    score += 20;
    detectionReasons.push(`Uses high-risk TLD (.${tld})`);
  }

  if (domain.includes('xn--')) {
    score += 35;
    detectionReasons.push('Punycode (IDN) domain detected (possible homograph attack)');
  }

  for (const { brand, regex, official } of BRAND_LOOKALIKES) {
    if (!isIp && regex.test(domain) && !isOfficialDomain(domain, official)) {
      score += 40;
      detectionReasons.push(
        `Possible ${brand} lookalike or misleading domain (${domain})`
      );
      break;
    }
  }

  // 8. Suspicious URL patterns
  if (parsed.username || parsed.password) {
    score += 40;
    detectionReasons.push('Contains embedded userinfo (@) in URL authority to mask destination');
  }

  const fullPathAndQuery = `${parsed.pathname}${parsed.search}`;
  if (DANGEROUS_PATH_EXTENSIONS.test(fullPathAndQuery)) {
    score += 35;
    detectionReasons.push('URL points directly to an executable or archive file');
  }

  if (CREDENTIAL_PATH_KEYWORDS.test(parsed.pathname) && (score > 0 || !isOfficialDomain(domain, BRAND_LOOKALIKES.flatMap((b) => b.official)))) {
    if (score > 0) {
      score += 15;
      detectionReasons.push('Contains credential-harvesting path keywords (/login, /verify, etc.)');
    }
  }

  if (parsed.search.length > 160) {
    score += 15;
    detectionReasons.push(`Unusually long query string (${parsed.search.length} chars), possible obfuscated redirect`);
  }

  // External Threat Intel (URLhaus)
  const threatIntel = await queryUrlhaus(rawUrl, fetchImpl);
  if (threatIntel.status === 'malicious') {
    score = Math.max(score, 90);
    sourceOfEvidence.push('urlhaus-api');
    detectionReasons.unshift(
      `Listed as malicious on URLhaus (${threatIntel.threat || 'malware'})`
    );
  } else if (threatIntel.status === 'not-listed') {
    sourceOfEvidence.push('urlhaus-api');
  }

  // Determine risk level conservatively (never mark malicious/critical without strong evidence)
  let riskLevel = 'safe';
  if (threatIntel.status === 'malicious' || score >= 75) {
    riskLevel = 'critical';
  } else if (score >= 50) {
    riskLevel = 'high';
  } else if (score >= 25) {
    riskLevel = 'medium';
  } else if (score > 0) {
    riskLevel = 'low';
  }

  if (detectionReasons.length === 0) {
    detectionReasons.push('No suspicious URL structure or threat-intel indicators observed');
  }

  return {
    url: rawUrl,
    domain,
    protocol,
    riskLevel,
    threatIntel,
    detectionReasons,
    sourceOfEvidence,
  };
}

/**
 * Analyzes an array of deduplicated URLs extracted from an email.
 */
export async function analyzeUrls(urls = [], options = {}) {
  const uniqueUrls = [...new Set((urls || []).filter(Boolean))];
  const results = await Promise.all(
    uniqueUrls.map((u) => analyzeSingleUrl(u, options))
  );

  const summary = {
    totalUrls: results.length,
    critical: results.filter((r) => r.riskLevel === 'critical').length,
    high: results.filter((r) => r.riskLevel === 'high').length,
    medium: results.filter((r) => r.riskLevel === 'medium').length,
    low: results.filter((r) => r.riskLevel === 'low').length,
    safe: results.filter((r) => r.riskLevel === 'safe').length,
  };

  return {
    summary,
    results,
  };
}
