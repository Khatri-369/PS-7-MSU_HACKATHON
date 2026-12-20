import env from '../config/env.js';
import { classifyIpAddress } from './headerForensicsService.js';
import { isSafeExternalApiUrl } from './urlThreatService.js';

const IP_CACHE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const MAX_CACHE_ENTRIES = 500;
const APPROXIMATE_LOCATION_DISCLAIMER =
  'IP geolocation identifies an approximate ISP/network location, not the attacker\'s exact physical location.';

const ipIntelCache = new Map();

export function clearIpIntelCache() {
  ipIntelCache.clear();
}

function setCachedIpIntel(ip, value) {
  if (ipIntelCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = ipIntelCache.keys().next().value;
    if (oldestKey !== undefined) ipIntelCache.delete(oldestKey);
  }
  ipIntelCache.set(ip, {
    value,
    expiresAt: Date.now() + IP_CACHE_TTL_MS,
  });
}

function buildLookupUrl(ip) {
  const configured = String(env.ipIntel?.providerUrl || '').trim();
  if (configured) {
    return configured.includes('{ip}')
      ? configured.replace('{ip}', encodeURIComponent(ip))
      : `${configured.replace(/\/$/, '')}/${encodeURIComponent(ip)}`;
  }
  return `https://ipwho.is/${encodeURIComponent(ip)}`;
}

/**
 * Looks up approximate geolocation and ASN intelligence for a SINGLE IP address.
 * Strictly blocks private, loopback, reserved, and invalid IPs from ever reaching external APIs.
 * Never fabricates location data when a lookup fails or is unavailable.
 */
export async function lookupIpIntelligence(rawIp, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const classification = classifyIpAddress(rawIp);
  const lookupTimestamp = new Date().toISOString();

  if (!classification.eligibleForGeolocation) {
    return {
      ip: classification.ip || String(rawIp || ''),
      version: classification.version,
      category: classification.category,
      eligibleForGeolocation: false,
      status: 'skipped-non-public',
      reason: classification.reason,
      source: 'local-rfc-classifier',
      lookupTimestamp,
      cached: false,
      location: null,
      network: null,
      approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
    };
  }

  const enabled = options.enabled ?? env.ipIntel?.enabled ?? true;
  if (!enabled) {
    return {
      ip: classification.ip,
      version: classification.version,
      category: classification.category,
      eligibleForGeolocation: true,
      status: 'unavailable',
      reason: 'IP geolocation lookup is disabled via IP_INTEL_ENABLED.',
      source: 'disabled',
      lookupTimestamp,
      cached: false,
      location: null,
      network: null,
      approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
    };
  }

  const cached = ipIntelCache.get(classification.ip);
  if (cached && cached.expiresAt > Date.now()) {
    return { ...cached.value, cached: true };
  }

  const endpoint = buildLookupUrl(classification.ip);
  if (!isSafeExternalApiUrl(endpoint)) {
    return {
      ip: classification.ip,
      version: classification.version,
      category: classification.category,
      eligibleForGeolocation: true,
      status: 'unavailable',
      reason: 'Configured IP_INTEL_PROVIDER_URL failed SSRF validation (must be public HTTPS).',
      source: 'ssrf-guard',
      lookupTimestamp,
      cached: false,
      location: null,
      network: null,
      approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
    };
  }

  const timeoutMs = options.timeoutMs || env.ipIntel?.timeoutMs || 4000;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(endpoint, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });

    if (!response.ok) {
      return {
        ip: classification.ip,
        version: classification.version,
        category: classification.category,
        eligibleForGeolocation: true,
        status: 'unavailable',
        reason: `IP intelligence provider returned HTTP ${response.status}.`,
        source: new URL(endpoint).hostname,
        lookupTimestamp,
        cached: false,
        location: null,
        network: null,
        approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
      };
    }

    const data = await response.json();
    if (data?.success === false || data?.status === 'fail') {
      return {
        ip: classification.ip,
        version: classification.version,
        category: classification.category,
        eligibleForGeolocation: true,
        status: 'unavailable',
        reason: data.message || 'Provider could not resolve this IP.',
        source: new URL(endpoint).hostname,
        lookupTimestamp,
        cached: false,
        location: null,
        network: null,
        approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
      };
    }

    const country = data.country || data.country_name || null;
    const region = data.region || data.regionName || null;
    const city = data.city || null;
    const countryCode = data.country_code || data.countryCode || null;
    const asn = data.connection?.asn ? `AS${data.connection.asn}` : data.as || data.asn || null;
    const isp = data.connection?.isp || data.isp || null;
    const org = data.connection?.org || data.org || null;

    const result = {
      ip: classification.ip,
      version: classification.version,
      category: classification.category,
      eligibleForGeolocation: true,
      status: 'resolved',
      reason: null,
      source: new URL(endpoint).hostname,
      lookupTimestamp,
      cached: false,
      location: {
        country,
        countryCode,
        region,
        city,
        latitude: Number.isFinite(Number(data.latitude ?? data.lat)) ? Number(data.latitude ?? data.lat) : null,
        longitude: Number.isFinite(Number(data.longitude ?? data.lon)) ? Number(data.longitude ?? data.lon) : null,
      },
      network: {
        asn,
        isp,
        org,
      },
      approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
    };

    setCachedIpIntel(classification.ip, result);
    return result;
  } catch (error) {
    return {
      ip: classification.ip,
      version: classification.version,
      category: classification.category,
      eligibleForGeolocation: true,
      status: 'unavailable',
      reason:
        error.name === 'AbortError'
          ? 'IP intelligence lookup timed out.'
          : `IP intelligence provider unreachable: ${error.message}`,
      source: new URL(endpoint).hostname,
      lookupTimestamp,
      cached: false,
      location: null,
      network: null,
      approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Enriches extracted Received chain hops with IP classification and optional geolocation/ASN intel.
 * Prioritizes eligible public IPs and caps unique lookups per scan to avoid excessive external calls.
 */
export async function analyzeReceivedIps(receivedChain = [], options = {}) {
  const maxPublicLookups = options.maxPublicLookups || 5;
  const uniqueIps = [];
  const seen = new Set();

  for (const hop of receivedChain || []) {
    const candidateIps = Array.isArray(hop?.ips) && hop.ips.length > 0 ? hop.ips : hop?.ip ? [hop.ip] : [];
    for (const ip of candidateIps) {
      if (ip && !seen.has(ip)) {
        seen.add(ip);
        uniqueIps.push(ip);
      }
    }
  }

  let publicLookupsUsed = 0;
  const results = [];
  const byIp = new Map();

  for (const ip of uniqueIps) {
    const classification = classifyIpAddress(ip);
    if (classification.eligibleForGeolocation && publicLookupsUsed < maxPublicLookups) {
      publicLookupsUsed += 1;
      const info = await lookupIpIntelligence(ip, options);
      results.push(info);
      byIp.set(ip, info);
    } else if (classification.eligibleForGeolocation) {
      const skipped = {
        ip: classification.ip,
        version: classification.version,
        category: classification.category,
        eligibleForGeolocation: true,
        status: 'skipped-limit',
        reason: `Skipped to stay within per-scan lookup cap (${maxPublicLookups}).`,
        source: 'rate-guard',
        lookupTimestamp: new Date().toISOString(),
        cached: false,
        location: null,
        network: null,
        approximateLocationDisclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
      };
      results.push(skipped);
      byIp.set(ip, skipped);
    } else {
      const nonPublic = await lookupIpIntelligence(ip, options);
      results.push(nonPublic);
      byIp.set(ip, nonPublic);
    }
  }

  const enrichedChain = (receivedChain || []).map((hop) => ({
    ...hop,
    geo: hop?.ip ? byIp.get(hop.ip) || null : null,
  }));

  return {
    lookupTimestamp: uniqueIps.length > 0 ? new Date().toISOString() : null,
    summary: {
      totalIps: results.length,
      publicIps: results.filter((r) => r.eligibleForGeolocation).length,
      nonPublicIps: results.filter((r) => !r.eligibleForGeolocation).length,
      resolved: results.filter((r) => r.status === 'resolved').length,
      unavailable: results.filter((r) => r.status === 'unavailable').length,
    },
    disclaimer: APPROXIMATE_LOCATION_DISCLAIMER,
    results,
    enrichedChain,
  };
}
