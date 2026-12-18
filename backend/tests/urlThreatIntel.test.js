import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzeSingleUrl,
  analyzeUrls,
  clearUrlIntelCache,
} from '../src/services/urlThreatService.js';

function mockFetchNotListed() {
  return async () => ({
    ok: true,
    json: async () => ({ query_status: 'no_results' }),
  });
}

test('known safe HTTPS URL returns safe riskLevel when URLhaus has no results', async () => {
  clearUrlIntelCache();
  const res = await analyzeSingleUrl('https://docs.github.com/en/get-started', {
    fetchImpl: mockFetchNotListed(),
  });

  assert.equal(res.domain, 'docs.github.com');
  assert.equal(res.protocol, 'https');
  assert.equal(res.riskLevel, 'safe');
  assert.equal(res.threatIntel.status, 'not-listed');
  assert.deepEqual(res.sourceOfEvidence, ['url-structure-analysis', 'urlhaus-api']);
});

test('detects IP-based HTTP URL with executable extension', async () => {
  clearUrlIntelCache();
  const res = await analyzeSingleUrl('http://198.51.100.42/drop/update.exe', {
    fetchImpl: mockFetchNotListed(),
  });

  assert.equal(res.domain, '198.51.100.42');
  assert.equal(res.protocol, 'http');
  assert.equal(res.riskLevel, 'critical');
  assert.ok(res.detectionReasons.some((r) => r.includes('IP-address-based')));
  assert.ok(res.detectionReasons.some((r) => r.includes('executable or archive')));
});

test('detects URL shortener, punycode, lookalike domain, and userinfo masking', async () => {
  clearUrlIntelCache();

  const shortener = await analyzeSingleUrl('https://bit.ly/3xYzAbc', {
    fetchImpl: mockFetchNotListed(),
  });
  assert.equal(shortener.riskLevel, 'medium');
  assert.ok(shortener.detectionReasons.some((r) => r.includes('URL shortener')));

  const lookalike = await analyzeSingleUrl(
    'https://auth.portal.micr0soft-verify.xyz/login',
    { fetchImpl: mockFetchNotListed() }
  );
  assert.ok(['high', 'critical'].includes(lookalike.riskLevel));
  assert.ok(lookalike.detectionReasons.some((r) => r.includes('Microsoft lookalike')));
  assert.ok(lookalike.detectionReasons.some((r) => r.includes('nested subdomain')));

  const punycodeAndAt = await analyzeSingleUrl(
    'https://microsoft.com@xn--80ak6aa92e.com/signin',
    { fetchImpl: mockFetchNotListed() }
  );
  assert.equal(punycodeAndAt.riskLevel, 'critical');
  assert.ok(punycodeAndAt.detectionReasons.some((r) => r.includes('Punycode')));
  assert.ok(punycodeAndAt.detectionReasons.some((r) => r.includes('userinfo (@)')));
});

test('uses actual URLhaus malicious response and caches subsequent lookups', async () => {
  clearUrlIntelCache();
  let callCount = 0;
  const mockMaliciousFetch = async () => {
    callCount += 1;
    return {
      ok: true,
      json: async () => ({
        query_status: 'ok',
        url_status: 'online',
        threat: 'malware_download',
        tags: ['emotet', 'doc'],
        urlhaus_reference: 'https://urlhaus.abuse.ch/url/12345/',
      }),
    };
  };

  const target = 'https://example-malware-host.com/payload';
  const first = await analyzeSingleUrl(target, { fetchImpl: mockMaliciousFetch });
  const second = await analyzeSingleUrl(target, { fetchImpl: mockMaliciousFetch });

  assert.equal(first.riskLevel, 'critical');
  assert.equal(first.threatIntel.status, 'malicious');
  assert.equal(first.threatIntel.cached, false);
  assert.equal(second.threatIntel.cached, true);
  assert.equal(callCount, 1);
});

test('handles unavailable URLhaus API gracefully without marking safe URL malicious', async () => {
  clearUrlIntelCache();
  const failingFetch = async () => {
    throw new Error('ECONNREFUSED');
  };

  const batch = await analyzeUrls(['https://www.wikipedia.org/wiki/Email'], {
    fetchImpl: failingFetch,
  });

  assert.equal(batch.summary.totalUrls, 1);
  assert.equal(batch.summary.safe, 1);
  assert.equal(batch.results[0].riskLevel, 'safe');
  assert.equal(batch.results[0].threatIntel.status, 'unavailable');
  assert.ok(batch.results[0].threatIntel.reason.includes('unreachable'));
});
