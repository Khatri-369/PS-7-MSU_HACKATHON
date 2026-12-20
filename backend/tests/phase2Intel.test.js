import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';
import {
  analyzeReceivedIps,
  clearIpIntelCache,
  lookupIpIntelligence,
} from '../src/services/ipIntelService.js';
import {
  clearDomainIntelCache,
  lookupDomainIntelligence,
} from '../src/services/domainIntelService.js';
import { buildInvestigationTimeline } from '../src/services/timelineService.js';

describe('Phase 2: IP Geolocation & ASN Intelligence', () => {
  beforeEach(() => {
    clearIpIntelCache();
  });

  it('never calls external fetch for private, loopback, reserved, or invalid IPs', async () => {
    let fetchCalls = 0;
    const mockFetch = async () => {
      fetchCalls += 1;
      throw new Error('Should never be called for non-public IPs');
    };

    const nonPublicIps = [
      '10.0.0.1',
      '127.0.0.1',
      '192.168.1.1',
      '198.51.100.42',
      '::1',
      '999.999.999.999',
    ];

    for (const ip of nonPublicIps) {
      const result = await lookupIpIntelligence(ip, { fetchImpl: mockFetch, enabled: true });
      assert.equal(result.eligibleForGeolocation, false, `Expected ${ip} ineligible`);
      assert.equal(result.status, 'skipped-non-public', `Expected ${ip} skipped`);
      assert.equal(result.location, null);
      assert.equal(result.network, null);
      assert.match(result.approximateLocationDisclaimer, /approximate/i);
    }

    assert.equal(fetchCalls, 0);
  });

  it('resolves public IP, caches on second lookup, and includes disclaimer', async () => {
    let fetchCalls = 0;
    const mockFetch = async () => {
      fetchCalls += 1;
      return {
        ok: true,
        json: async () => ({
          success: true,
          country: 'United States',
          country_code: 'US',
          region: 'California',
          city: 'Mountain View',
          latitude: 37.386,
          longitude: -122.0838,
          connection: { asn: 15169, isp: 'Google LLC', org: 'Google LLC' },
        }),
      };
    };

    const first = await lookupIpIntelligence('8.8.8.8', { fetchImpl: mockFetch, enabled: true });
    assert.equal(first.status, 'resolved');
    assert.equal(first.cached, false);
    assert.equal(first.location.country, 'United States');
    assert.equal(first.location.city, 'Mountain View');
    assert.equal(first.network.asn, 'AS15169');
    assert.match(first.approximateLocationDisclaimer, /approximate/i);

    const second = await lookupIpIntelligence('8.8.8.8', { fetchImpl: mockFetch, enabled: true });
    assert.equal(second.status, 'resolved');
    assert.equal(second.cached, true);
    assert.equal(fetchCalls, 1);
  });

  it('degrades gracefully on HTTP errors and network failures without fabricating location', async () => {
    const httpErrorFetch = async () => ({ ok: false, status: 503 });
    const httpRes = await lookupIpIntelligence('1.1.1.1', { fetchImpl: httpErrorFetch, enabled: true });
    assert.equal(httpRes.status, 'unavailable');
    assert.equal(httpRes.location, null);
    assert.equal(httpRes.network, null);
    assert.match(httpRes.reason, /503/);

    const abortFetch = async () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      throw err;
    };
    const timeoutRes = await lookupIpIntelligence('9.9.9.9', { fetchImpl: abortFetch, enabled: true });
    assert.equal(timeoutRes.status, 'unavailable');
    assert.equal(timeoutRes.location, null);
    assert.match(timeoutRes.reason, /timed out/i);
  });

  it('enriches received chain and respects maxPublicLookups cap', async () => {
    const mockFetch = async () => ({
      ok: true,
      json: async () => ({ success: true, country: 'Germany', city: 'Frankfurt', connection: { asn: 24940, isp: 'Hetzner' } }),
    });

    const chain = [
      { hop: 1, ip: '10.0.0.5', ips: ['10.0.0.5'] },
      { hop: 2, ip: '8.8.4.4', ips: ['8.8.4.4'] },
      { hop: 3, ip: '1.0.0.1', ips: ['1.0.0.1'] },
    ];

    const analysis = await analyzeReceivedIps(chain, { fetchImpl: mockFetch, enabled: true, maxPublicLookups: 1 });
    assert.equal(analysis.summary.totalIps, 3);
    assert.equal(analysis.summary.nonPublicIps, 1);
    assert.equal(analysis.summary.publicIps, 2);
    assert.equal(analysis.summary.resolved, 1);
    assert.equal(analysis.results.find((r) => r.ip === '1.0.0.1').status, 'skipped-limit');
    assert.equal(analysis.enrichedChain[1].geo.status, 'resolved');
  });
});

describe('Phase 2: Live Domain DNS / MX / SPF / DMARC Intelligence', () => {
  beforeEach(() => {
    clearDomainIntelCache();
  });

  it('skips reserved TLDs, IPs, and invalid hostnames', async () => {
    let called = false;
    const mockResolver = {
      resolveMx: async () => { called = true; return []; },
      resolveTxt: async () => { called = true; return []; },
      resolve4: async () => { called = true; return []; },
    };

    for (const domain of ['mail.local', 'demo.example', '127.0.0.1', 'not a domain', '']) {
      const res = await lookupDomainIntelligence(domain, { resolver: mockResolver, enabled: true });
      assert.equal(res.status, 'skipped', `Expected ${domain} to be skipped`);
      assert.equal(res.mxRecords.length, 0);
    }
    assert.equal(called, false);
  });

  it('parses MX, SPF, DMARC, and A records and caches results', async () => {
    let calls = 0;
    const mockResolver = {
      resolveMx: async () => {
        calls += 1;
        return [
          { priority: 20, exchange: 'alt2.mail.org' },
          { priority: 10, exchange: 'mx1.mail.org' },
        ];
      },
      resolveTxt: async (name) => {
        calls += 1;
        if (name.startsWith('_dmarc.')) {
          return [['v=DMARC1; p=reject; rua=mailto:dmarc@mail.org']];
        }
        return [['v=spf1 include:_spf.mail.org ~all']];
      },
      resolve4: async () => {
        calls += 1;
        return ['93.184.216.34'];
      },
    };

    const first = await lookupDomainIntelligence('mail.org', { resolver: mockResolver, enabled: true });
    assert.equal(first.status, 'resolved');
    assert.equal(first.cached, false);
    assert.equal(first.mxRecords[0].exchange, 'mx1.mail.org');
    assert.equal(first.spfRecord, 'v=spf1 include:_spf.mail.org ~all');
    assert.equal(first.dmarcPolicy, 'reject');
    assert.deepEqual(first.aRecords, ['93.184.216.34']);

    const second = await lookupDomainIntelligence('mail.org', { resolver: mockResolver, enabled: true });
    assert.equal(second.cached, true);
    assert.equal(calls, 4);
  });

  it('degrades gracefully on DNS failure without fabricating records', async () => {
    const failingResolver = {
      resolveMx: async () => { throw new Error('NXDOMAIN'); },
      resolveTxt: async () => { throw new Error('NXDOMAIN'); },
      resolve4: async () => { throw new Error('NXDOMAIN'); },
    };

    const res = await lookupDomainIntelligence('nonexistent-xyz-test.org', {
      resolver: failingResolver,
      enabled: true,
    });
    assert.equal(res.status, 'unavailable');
    assert.equal(res.mxRecords.length, 0);
    assert.equal(res.spfRecord, null);
    assert.equal(res.dmarcRecord, null);
    assert.equal(res.aRecords.length, 0);
  });
});

describe('Phase 2: Evidence-Based Investigation Timeline', () => {
  it('separates email-reported, platform-processing, and workflow-audit events and sorts chronologically', () => {
    const timeline = buildInvestigationTimeline(
      {
        date: '2026-12-20T10:00:00.000Z',
        subject: 'Urgent Password Reset',
        fileSize: 2048,
        scannedAt: '2026-12-20T12:00:05.000Z',
        headerForensics: {
          extracted: {
            receivedChain: [
              {
                hop: 1,
                timestamp: '2026-12-20T10:00:02.000Z',
                fromHost: 'evil.xyz',
                byHost: 'mx.victim.org',
                ip: '8.8.8.8',
                trustStatus: 'unverified-boundary',
                confidence: 'low',
              },
              {
                hop: 2,
                timestamp: null, // Must be omitted — never invent timestamps
                fromHost: 'unknown',
                byHost: 'unknown',
              },
            ],
          },
        },
        chainOfCustody: {
          uploadTimestamp: '2026-12-20T12:00:00.000Z',
          urlIntelTimestamp: '2026-12-20T12:00:02.000Z',
          scanTimestamp: '2026-12-20T12:00:05.000Z',
          originalFileHash: 'a'.repeat(64),
          aiModel: 'gemini-3.5-flash-lite',
        },
        urlIntelligence: { summary: { totalUrls: 1, critical: 1, high: 0 } },
        ipIntelligence: {
          lookupTimestamp: '2026-12-20T12:00:03.000Z',
          summary: { totalIps: 1, resolved: 1, nonPublicIps: 0 },
        },
        domainIntelligence: {
          lookupTimestamp: '2026-12-20T12:00:04.000Z',
          domain: 'evil.xyz',
          status: 'resolved',
          mxRecords: [{ priority: 10, exchange: 'mx.evil.xyz' }],
          spfRecord: null,
          dmarcPolicy: null,
          source: 'dns-live-lookup',
        },
        threatScore: { riskCategory: 'CRITICAL', riskScore: 95 },
        aiAnalysis: { status: 'completed', result: { classification: 'PHISHING' } },
      },
      [
        {
          id: 'log-1',
          action: 'REPORTED_TO_OFFICER',
          actor_role: 'user',
          previous_status: 'Open',
          new_status: 'In Review',
          note: 'Please check this phishing email',
          created_at: '2026-12-20T12:05:00.000Z',
        },
        {
          id: 'log-invalid',
          action: 'BAD_DATE',
          created_at: 'not-a-timestamp', // Must be omitted
        },
      ]
    );

    assert.equal(timeline.length, 8);
    assert.equal(timeline[0].id, 'evt-email-date');
    assert.equal(timeline[0].timestampType, 'email-reported');
    assert.equal(timeline[1].id, 'evt-hop-1');
    assert.equal(timeline[2].id, 'evt-upload');
    assert.equal(timeline[2].timestampType, 'platform-processing');
    assert.equal(timeline[7].id, 'evt-audit-log-1');
    assert.equal(timeline[7].timestampType, 'workflow-audit');

    // Verify omitted entries with missing/invalid timestamps
    assert.equal(timeline.some((e) => e.id === 'evt-hop-2'), false);
    assert.equal(timeline.some((e) => e.id === 'evt-audit-log-invalid'), false);

    // Strictly monotonic chronological order
    for (let i = 1; i < timeline.length; i += 1) {
      assert.ok(Date.parse(timeline[i].timestamp) >= Date.parse(timeline[i - 1].timestamp));
    }
  });
});
