import assert from 'node:assert/strict';
import test from 'node:test';
import app from '../src/app.js';
import { createRateLimiter } from '../src/middleware/rateLimiter.js';
import {
  analyzeEmailHeaders,
  analyzeReceivedChain,
  classifyIpAddress,
  evaluateAuthenticationHeaders,
  extractIpsFromReceived,
} from '../src/services/headerForensicsService.js';
import {
  getInvestigationHashRecord,
  listEmailAnalyses,
  sanitizePostgrestSearchTerm,
  saveScanToDatabase,
  upsertAnalystNote,
} from '../src/services/supabaseService.js';
import { calculateThreatScore } from '../src/services/threatScoringService.js';
import { isSafeExternalApiUrl } from '../src/services/urlThreatService.js';

let server;
let baseUrl;

test.before(async () => {
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${server.address().port}/api`;
      resolve();
    });
  });
});

test.after(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
});

test('security headers are applied on API responses', async () => {
  const res = await fetch(`${baseUrl}/health`);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('x-powered-by'), null);
});

test('verify-integrity endpoint verifies matching/tampered files and blocks unauth investigationId lookup', async () => {
  const eml = 'From: a@example.com\r\nSubject: Verify\r\nDate: Fri, 18 Dec 2026 21:00:00 +0000\r\n\r\nHello';

  // Scan first to get SHA-256
  const scanForm = new FormData();
  scanForm.append('emailFile', new Blob([eml], { type: 'message/rfc822' }), 'verify.eml');
  const scanRes = await fetch(`${baseUrl}/emails/scan`, { method: 'POST', body: scanForm });
  const scanJson = await scanRes.json();
  assert.equal(scanRes.status, 200);
  const sha = scanJson.data.chainOfCustody.originalFileHash;

  // Verify matching file
  const verifyFormOk = new FormData();
  verifyFormOk.append('emailFile', new Blob([eml], { type: 'message/rfc822' }), 'verify.eml');
  verifyFormOk.append('expectedSha256', sha);
  const okRes = await fetch(`${baseUrl}/emails/verify-integrity`, { method: 'POST', body: verifyFormOk });
  const okJson = await okRes.json();
  assert.equal(okRes.status, 200);
  assert.equal(okJson.data.match, true);

  // Verify tampered file
  const verifyFormBad = new FormData();
  verifyFormBad.append('emailFile', new Blob([eml + '!'], { type: 'message/rfc822' }), 'verify.eml');
  verifyFormBad.append('expectedSha256', sha);
  const badRes = await fetch(`${baseUrl}/emails/verify-integrity`, { method: 'POST', body: verifyFormBad });
  const badJson = await badRes.json();
  assert.equal(badRes.status, 200);
  assert.equal(badJson.data.match, false);

  // Supplying investigationId without auth/DB fails closed (never leaks another user's case)
  const dbLookupForm = new FormData();
  dbLookupForm.append('emailFile', new Blob([eml], { type: 'message/rfc822' }), 'verify.eml');
  dbLookupForm.append('investigationId', 'MS-INV-20261218-OTHER1');
  const lookupRes = await fetch(`${baseUrl}/emails/verify-integrity`, { method: 'POST', body: dbLookupForm });
  assert.ok([401, 503].includes(lookupRes.status));
});

test('getInvestigationHashRecord enforces strict user_id ownership scoping', async () => {
  const mockClient = {
    from: () => ({
      select: () => ({
        eq: (col1, val1) => ({
          eq: (col2, val2) => ({
            single: async () => {
              if (col1 === 'user_id' && val1 === 'user-a' && col2 === 'investigation_id' && val2 === 'MS-INV-1') {
                return { data: { id: '1', investigation_id: 'MS-INV-1', sha256_hash: 'a'.repeat(64) }, error: null };
              }
              return { data: null, error: { message: 'Not found' } };
            },
          }),
        }),
      }),
    }),
  };

  const own = await getInvestigationHashRecord('user-a', 'MS-INV-1', mockClient);
  assert.equal(own.sha256_hash, 'a'.repeat(64));

  await assert.rejects(
    () => getInvestigationHashRecord('user-b', 'MS-INV-1', mockClient),
    (err) => err.statusCode === 404 && err.code === 'INVESTIGATION_NOT_FOUND'
  );
});

test('rateLimiter returns 429 and Retry-After once limit exceeded', () => {
  const limiter = createRateLimiter({ windowMs: 60000, maxRequests: 2, keyPrefix: 'test' });
  const makeRes = () => ({ headers: {}, set(k, v) { this.headers[k] = v; } });
  const req = { ip: '127.0.0.1' };
  const errors = [];
  const next = (err) => { if (err) errors.push(err); };

  limiter(req, makeRes(), next);
  limiter(req, makeRes(), next);
  const res3 = makeRes();
  limiter(req, res3, next);

  assert.equal(errors.length, 1);
  assert.equal(errors[0].statusCode, 429);
  assert.equal(errors[0].code, 'RATE_LIMIT_EXCEEDED');
  assert.ok(res3.headers['Retry-After']);
});

test('sanitizePostgrestSearchTerm strips filter injection characters', () => {
  const malicious = 'abc,risk_score.gte.0),subject.ilike.%foo%';
  const cleaned = sanitizePostgrestSearchTerm(malicious);
  assert.equal(cleaned.includes(','), false);
  assert.equal(cleaned.includes(')'), false);
  assert.equal(cleaned.includes('%'), false);
});

test('listEmailAnalyses rejects invalid date filters and upsertAnalystNote rejects invalid status', async () => {
  const mockClient = { from: () => ({ select: () => ({ eq: () => ({ order: () => ({ range: async () => ({ data: [], count: 0, error: null }) }) }) }) }) };

  await assert.rejects(
    () => listEmailAnalyses({ userId: 'u1', dateFrom: 'not-a-date' }, mockClient),
    (err) => err.statusCode === 400 && err.code === 'INVALID_DATE_FILTER'
  );

  await assert.rejects(
    () => upsertAnalystNote('u1', 'MS-INV-1', { investigationStatus: 'DROP TABLE' }, mockClient),
    (err) => err.statusCode === 400 && err.code === 'INVALID_INVESTIGATION_STATUS'
  );
});

test('saveScanToDatabase fails loudly when child table insert returns an error', async () => {
  const mockClient = {
    from: (table) => ({
      upsert: async () => ({ error: null }),
      insert: (payload) => {
        if (table === 'email_headers') {
          return Promise.resolve({ error: { message: 'RLS violation on email_headers' } });
        }
        return {
          select: () => ({
            single: async () => ({ data: { id: 'scan-1', investigation_id: payload.investigation_id }, error: null }),
          }),
        };
      },
    }),
  };

  await assert.rejects(
    () =>
      saveScanToDatabase(
        { id: 'user-1', email: 'a@b.com' },
        {
          investigationId: 'MS-INV-ERR',
          fileName: 'a.eml',
          headerForensics: { extracted: {}, authentication: {} },
          urlIntelligence: { results: [] },
          threatScore: { riskScore: 0, riskCategory: 'LOW', breakdown: { reasons: [] } },
        },
        mockClient
      ),
    (err) => err.code === 'DB_HEADERS_INSERT_ERROR'
  );
});

test('isSafeExternalApiUrl blocks http, localhost, and private/reserved IPs', () => {
  assert.equal(isSafeExternalApiUrl('https://urlhaus-api.abuse.ch/v1/url/'), true);
  assert.equal(isSafeExternalApiUrl('http://urlhaus-api.abuse.ch/v1/url/'), false);
  assert.equal(isSafeExternalApiUrl('https://localhost:8080/api'), false);
  assert.equal(isSafeExternalApiUrl('https://127.0.0.1/api'), false);
  assert.equal(isSafeExternalApiUrl('https://169.254.169.254/latest/meta-data/'), false);
  assert.equal(isSafeExternalApiUrl('https://10.0.0.5/internal'), false);
});

test('classifyIpAddress and extractIpsFromReceived validate IPv4/IPv6 and block invalid octets', () => {
  assert.equal(classifyIpAddress('999.999.999.999').category, 'invalid');
  assert.equal(classifyIpAddress('127.0.0.1').category, 'loopback');
  assert.equal(classifyIpAddress('10.2.3.4').category, 'private');
  assert.equal(classifyIpAddress('100.64.1.1').category, 'reserved');
  assert.equal(classifyIpAddress('169.254.10.2').category, 'reserved');
  assert.equal(classifyIpAddress('198.51.100.42').category, 'reserved');
  assert.equal(classifyIpAddress('::1').category, 'loopback');
  assert.equal(classifyIpAddress('fe80::1').category, 'reserved');
  assert.equal(classifyIpAddress('fc00::1').category, 'private');
  assert.equal(classifyIpAddress('8.8.8.8').eligibleForGeolocation, true);

  const extracted = extractIpsFromReceived(
    'from bad.host (999.999.999.999) ([IPv6:2001:db8::1]) (8.8.8.8) by mx.org.com'
  );
  assert.equal(extracted.includes('999.999.999.999'), false);
  assert.ok(extracted.includes('2001:db8::1'));
  assert.ok(extracted.includes('8.8.8.8'));
});

test('forged Authentication-Results and injected trusted Received hops are detected with boundary config', () => {
  const headerLines = [
    {
      key: 'authentication-results',
      line: 'Authentication-Results: mx.ourcompany.com; spf=fail; dkim=fail; dmarc=fail',
    },
    {
      key: 'authentication-results',
      line: 'Authentication-Results: attacker-relay.evil; spf=pass; dkim=pass; dmarc=pass',
    },
    {
      key: 'received',
      line: 'Received: from external.evil (8.8.4.4) by mx.ourcompany.com; Fri, 18 Dec 2026 21:00:00 +0000',
    },
    {
      key: 'received',
      line: 'Received: from spoof.local (1.1.1.1) by relay.attacker.net; Fri, 18 Dec 2026 20:59:00 +0000',
    },
    {
      key: 'received',
      line: 'Received: from fake-internal (10.0.0.1) by mx.ourcompany.com; Fri, 18 Dec 2026 20:58:00 +0000',
    },
  ];

  const auth = evaluateAuthenticationHeaders(headerLines, {
    trustedMtaDomains: ['ourcompany.com'],
  });
  assert.equal(auth.boundaryStatus, 'trusted-boundary');
  assert.equal(auth.spf.status, 'FAIL');
  assert.equal(auth.untrustedAuthHeadersCount, 1);

  const chain = analyzeReceivedChain(
    headerLines.filter((h) => h.key === 'received').map((h) => h.line),
    { trustedMtaDomains: ['ourcompany.com'] }
  );
  assert.equal(chain.hops[0].trustStatus, 'trusted-boundary');
  assert.equal(chain.hops[1].trustStatus, 'external-relay');
  assert.equal(chain.hops[2].trustStatus, 'untrusted-or-forged');
  assert.ok(chain.anomalies.some((a) => a.type === 'possible-forged-boundary'));

  const analysis = analyzeEmailHeaders(
    {
      from: { text: 'not-an-email' },
      date: new Date('2026-12-10T00:00:00Z'),
      headerLines,
    },
    { trustedMtaDomains: ['ourcompany.com'] }
  );
  assert.ok(analysis.findings.some((f) => f.id === 'HDR-MALFORMED-FROM'));
  assert.ok(analysis.findings.some((f) => f.id === 'HDR-UNTRUSTED-AUTH-RESULTS'));
  assert.ok(analysis.findings.some((f) => f.id === 'HDR-DATE-RECEIVED-SKEW'));
  assert.ok(analysis.findings.every((f) => f.confidence && f.source));
});

test('ATTACHMENT_HIGH_RISK_EXT is scored as heuristic-indicator, not verified-malicious', () => {
  const score = calculateThreatScore({
    headerForensics: { authentication: {}, findings: [] },
    urlIntelligence: { results: [] },
    attachmentFilenames: ['invoice.exe'],
    aiAnalysis: { status: 'unavailable', result: null },
  });

  const attReason = score.breakdown.reasons.find((r) => r.ruleId === 'ATTACHMENT_HIGH_RISK_EXT');
  assert.ok(attReason);
  assert.equal(attReason.evidenceType, 'heuristic-indicator');
  assert.equal(score.breakdown.verifiedScore, 0);
  assert.equal(score.breakdown.heuristicScore, 30);
  assert.equal(score.isCalibratedProbability, false);
});
