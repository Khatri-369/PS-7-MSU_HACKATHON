import assert from 'node:assert/strict';
import test from 'node:test';
import {
  getDashboardStats,
  listEmailAnalyses,
  listThreatIntelIocs,
  maskSensitiveBodyPreview,
  saveScanToDatabase,
} from '../src/services/supabaseService.js';

test('maskSensitiveBodyPreview redacts SSN/card numbers and truncates output', () => {
  const raw = 'SSN 123-45-6789 and card 4111-2222-3333-4444 ' + 'a'.repeat(500);
  const masked = maskSensitiveBodyPreview(raw, 120);

  assert.equal(masked.includes('123-45-6789'), false);
  assert.equal(masked.includes('4111-2222-3333-4444'), false);
  assert.ok(masked.includes('[REDACTED_SSN]'));
  assert.ok(masked.includes('[REDACTED_CARD]'));
  assert.ok(masked.length <= 120);
});

test('listEmailAnalyses requires userId and applies user-scoped pagination & filters', async () => {
  const recordedCalls = [];
  const mockQuery = {
    select: (...args) => {
      recordedCalls.push(['select', ...args]);
      return mockQuery;
    },
    eq: (...args) => {
      recordedCalls.push(['eq', ...args]);
      return mockQuery;
    },
    order: (...args) => {
      recordedCalls.push(['order', ...args]);
      return mockQuery;
    },
    range: (...args) => {
      recordedCalls.push(['range', ...args]);
      return mockQuery;
    },
    or: (...args) => {
      recordedCalls.push(['or', ...args]);
      return mockQuery;
    },
    gte: (...args) => {
      recordedCalls.push(['gte', ...args]);
      return mockQuery;
    },
    lte: (...args) => {
      recordedCalls.push(['lte', ...args]);
      return mockQuery;
    },
    then: (resolve) =>
      resolve({
        data: [{ id: '1', investigation_id: 'MS-INV-1', risk_score: 85 }],
        count: 1,
        error: null,
      }),
  };

  const mockClient = {
    from: (table) => {
      recordedCalls.push(['from', table]);
      return mockQuery;
    },
  };

  const result = await listEmailAnalyses(
    {
      userId: 'user-123',
      page: 2,
      limit: 5,
      search: 'invoice',
      classification: 'CRITICAL',
      minRiskScore: 60,
      maxRiskScore: 100,
    },
    mockClient
  );

  assert.equal(result.items.length, 1);
  assert.equal(result.pagination.page, 2);
  assert.equal(result.pagination.total, 1);
  assert.ok(recordedCalls.some((c) => c[0] === 'eq' && c[1] === 'user_id' && c[2] === 'user-123'));
  assert.ok(recordedCalls.some((c) => c[0] === 'eq' && c[1] === 'risk_category' && c[2] === 'CRITICAL'));
  assert.ok(recordedCalls.some((c) => c[0] === 'range' && c[1] === 5 && c[2] === 9));
});

test('saveScanToDatabase stores scan metadata and evidence scoped to userId', async () => {
  const insertedTables = [];
  const mockClient = {
    from: (table) => ({
      upsert: async () => {
        insertedTables.push(`upsert:${table}`);
        return { error: null };
      },
      insert: (payload) => {
        insertedTables.push(`insert:${table}`);
        return {
          select: () => ({
            single: async () => ({
              data: { id: 'scan-uuid-1', investigation_id: payload.investigation_id },
              error: null,
            }),
          }),
        };
      },
    }),
  };

  const res = await saveScanToDatabase(
    { id: 'user-123', email: 'analyst@mailsentinel.io' },
    {
      investigationId: 'MS-INV-20261218-ABC123',
      fileName: 'sample.eml',
      fileSize: 512,
      subject: 'Test',
      body: 'Body text',
      attachmentFilenames: ['doc.pdf'],
      headerForensics: { extracted: {}, authentication: {} },
      urlIntelligence: { results: [] },
      threatScore: {
        riskScore: 10,
        riskCategory: 'LOW',
        breakdown: { reasons: [] },
      },
    },
    mockClient
  );

  assert.equal(res.persisted, true);
  assert.ok(insertedTables.includes('upsert:users'));
  assert.ok(insertedTables.includes('insert:email_scans'));
  assert.ok(insertedTables.includes('insert:email_headers'));
  assert.ok(insertedTables.includes('insert:forensic_reports'));
});

test('getDashboardStats returns exact zeros for empty user and aggregates real rows strictly by userId', async () => {
  const seenEq = [];
  const emptyClient = {
    from: () => ({
      select: () => ({
        eq: (k, v) => {
          seenEq.push([k, v]);
          return { order: async () => ({ data: [], error: null }) };
        },
      }),
    }),
  };

  const emptyStats = await getDashboardStats('user-empty', emptyClient);
  assert.equal(emptyStats.source, 'supabase');
  assert.equal(emptyStats.metrics.totalScanned, 0);
  assert.equal(emptyStats.metrics.threatDetectionPct, 0);
  assert.equal(emptyStats.recentInvestigations.length, 0);
  assert.equal(emptyStats.recentActivity.length, 0);
  assert.deepEqual(seenEq[0], ['user_id', 'user-empty']);

  const populatedClient = {
    from: () => ({
      select: () => ({
        eq: () => ({
          order: async () => ({
            data: [
              { id: '1', investigation_id: 'MS-1', subject: 'Phish', risk_score: 90, risk_category: 'CRITICAL', ai_classification: 'PHISHING', scanned_at: '2026-12-19T00:00:00Z' },
              { id: '2', investigation_id: 'MS-2', subject: 'Warn', risk_score: 45, risk_category: 'MEDIUM', ai_classification: 'SUSPICIOUS', scanned_at: '2026-12-18T00:00:00Z' },
              { id: '3', investigation_id: 'MS-3', subject: 'Safe', risk_score: 5, risk_category: 'LOW', ai_classification: 'SAFE', scanned_at: '2026-12-17T00:00:00Z' },
            ],
            error: null,
          }),
        }),
      }),
    }),
  };

  const stats = await getDashboardStats('user-real', populatedClient);
  assert.equal(stats.metrics.totalScanned, 3);
  assert.equal(stats.metrics.phishingDetected, 1);
  assert.equal(stats.metrics.suspiciousEmails, 1);
  assert.equal(stats.metrics.safeEmails, 1);
  assert.equal(stats.metrics.threatDetectionPct, 66.7);
  assert.equal(stats.recentActivity.length, 3);
});

test('listThreatIntelIocs aggregates deduplicated real IOCs strictly scoped to userId', async () => {
  const filters = [];
  const mockClient = {
    from: (table) => ({
      select: () => ({
        eq: async (col, val) => {
          filters.push([table, col, val]);
          if (table === 'email_scans') {
            return { data: [{ id: 's1', investigation_id: 'MS-1', risk_category: 'HIGH', scanned_at: '2026-12-19T00:00:00Z' }], error: null };
          }
          if (table === 'url_analysis') {
            return {
              data: [
                {
                  scan_id: 's1',
                  url: 'https://evil.example.xyz/login',
                  domain: 'evil.example.xyz',
                  protocol: 'https',
                  risk_level: 'high',
                  threat_intel_status: 'malicious',
                  detection_reasons: ['Listed on URLhaus'],
                  source_of_evidence: ['urlhaus-api'],
                  created_at: '2026-12-19T00:00:00Z',
                },
              ],
              error: null,
            };
          }
          if (table === 'email_headers') {
            return {
              data: [
                {
                  scan_id: 's1',
                  sender_domain: 'evil.example.xyz',
                  received_chain: [{ ip: '198.51.100.10', trustStatus: 'external-relay', ipClassification: { category: 'reserved', version: 4 } }],
                  created_at: '2026-12-19T00:00:00Z',
                },
              ],
              error: null,
            };
          }
          return { data: [], error: null };
        },
      }),
    }),
  };

  const res = await listThreatIntelIocs({ userId: 'user-xyz' }, mockClient);
  assert.equal(res.source, 'supabase');
  assert.ok(res.items.some((i) => i.indicator === 'https://evil.example.xyz/login' && i.status === 'Malicious'));
  assert.ok(res.items.some((i) => i.type === 'IPv4' && i.indicator === '198.51.100.10'));
  assert.ok(filters.every(([, col, val]) => col === 'user_id' && val === 'user-xyz'));
});

test('saveScanToDatabase rolls back parent email_scans row if a child insert fails', async () => {
  const deletedScans = [];
  const mockClient = {
    from: (table) => ({
      upsert: async () => ({ error: null }),
      insert: (payload) => {
        if (table === 'url_analysis') {
          return Promise.resolve({ error: { message: 'url insert boom' } });
        }
        if (table === 'email_headers') {
          return Promise.resolve({ error: null });
        }
        return {
          select: () => ({
            single: async () => ({
              data: { id: 'scan-rollback-1', investigation_id: payload.investigation_id },
              error: null,
            }),
          }),
        };
      },
      delete: () => ({
        eq: (c1, v1) => ({
          eq: async (c2, v2) => {
            deletedScans.push({ table, c1, v1, c2, v2 });
            return { error: null };
          },
        }),
      }),
    }),
  };

  await assert.rejects(
    () =>
      saveScanToDatabase(
        { id: 'user-rb', email: 'rb@example.com' },
        {
          investigationId: 'MS-INV-RB-1',
          fileName: 'rb.eml',
          headerForensics: { extracted: {}, authentication: {} },
          urlIntelligence: {
            results: [{ url: 'https://example.com', domain: 'example.com', protocol: 'https', riskLevel: 'safe' }],
          },
          threatScore: { riskScore: 0, riskCategory: 'LOW', breakdown: { reasons: [] } },
        },
        mockClient
      ),
    (err) => err.code === 'DB_URL_INSERT_ERROR'
  );

  assert.equal(deletedScans.length, 1);
  assert.deepEqual(deletedScans[0], {
    table: 'email_scans',
    c1: 'id',
    v1: 'scan-rollback-1',
    c2: 'user_id',
    v2: 'user-rb',
  });
});

test('saveScanToDatabase uses persist_email_scan RPC atomically when installed', async () => {
  let rpcCalled = null;
  const mockClient = {
    rpc: async (fnName, args) => {
      rpcCalled = { fnName, userId: args.p_user_id };
      return { data: { scan_id: 'rpc-scan-1', investigation_id: 'MS-INV-RPC-1' }, error: null };
    },
  };

  const res = await saveScanToDatabase(
    { id: 'user-rpc', email: 'rpc@example.com' },
    {
      investigationId: 'MS-INV-RPC-1',
      fileName: 'rpc.eml',
      headerForensics: { extracted: {}, authentication: {} },
      urlIntelligence: { results: [] },
      threatScore: { riskScore: 0, riskCategory: 'LOW', breakdown: { reasons: [] } },
    },
    mockClient
  );

  assert.equal(res.persisted, true);
  assert.equal(res.atomicMode, 'rpc-transaction');
  assert.equal(res.scanId, 'rpc-scan-1');
  assert.deepEqual(rpcCalled, { fnName: 'persist_email_scan', userId: 'user-rpc' });
});
