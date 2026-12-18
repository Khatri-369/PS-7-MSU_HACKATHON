import assert from 'node:assert/strict';
import test from 'node:test';
import {
  listEmailAnalyses,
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
