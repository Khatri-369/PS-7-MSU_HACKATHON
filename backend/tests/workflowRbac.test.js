import assert from 'node:assert/strict';
import test from 'node:test';
import { requireRole } from '../src/middleware/authMiddleware.js';
import {
  escalateCaseToAuthority,
  getAuditTrail,
  listAuthorityEscalations,
  listOfficerQueue,
  maskEmailAddress,
  recordAuthorityDecision,
  reportCaseToOfficer,
} from '../src/services/workflowService.js';
import { upsertAnalystNote } from '../src/services/supabaseService.js';

test('maskEmailAddress masks local part while preserving domain', () => {
  assert.equal(maskEmailAddress('alice.smith@example.com'), 'a***@example.com');
  assert.equal(maskEmailAddress('Victim <john@org.in>'), 'Victim <j***@org.in>');
  assert.equal(maskEmailAddress(''), '');
});

test('requireRole allows authorized roles and blocks unauthorized roles with 403', () => {
  const officerOnly = requireRole('analyst', 'authority');

  let err1 = null;
  officerOnly({ user: { id: 'u1', role: 'user' } }, {}, (e) => { err1 = e; });
  assert.equal(err1?.statusCode, 403);
  assert.equal(err1?.code, 'FORBIDDEN_ROLE');

  let err2 = null;
  officerOnly({ user: { id: 'u2', role: 'analyst' } }, {}, (e) => { err2 = e; });
  assert.equal(err2, undefined);

  let err3 = null;
  officerOnly({ user: null }, {}, (e) => { err3 = e; });
  assert.equal(err3?.statusCode, 401);
});

test('workflow RBAC rejects regular users from Officer Queue and analysts from Authority Panel', async () => {
  const dummyClient = { from: () => ({}) };

  await assert.rejects(
    () => listOfficerQueue({ id: 'u1', role: 'user' }, {}, dummyClient),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );

  await assert.rejects(
    () => listAuthorityEscalations({ id: 'u1', role: 'user' }, {}, dummyClient),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );

  await assert.rejects(
    () => listAuthorityEscalations({ id: 'a1', role: 'analyst' }, {}, dummyClient),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );

  await assert.rejects(
    () =>
      recordAuthorityDecision(
        { id: 'a1', role: 'analyst' },
        'MS-INV-1',
        { decision: 'Confirmed Threat - Action Taken' },
        dummyClient
      ),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );
});

test('reportCaseToOfficer updates owner scan and appends immutable audit log', async () => {
  const updates = [];
  const auditInserts = [];
  const mockClient = {
    from: (table) => {
      if (table === 'email_scans') {
        return {
          select: () => ({
            eq: (c1, v1) => ({
              eq: (c2, v2) => ({
                single: async () => {
                  if (c1 === 'user_id' && v1 === 'u-owner' && c2 === 'investigation_id' && v2 === 'MS-INV-1') {
                    return {
                      data: { id: 'scan-1', investigation_id: 'MS-INV-1', user_id: 'u-owner', investigation_status: 'Open', reported_to_officer: false },
                      error: null,
                    };
                  }
                  return { data: null, error: { message: 'Not found' } };
                },
              }),
            }),
          }),
          update: (payload) => {
            updates.push(payload);
            return { eq: () => ({ eq: async () => ({ error: null }) }) };
          },
        };
      }
      if (table === 'investigation_audit_logs') {
        return {
          insert: async (entry) => {
            auditInserts.push(entry);
            return { error: null };
          },
        };
      }
      throw new Error('Unexpected table: ' + table);
    },
  };

  // Non-owner blocked with 404
  await assert.rejects(
    () => reportCaseToOfficer({ id: 'u-other', role: 'user' }, 'MS-INV-1', {}, mockClient),
    (err) => err.statusCode === 404
  );

  // Owner succeeds
  const res = await reportCaseToOfficer(
    { id: 'u-owner', email: 'owner@example.com', role: 'user' },
    'MS-INV-1',
    { note: 'Looks suspicious' },
    mockClient
  );
  assert.equal(res.reportedToOfficer, true);
  assert.equal(updates[0].reported_to_officer, true);
  assert.equal(auditInserts.length, 1);
  assert.equal(auditInserts[0].action, 'REPORTED_TO_OFFICER');
  assert.equal(auditInserts[0].actor_role, 'user');
});

test('escalateCaseToAuthority requires a reason and records audit log', async () => {
  const auditInserts = [];
  const mockClient = {
    from: (table) => {
      if (table === 'email_scans') {
        return {
          select: () => ({
            eq: () => ({
              or: () => ({
                single: async () => ({
                  data: { id: 's1', investigation_id: 'MS-INV-9', user_id: 'u1', investigation_status: 'In Review', reported_to_officer: true },
                  error: null,
                }),
              }),
            }),
          }),
          update: () => ({ eq: async () => ({ error: null }) }),
        };
      }
      return {
        insert: async (entry) => {
          auditInserts.push(entry);
          return { error: null };
        },
      };
    },
  };

  await assert.rejects(
    () => escalateCaseToAuthority({ id: 'off1', role: 'analyst' }, 'MS-INV-9', { reason: '' }, mockClient),
    (err) => err.statusCode === 400 && err.code === 'REASON_REQUIRED'
  );

  const ok = await escalateCaseToAuthority(
    { id: 'off1', email: 'off@example.com', role: 'analyst' },
    'MS-INV-9',
    { reason: 'Targeted credential phishing' },
    mockClient
  );
  assert.equal(ok.escalatedToAuthority, true);
  assert.equal(auditInserts[0].action, 'ESCALATED_TO_AUTHORITY');
});

test('getAuditTrail enforces strict owner, reported-officer, and escalated-authority boundaries', async () => {
  const mockClient = {
    from: (table) => {
      if (table === 'email_scans') {
        return {
          select: () => ({
            eq: () => ({
              single: async () => ({
                data: { id: 's1', user_id: 'owner-1', reported_to_officer: false, escalated_to_authority: false },
                error: null,
              }),
            }),
          }),
        };
      }
      return {
        select: () => ({
          eq: () => ({
            order: async () => ({ data: [{ id: 'log-1', action: 'TEST' }], error: null }),
          }),
        }),
      };
    },
  };

  // Owner allowed
  const ownLogs = await getAuditTrail({ id: 'owner-1', role: 'user' }, 'MS-INV-1', mockClient);
  assert.equal(ownLogs.length, 1);

  // Officer blocked from non-reported private user scan
  await assert.rejects(
    () => getAuditTrail({ id: 'off-1', role: 'analyst' }, 'MS-INV-1', mockClient),
    (err) => err.statusCode === 404
  );

  // Authority blocked from non-escalated private user scan
  await assert.rejects(
    () => getAuditTrail({ id: 'auth-1', role: 'authority' }, 'MS-INV-1', mockClient),
    (err) => err.statusCode === 404
  );
});

test('upsertAnalystNote rejects regular user role with 403 FORBIDDEN_ROLE', async () => {
  const dummyClient = { from: () => ({}) };
  await assert.rejects(
    () =>
      upsertAnalystNote(
        'u-regular',
        'MS-INV-1',
        { noteText: 'trying to close my own case', investigationStatus: 'Closed - False Positive' },
        dummyClient,
        'user'
      ),
    (err) => err.statusCode === 403 && err.code === 'FORBIDDEN_ROLE'
  );
});
