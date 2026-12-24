import { getSupabaseClient } from '../config/supabase.js';
import { AppError } from '../middleware/errorHandler.js';
import {
  buildPortalIntegritySnapshot,
  computeCanonicalPayloadHash,
  verifyPortalPayloadHash,
} from './chainOfCustodyService.js';
import { sanitizePostgrestSearchTerm } from './supabaseService.js';

const PORTAL_HASH_TAG_REGEX = /\[PORTAL_SHA256:([a-f0-9]{64})\]/i;

export const ALLOWED_DEPARTMENT_DECISIONS = new Set([
  'Under Department Review',
  'Confirmed Threat - Action Taken',
  'Closed - False Positive',
  'Returned to Officer',
]);

const DECISION_TO_STATUS = Object.freeze({
  'Under Department Review': 'Escalated',
  'Confirmed Threat - Action Taken': 'Closed - Confirmed Threat',
  'Closed - False Positive': 'Closed - False Positive',
  'Returned to Officer': 'In Review',
});

const MAX_REASON_LEN = 2000;

function ensureClient(clientOverride) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }
  return client;
}

/**
 * Masks recipient email addresses when viewed across users to preserve privacy.
 */
export function maskEmailAddress(raw = '') {
  if (!raw || typeof raw !== 'string') return '';
  return raw.replace(
    /([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g,
    '$1***$2'
  );
}

function redactCrossUserFields(scan, viewerId) {
  if (!scan || scan.user_id === viewerId) return scan;
  return {
    ...scan,
    recipient: scan.recipient ? maskEmailAddress(scan.recipient) : null,
    reporter_masked: true,
  };
}

async function appendAuditLog(client, entry) {
  const { error } = await client.from('investigation_audit_logs').insert({
    scan_id: entry.scanId,
    actor_id: entry.actorId || null,
    actor_email: entry.actorEmail || null,
    actor_role: entry.actorRole || 'user',
    action: entry.action,
    previous_status: entry.previousStatus || null,
    new_status: entry.newStatus || null,
    note: entry.note ? String(entry.note).slice(0, MAX_REASON_LEN) : null,
  });
  if (error) {
    throw new AppError(`Failed to write audit log: ${error.message}`, 500, 'DB_AUDIT_ERROR');
  }
}

function extractLatestPortalSeal(auditLogs = []) {
  for (const log of auditLogs) {
    if (!['ESCALATED_TO_AUTHORITY', 'REPORTED_TO_OFFICER'].includes(log.action)) {
      continue;
    }
    const match = String(log.note || '').match(PORTAL_HASH_TAG_REGEX);
    if (match) {
      return {
        action: log.action,
        sealedAt: log.created_at || null,
        sealedByRole: log.actor_role || null,
        expectedSha256: match[1].toLowerCase(),
      };
    }
  }
  return null;
}

function evaluatePortalIntegrity(scan, auditLogs = [], overrideExpected = '') {
  const seal = extractLatestPortalSeal(auditLogs);
  const expectedSha256 = String(overrideExpected || seal?.expectedSha256 || '').trim();
  const snapshot = buildPortalIntegritySnapshot(scan);
  const computedSha256 = computeCanonicalPayloadHash(snapshot);

  if (!expectedSha256) {
    return {
      hasSeal: false,
      verified: false,
      match: false,
      algorithm: 'SHA-256',
      computedSha256,
      expectedSha256: null,
      action: null,
      verifiedAt: new Date().toISOString(),
      integrityNote: 'No portal handoff SHA-256 seal was recorded for this case yet.',
    };
  }

  const check = verifyPortalPayloadHash({ snapshot, expectedSha256 });
  if (!check.validRequest) {
    throw new AppError(check.error, 400, 'INVALID_SHA256');
  }

  return {
    hasSeal: true,
    action: seal?.action || 'MANUAL_CHECK',
    sealedAt: seal?.sealedAt || null,
    sealedByRole: seal?.sealedByRole || null,
    ...check,
  };
}

async function loadCaseDetailsByScanRow(client, scan, viewerId) {
  const [headersRes, urlsRes, findingsRes, notesRes, auditRes, reportRes] = await Promise.all([
    client.from('email_headers').select('*').eq('scan_id', scan.id).maybeSingle(),
    client.from('url_analysis').select('*').eq('scan_id', scan.id),
    client.from('threat_findings').select('*').eq('scan_id', scan.id),
    client
      .from('analyst_notes')
      .select('*')
      .eq('scan_id', scan.id)
      .order('updated_at', { ascending: false })
      .limit(1)
      .maybeSingle(),
    client
      .from('investigation_audit_logs')
      .select('*')
      .eq('scan_id', scan.id)
      .order('created_at', { ascending: false }),
    client
      .from('forensic_reports')
      .select('report_payload')
      .eq('scan_id', scan.id)
      .order('created_at', { ascending: false })
      .limit(1)
      .maybeSingle(),
  ]);

  const auditLogs = auditRes.data || [];
  const portalIntegrity = evaluatePortalIntegrity(scan, auditLogs);

  return {
    scan: redactCrossUserFields(scan, viewerId),
    headers: headersRes.data || null,
    urls: urlsRes.data || [],
    findings: findingsRes.data || [],
    analystNote: notesRes.data || null,
    auditLogs,
    reportPayload: reportRes.data?.report_payload || null,
    portalIntegrity,
  };
}

/**
 * Allows the owning user (reporter) to submit a scanned email into the Cyber Officer Queue.
 */
export async function reportCaseToOfficer(user, investigationId, { note = '' } = {}, clientOverride = null) {
  const client = ensureClient(clientOverride);
  if (!user?.id) throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');

  const safeNote = typeof note === 'string' ? note.trim().slice(0, MAX_REASON_LEN) : '';

  const { data: scan, error: findErr } = await client
    .from('email_scans')
    .select(
      'id, investigation_id, user_id, sha256_hash, sender, subject, risk_score, risk_category, ai_classification, investigation_status, reported_to_officer, escalation_reason'
    )
    .eq('user_id', user.id)
    .eq('investigation_id', investigationId)
    .single();

  if (findErr || !scan) {
    throw new AppError(`Investigation ${investigationId} not found.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  if (scan.reported_to_officer) {
    return {
      investigationId: scan.investigation_id,
      reportedToOfficer: true,
      alreadyReported: true,
      handoffSha256: computeCanonicalPayloadHash(buildPortalIntegritySnapshot(scan)),
    };
  }

  const now = new Date().toISOString();
  const nextStatus = scan.investigation_status === 'Open' ? 'In Review' : scan.investigation_status;
  const handoffSha256 = computeCanonicalPayloadHash(
    buildPortalIntegritySnapshot(scan, { reported_note: safeNote || null })
  );

  const { error: updErr } = await client
    .from('email_scans')
    .update({
      reported_to_officer: true,
      reported_at: now,
      reported_note: safeNote || null,
      investigation_status: nextStatus,
    })
    .eq('id', scan.id)
    .eq('user_id', user.id);

  if (updErr) {
    throw new AppError(`Failed to report case to officer: ${updErr.message}`, 500, 'DB_REPORT_OFFICER_ERROR');
  }

  const baseNote = safeNote || 'User reported suspicious email to Cyber Officer Queue.';
  await appendAuditLog(client, {
    scanId: scan.id,
    actorId: user.id,
    actorEmail: user.email,
    actorRole: user.role || 'user',
    action: 'REPORTED_TO_OFFICER',
    previousStatus: scan.investigation_status,
    newStatus: nextStatus,
    note: `${baseNote} [PORTAL_SHA256:${handoffSha256}]`,
  });

  return {
    investigationId: scan.investigation_id,
    reportedToOfficer: true,
    reportedAt: now,
    investigationStatus: nextStatus,
    handoffSha256,
  };
}

/**
 * Lists cases visible to Cyber Officers (analyst / authority):
 * all user-reported cases PLUS the officer's own scanned cases.
 */
export async function listOfficerQueue(
  officer,
  { page = 1, limit = 20, status = '', search = '' } = {},
  clientOverride = null
) {
  const client = ensureClient(clientOverride);
  if (!officer?.id || !['analyst', 'authority'].includes(officer.role)) {
    throw new AppError('Cyber Officer role required.', 403, 'FORBIDDEN_ROLE');
  }

  const safePage = Math.max(1, Number(page) || 1);
  const safeLimit = Math.min(50, Math.max(1, Number(limit) || 20));
  const from = (safePage - 1) * safeLimit;
  const to = from + safeLimit - 1;

  let query = client
    .from('email_scans')
    .select(
      'id, user_id, investigation_id, file_name, sender, recipient, subject, risk_score, risk_category, ai_classification, investigation_status, sha256_hash, reported_to_officer, reported_at, reported_note, escalated_to_authority, escalated_at, escalation_reason, department_decision, scanned_at',
      { count: 'exact' }
    )
    .or(`reported_to_officer.eq.true,user_id.eq.${officer.id}`)
    .order('scanned_at', { ascending: false })
    .range(from, to);

  if (status && status !== 'ALL') {
    if (status === 'REPORTED') {
      query = query.eq('reported_to_officer', true);
    } else {
      query = query.eq('investigation_status', status);
    }
  }

  if (search && search.trim()) {
    const term = sanitizePostgrestSearchTerm(search);
    if (term) {
      query = query.or(
        `investigation_id.ilike.%${term}%,subject.ilike.%${term}%,sender.ilike.%${term}%`
      );
    }
  }

  const { data, count, error } = await query;
  if (error) {
    throw new AppError(`Failed to query Officer Queue: ${error.message}`, 500, 'DB_OFFICER_QUEUE_ERROR');
  }

  const rows = (data || []).map((row) => redactCrossUserFields(row, officer.id));

  // Lightweight queue counts across officer-visible scans
  const { data: allRows } = await client
    .from('email_scans')
    .select('reported_to_officer, escalated_to_authority, investigation_status')
    .or(`reported_to_officer.eq.true,user_id.eq.${officer.id}`);

  const summary = {
    totalVisible: (allRows || []).length,
    reportedByUsers: (allRows || []).filter((r) => r.reported_to_officer).length,
    inReview: (allRows || []).filter((r) => r.investigation_status === 'In Review').length,
    escalated: (allRows || []).filter((r) => r.escalated_to_authority).length,
    confirmedThreat: (allRows || []).filter((r) => r.investigation_status === 'Closed - Confirmed Threat').length,
    falsePositive: (allRows || []).filter((r) => r.investigation_status === 'Closed - False Positive').length,
  };

  return {
    items: rows,
    summary,
    pagination: {
      page: safePage,
      limit: safeLimit,
      total: count || 0,
      totalPages: Math.max(1, Math.ceil((count || 0) / safeLimit)),
    },
  };
}

export async function getOfficerCaseDetail(officer, investigationId, clientOverride = null) {
  const client = ensureClient(clientOverride);
  if (!officer?.id || !['analyst', 'authority'].includes(officer.role)) {
    throw new AppError('Cyber Officer role required.', 403, 'FORBIDDEN_ROLE');
  }

  const { data: scan, error } = await client
    .from('email_scans')
    .select('*')
    .eq('investigation_id', investigationId)
    .or(`reported_to_officer.eq.true,user_id.eq.${officer.id}`)
    .single();

  if (error || !scan) {
    throw new AppError(`Investigation ${investigationId} not found in Officer Queue.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  return loadCaseDetailsByScanRow(client, scan, officer.id);
}

/**
 * Escalates a reported or analyst-owned investigation to the Senior Authority / Department Panel.
 */
export async function escalateCaseToAuthority(
  officer,
  investigationId,
  { reason = '' } = {},
  clientOverride = null
) {
  const client = ensureClient(clientOverride);
  if (!officer?.id || !['analyst', 'authority'].includes(officer.role)) {
    throw new AppError('Cyber Officer role required.', 403, 'FORBIDDEN_ROLE');
  }

  const safeReason = String(reason || '').trim().slice(0, MAX_REASON_LEN);
  if (!safeReason) {
    throw new AppError('Please provide an escalation reason for the Authority Department.', 400, 'REASON_REQUIRED');
  }

  const { data: scan, error: findErr } = await client
    .from('email_scans')
    .select(
      'id, investigation_id, user_id, sha256_hash, sender, subject, risk_score, risk_category, ai_classification, investigation_status, reported_to_officer, reported_note'
    )
    .eq('investigation_id', investigationId)
    .or(`reported_to_officer.eq.true,user_id.eq.${officer.id}`)
    .single();

  if (findErr || !scan) {
    throw new AppError(`Investigation ${investigationId} not found in Officer Queue.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  const now = new Date().toISOString();
  const escalationSha256 = computeCanonicalPayloadHash(
    buildPortalIntegritySnapshot(scan, { escalation_reason: safeReason })
  );

  const { error: updErr } = await client
    .from('email_scans')
    .update({
      escalated_to_authority: true,
      escalated_at: now,
      escalated_by: officer.id,
      escalation_reason: safeReason,
      investigation_status: 'Escalated',
      department_decision: 'Under Department Review',
    })
    .eq('id', scan.id);

  if (updErr) {
    throw new AppError(`Failed to escalate case: ${updErr.message}`, 500, 'DB_ESCALATE_ERROR');
  }

  await appendAuditLog(client, {
    scanId: scan.id,
    actorId: officer.id,
    actorEmail: officer.email,
    actorRole: officer.role,
    action: 'ESCALATED_TO_AUTHORITY',
    previousStatus: scan.investigation_status,
    newStatus: 'Escalated',
    note: `${safeReason} [PORTAL_SHA256:${escalationSha256}]`,
  });

  return {
    investigationId: scan.investigation_id,
    escalatedToAuthority: true,
    escalatedAt: now,
    investigationStatus: 'Escalated',
    departmentDecision: 'Under Department Review',
    escalationSha256,
  };
}

/**
 * Lists ONLY escalated cases for the Senior Authority / Department Panel.
 */
export async function listAuthorityEscalations(
  authority,
  { page = 1, limit = 20, decision = '' } = {},
  clientOverride = null
) {
  const client = ensureClient(clientOverride);
  if (!authority?.id || authority.role !== 'authority') {
    throw new AppError('Authority / Department role required.', 403, 'FORBIDDEN_ROLE');
  }

  const safePage = Math.max(1, Number(page) || 1);
  const safeLimit = Math.min(50, Math.max(1, Number(limit) || 20));
  const from = (safePage - 1) * safeLimit;
  const to = from + safeLimit - 1;

  let query = client
    .from('email_scans')
    .select(
      'id, user_id, investigation_id, file_name, sender, recipient, subject, risk_score, risk_category, ai_classification, investigation_status, sha256_hash, reported_at, escalated_at, escalation_reason, department_decision, department_decision_note, department_decided_at, scanned_at',
      { count: 'exact' }
    )
    .eq('escalated_to_authority', true)
    .order('escalated_at', { ascending: false })
    .range(from, to);

  if (decision && decision !== 'ALL') {
    query = query.eq('department_decision', decision);
  }

  const { data, count, error } = await query;
  if (error) {
    throw new AppError(`Failed to query escalated cases: ${error.message}`, 500, 'DB_AUTHORITY_QUEUE_ERROR');
  }

  const { data: allEscalated } = await client
    .from('email_scans')
    .select('department_decision, risk_category')
    .eq('escalated_to_authority', true);

  const summary = {
    totalEscalated: (allEscalated || []).length,
    pendingReview: (allEscalated || []).filter(
      (r) => !r.department_decision || r.department_decision === 'Under Department Review'
    ).length,
    confirmedThreat: (allEscalated || []).filter(
      (r) => r.department_decision === 'Confirmed Threat - Action Taken'
    ).length,
    falsePositive: (allEscalated || []).filter(
      (r) => r.department_decision === 'Closed - False Positive'
    ).length,
    returnedToOfficer: (allEscalated || []).filter(
      (r) => r.department_decision === 'Returned to Officer'
    ).length,
  };

  return {
    items: (data || []).map((row) => redactCrossUserFields(row, authority.id)),
    summary,
    pagination: {
      page: safePage,
      limit: safeLimit,
      total: count || 0,
      totalPages: Math.max(1, Math.ceil((count || 0) / safeLimit)),
    },
  };
}

export async function getAuthorityCaseDetail(authority, investigationId, clientOverride = null) {
  const client = ensureClient(clientOverride);
  if (!authority?.id || authority.role !== 'authority') {
    throw new AppError('Authority / Department role required.', 403, 'FORBIDDEN_ROLE');
  }

  const { data: scan, error } = await client
    .from('email_scans')
    .select('*')
    .eq('investigation_id', investigationId)
    .eq('escalated_to_authority', true)
    .single();

  if (error || !scan) {
    throw new AppError(`Escalated case ${investigationId} not found.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  return loadCaseDetailsByScanRow(client, scan, authority.id);
}

/**
 * Records an official Authority / Department decision and appends an immutable audit log entry.
 */
export async function recordAuthorityDecision(
  authority,
  investigationId,
  { decision = '', decisionNote = '' } = {},
  clientOverride = null
) {
  const client = ensureClient(clientOverride);
  if (!authority?.id || authority.role !== 'authority') {
    throw new AppError('Authority / Department role required.', 403, 'FORBIDDEN_ROLE');
  }

  const safeDecision = String(decision || '').trim();
  if (!ALLOWED_DEPARTMENT_DECISIONS.has(safeDecision)) {
    throw new AppError(
      `Invalid department decision "${safeDecision}".`,
      400,
      'INVALID_DECISION'
    );
  }

  const safeNote = String(decisionNote || '').trim().slice(0, MAX_REASON_LEN);
  const { data: scan, error: findErr } = await client
    .from('email_scans')
    .select('id, investigation_id, investigation_status')
    .eq('investigation_id', investigationId)
    .eq('escalated_to_authority', true)
    .single();

  if (findErr || !scan) {
    throw new AppError(`Escalated case ${investigationId} not found.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  const newStatus = DECISION_TO_STATUS[safeDecision] || scan.investigation_status;
  const now = new Date().toISOString();

  const { error: updErr } = await client
    .from('email_scans')
    .update({
      department_decision: safeDecision,
      department_decision_note: safeNote || null,
      department_decided_by: authority.id,
      department_decided_at: now,
      investigation_status: newStatus,
      ...(safeDecision === 'Returned to Officer' ? { escalated_to_authority: false } : {}),
    })
    .eq('id', scan.id);

  if (updErr) {
    throw new AppError(`Failed to save department decision: ${updErr.message}`, 500, 'DB_DECISION_ERROR');
  }

  await appendAuditLog(client, {
    scanId: scan.id,
    actorId: authority.id,
    actorEmail: authority.email,
    actorRole: authority.role,
    action: 'AUTHORITY_DECISION',
    previousStatus: scan.investigation_status,
    newStatus,
    note: `${safeDecision}${safeNote ? `: ${safeNote}` : ''}`,
  });

  return {
    investigationId: scan.investigation_id,
    departmentDecision: safeDecision,
    departmentDecisionNote: safeNote || null,
    decidedAt: now,
    investigationStatus: newStatus,
  };
}

/**
 * Returns immutable audit logs for an investigation if caller is authorized
 * (owner, officer on reported case, or authority on escalated case).
 */
export async function getAuditTrail(user, investigationId, clientOverride = null) {
  const client = ensureClient(clientOverride);
  if (!user?.id) throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');

  const { data: scan, error } = await client
    .from('email_scans')
    .select('id, user_id, reported_to_officer, escalated_to_authority')
    .eq('investigation_id', investigationId)
    .single();

  if (error || !scan) {
    throw new AppError(`Investigation ${investigationId} not found.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  const isOwner = scan.user_id === user.id;
  const isOfficerAllowed =
    (user.role === 'analyst' || user.role === 'authority') && scan.reported_to_officer;
  const isAuthorityAllowed =
    user.role === 'authority' && scan.escalated_to_authority;

  if (!isOwner && !isOfficerAllowed && !isAuthorityAllowed) {
    throw new AppError(`Investigation ${investigationId} not found.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  const { data: logs, error: logErr } = await client
    .from('investigation_audit_logs')
    .select('*')
    .eq('scan_id', scan.id)
    .order('created_at', { ascending: false });

  if (logErr) {
    throw new AppError(`Failed to load audit log: ${logErr.message}`, 500, 'DB_AUDIT_QUERY_ERROR');
  }

  return logs || [];
}

/**
 * Verifies the SHA-256 portal handoff seal for an investigation in Officer Queue or Authority Panel.
 */
export async function verifyPortalTransferHash(
  viewer,
  investigationId,
  { expectedSha256 = '', scope = 'officer' } = {},
  clientOverride = null
) {
  const client = ensureClient(clientOverride);
  if (!viewer?.id) throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');

  let query = client
    .from('email_scans')
    .select('*')
    .eq('investigation_id', investigationId);

  if (scope === 'authority') {
    if (viewer.role !== 'authority') {
      throw new AppError('Authority / Department role required.', 403, 'FORBIDDEN_ROLE');
    }
    query = query.eq('escalated_to_authority', true);
  } else {
    if (!['analyst', 'authority'].includes(viewer.role)) {
      throw new AppError('Cyber Officer role required.', 403, 'FORBIDDEN_ROLE');
    }
    query = query.or(`reported_to_officer.eq.true,user_id.eq.${viewer.id}`);
  }

  const { data: scan, error } = await query.single();
  if (error || !scan) {
    throw new AppError(`Investigation ${investigationId} not found.`, 404, 'INVESTIGATION_NOT_FOUND');
  }

  const { data: auditLogs } = await client
    .from('investigation_audit_logs')
    .select('*')
    .eq('scan_id', scan.id)
    .order('created_at', { ascending: false });

  return {
    investigationId: scan.investigation_id,
    ...evaluatePortalIntegrity(scan, auditLogs || [], expectedSha256),
  };
}
