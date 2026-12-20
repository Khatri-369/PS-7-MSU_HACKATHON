import { getSupabaseClient } from '../config/supabase.js';
import { isSupabaseConfigured } from '../config/env.js';
import { AppError } from '../middleware/errorHandler.js';

export const ALLOWED_INVESTIGATION_STATUSES = new Set([
  'Open',
  'In Review',
  'Escalated',
  'Closed - Confirmed Threat',
  'Closed - False Positive',
]);

const MAX_NOTE_LENGTH = 10000;

export function getDatabaseStatus() {
  return {
    configured: isSupabaseConfigured(),
    connected: Boolean(getSupabaseClient()),
  };
}

/**
 * Sanitizes free-text search terms before interpolation into PostgREST .or() filters
 * to prevent filter syntax injection.
 */
export function sanitizePostgrestSearchTerm(raw = '') {
  if (!raw || typeof raw !== 'string') return '';
  return raw
    .replace(/[,()*%\\;:"']/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);
}

function parseOptionalIsoDate(raw, fieldName, endOfDay = false) {
  if (!raw) return null;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    throw new AppError(
      `Invalid date filter for "${fieldName}". Use YYYY-MM-DD or ISO-8601 format.`,
      400,
      'INVALID_DATE_FILTER'
    );
  }
  if (endOfDay) {
    parsed.setUTCHours(23, 59, 59, 999);
  }
  return parsed.toISOString();
}

/**
 * Protects sensitive email contents by truncating and masking
 * payment-card/SSN-like digit sequences before database persistence.
 */
export function maskSensitiveBodyPreview(text = '', maxLength = 400) {
  if (!text || typeof text !== 'string') return '';
  return text
    .replace(/\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]')
    .replace(/\b(?:\d[ -]*?){13,16}\b/g, '[REDACTED_CARD]')
    .trim()
    .slice(0, maxLength);
}

/**
 * Persists a completed email scan and all forensic evidence under the authenticated user.
 * Prefers the single-transaction PostgreSQL RPC `persist_email_scan` when installed;
 * otherwise runs explicit multi-table inserts with compensating delete rollback so
 * partial/orphan scan rows are never left behind.
 * Attachments are never stored; only filenames metadata is saved.
 */
export async function saveScanToDatabase(user, scanResult, clientOverride = null) {
  const client = clientOverride || getSupabaseClient();
  if (!client || !user?.id) {
    return {
      persisted: false,
      code: !client ? 'DATABASE_NOT_CONFIGURED' : 'AUTH_REQUIRED',
      reason: !client
        ? 'Supabase client is not configured.'
        : 'Authenticated user is required to persist scans.',
    };
  }

  const initialStatus = ['analyst', 'authority'].includes(user.role) ? 'In Review' : 'Open';
  const custody = scanResult.chainOfCustody || {};
  const scanInsert = {
    user_id: user.id,
    investigation_id: scanResult.investigationId,
    file_name: scanResult.fileName,
    file_size: scanResult.fileSize || 0,
    sender: scanResult.sender || null,
    recipient: scanResult.recipient || null,
    reply_to: scanResult.replyTo || null,
    subject: scanResult.subject || '(No Subject)',
    email_date: scanResult.date || null,
    message_id: scanResult.messageId || null,
    body_preview: maskSensitiveBodyPreview(scanResult.body || ''),
    attachment_filenames: scanResult.attachmentFilenames || [],
    risk_score: scanResult.threatScore?.riskScore ?? 0,
    risk_category: scanResult.threatScore?.riskCategory || 'LOW',
    ai_classification: scanResult.aiAnalysis?.result?.classification || null,
    ai_confidence: scanResult.aiAnalysis?.result?.confidence ?? null,
    ai_summary: scanResult.aiAnalysis?.result?.summary || null,
    investigation_status: initialStatus,
    sha256_hash: custody.originalFileHash || null,
    hash_algorithm: custody.hashAlgorithm || 'SHA-256',
    upload_timestamp: custody.uploadTimestamp || null,
    parser_version: custody.parserVersion || null,
    ai_model: custody.aiModel || null,
    url_intel_timestamp: custody.urlIntelTimestamp || null,
    analysis_status: custody.analysisStatus || 'completed',
    chain_of_custody: custody,
    scanned_at: scanResult.scannedAt || new Date().toISOString(),
  };

  const ext = scanResult.headerForensics?.extracted || {};
  const auth = scanResult.headerForensics?.authentication || {};
  const headersInsert = {
    from_address: ext.fromAddress || null,
    reply_to_address: ext.replyToAddress || null,
    return_path: ext.returnPath || null,
    sender_domain: ext.senderDomain || null,
    message_id_domain: ext.messageIdDomain || null,
    spf_status: auth.spf?.status || 'UNKNOWN',
    dkim_status: auth.dkim?.status || 'UNKNOWN',
    dmarc_status: auth.dmarc?.status || 'UNKNOWN',
    received_chain: ext.receivedChain || [],
  };

  const urlInserts = (scanResult.urlIntelligence?.results || []).map((u) => ({
    url: u.url,
    domain: u.domain,
    protocol: u.protocol,
    risk_level: u.riskLevel,
    threat_intel_status: u.threatIntel?.status || 'unavailable',
    threat_intel_details: u.threatIntel || {},
    detection_reasons: u.detectionReasons || [],
    source_of_evidence: u.sourceOfEvidence || [],
  }));

  const findingInserts = (scanResult.threatScore?.breakdown?.reasons || []).map((r) => ({
    rule_id: r.ruleId,
    category: r.category,
    severity:
      r.evidenceType === 'verified-malicious'
        ? 'high'
        : r.evidenceType === 'ai-suspicion'
          ? 'medium'
          : 'low',
    evidence_type: r.evidenceType,
    points: r.points,
    title: r.ruleId,
    evidence: r.reason,
    explanation: r.reason,
  }));

  const reportInsert = {
    report_title: `${scanResult.investigationId} - ${scanResult.subject || 'Email Scan'}`,
    risk_score: scanResult.threatScore?.riskScore ?? 0,
    risk_category: scanResult.threatScore?.riskCategory || 'LOW',
    report_payload: {
      analystExplanation: scanResult.threatScore?.analystExplanation || '',
      epistemicNote: scanResult.headerForensics?.summary?.epistemicNote || '',
      sha256Hash: custody.originalFileHash || null,
      ipIntelligence: scanResult.ipIntelligence || null,
      domainIntelligence: scanResult.domainIntelligence || null,
      timeline: scanResult.timeline || [],
    },
  };

  // Attempt atomic PostgreSQL RPC first if available
  if (typeof client.rpc === 'function') {
    const rpcRes = await client.rpc('persist_email_scan', {
      p_user_id: user.id,
      p_user_email: user.email || 'analyst@mailsentinel.local',
      p_scan: scanInsert,
      p_headers: headersInsert,
      p_urls: urlInserts,
      p_findings: findingInserts,
      p_report: reportInsert,
    });

    if (!rpcRes?.error && rpcRes?.data?.scan_id) {
      return {
        persisted: true,
        scanId: rpcRes.data.scan_id,
        investigationId: rpcRes.data.investigation_id || scanResult.investigationId,
        investigationStatus: initialStatus,
        atomicMode: 'rpc-transaction',
        savedCounts: {
          email_scans: 1,
          email_headers: 1,
          url_analysis: urlInserts.length,
          threat_findings: findingInserts.length,
          forensic_reports: 1,
        },
      };
    }

    const rpcErrCode = rpcRes?.error?.code || '';
    const rpcErrMsg = String(rpcRes?.error?.message || '').toLowerCase();
    const rpcMissing =
      rpcErrCode === 'PGRST202' ||
      rpcErrCode === '42883' ||
      rpcErrMsg.includes('persist_email_scan') ||
      rpcErrMsg.includes('could not find the function');

    if (rpcRes?.error && !rpcMissing) {
      throw new AppError(
        `Failed to persist email scan atomically: ${rpcRes.error.message}`,
        500,
        'DB_RPC_PERSIST_ERROR'
      );
    }
  }

  // Fallback path (works on base 7-table schema with compensating delete rollback on child error)
  const { error: userError } = await client.from('users').upsert(
    {
      id: user.id,
      email: user.email || 'analyst@mailsentinel.local',
    },
    { onConflict: 'id' }
  );

  if (userError) {
    throw new AppError(
      `Failed to sync user profile: ${userError.message}`,
      500,
      'DB_USER_SYNC_ERROR'
    );
  }

  const { data: scanRow, error: scanError } = await client
    .from('email_scans')
    .insert(scanInsert)
    .select('id, investigation_id')
    .single();

  if (scanError || !scanRow) {
    const isDuplicate = scanError?.code === '23505';
    throw new AppError(
      `Failed to persist email scan: ${scanError?.message || 'Unknown error'}`,
      isDuplicate ? 409 : 500,
      isDuplicate ? 'DB_DUPLICATE_INVESTIGATION' : 'DB_SCAN_INSERT_ERROR'
    );
  }

  const scanId = scanRow.id;
  try {
    // 3. email_headers
    const headersRes = await client.from('email_headers').insert({
      scan_id: scanId,
      user_id: user.id,
      ...headersInsert,
    });
    if (headersRes?.error) {
      throw new AppError(
        `Failed to persist email headers: ${headersRes.error.message}`,
        500,
        'DB_HEADERS_INSERT_ERROR'
      );
    }

    // 4. url_analysis
    if (urlInserts.length > 0) {
      const urlsRes = await client.from('url_analysis').insert(
        urlInserts.map((u) => ({ scan_id: scanId, user_id: user.id, ...u }))
      );
      if (urlsRes?.error) {
        throw new AppError(
          `Failed to persist URL analysis: ${urlsRes.error.message}`,
          500,
          'DB_URL_INSERT_ERROR'
        );
      }
    }

    // 5. threat_findings
    if (findingInserts.length > 0) {
      const findingsRes = await client.from('threat_findings').insert(
        findingInserts.map((f) => ({ scan_id: scanId, user_id: user.id, ...f }))
      );
      if (findingsRes?.error) {
        throw new AppError(
          `Failed to persist threat findings: ${findingsRes.error.message}`,
          500,
          'DB_FINDINGS_INSERT_ERROR'
        );
      }
    }

    // 6. forensic_reports
    const reportRes = await client.from('forensic_reports').insert({
      scan_id: scanId,
      user_id: user.id,
      ...reportInsert,
    });
    if (reportRes?.error) {
      throw new AppError(
        `Failed to persist forensic report: ${reportRes.error.message}`,
        500,
        'DB_REPORT_INSERT_ERROR'
      );
    }
  } catch (childError) {
    // Compensating cleanup removes partial parent row (cascades to any inserted children)
    try {
      const delOp = client.from('email_scans').delete?.();
      if (delOp) {
        await delOp.eq('id', scanId).eq('user_id', user.id);
      }
    } catch (rollbackErr) {
      console.error('[MailSentinel Persistence Rollback Failed]', scanId, rollbackErr);
    }
    throw childError;
  }

  return {
    persisted: true,
    scanId,
    investigationId: scanRow.investigation_id || scanResult.investigationId,
    investigationStatus: initialStatus,
    atomicMode: 'compensating-rollback',
    savedCounts: {
      email_scans: 1,
      email_headers: 1,
      url_analysis: urlInserts.length,
      threat_findings: findingInserts.length,
      forensic_reports: 1,
    },
  };
}

/**
 * Queries paginated, filtered email investigations strictly scoped to userId.
 */
export async function listEmailAnalyses(
  {
    userId,
    page = 1,
    limit = 10,
    search = '',
    classification = '',
    minRiskScore = null,
    maxRiskScore = null,
    dateFrom = '',
    dateTo = '',
  } = {},
  clientOverride = null
) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError(
      'Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in backend/.env.',
      503,
      'DATABASE_NOT_CONFIGURED'
    );
  }
  if (!userId) {
    throw new AppError('User ID is required.', 401, 'UNAUTHORIZED');
  }

  const safePage = Math.max(1, Number(page) || 1);
  const safeLimit = Math.min(50, Math.max(1, Number(limit) || 10));
  const from = (safePage - 1) * safeLimit;
  const to = from + safeLimit - 1;

  let query = client
    .from('email_scans')
    .select(
      'id, investigation_id, file_name, sender, recipient, subject, risk_score, risk_category, ai_classification, investigation_status, scanned_at, created_at',
      { count: 'exact' }
    )
    .eq('user_id', userId)
    .order('scanned_at', { ascending: false })
    .range(from, to);

  if (search && search.trim()) {
    const term = sanitizePostgrestSearchTerm(search);
    if (term) {
      query = query.or(
        `investigation_id.ilike.%${term}%,subject.ilike.%${term}%,sender.ilike.%${term}%`
      );
    }
  }

  if (classification && classification !== 'ALL') {
    const upper = classification.toUpperCase();
    if (['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(upper)) {
      query = query.eq('risk_category', upper);
    } else if (['SAFE', 'SUSPICIOUS', 'PHISHING'].includes(upper)) {
      query = query.eq('ai_classification', upper);
    }
  }

  if (minRiskScore !== null && minRiskScore !== '' && !Number.isNaN(Number(minRiskScore))) {
    query = query.gte('risk_score', Math.max(0, Math.min(100, Number(minRiskScore))));
  }

  if (maxRiskScore !== null && maxRiskScore !== '' && !Number.isNaN(Number(maxRiskScore))) {
    query = query.lte('risk_score', Math.max(0, Math.min(100, Number(maxRiskScore))));
  }

  const fromIso = parseOptionalIsoDate(dateFrom, 'dateFrom', false);
  if (fromIso) {
    query = query.gte('scanned_at', fromIso);
  }

  const toIso = parseOptionalIsoDate(dateTo, 'dateTo', true);
  if (toIso) {
    query = query.lte('scanned_at', toIso);
  }

  const { data, count, error } = await query;
  if (error) {
    throw new AppError(
      `Failed to query investigation history: ${error.message}`,
      500,
      'DB_QUERY_ERROR'
    );
  }

  return {
    items: data || [],
    pagination: {
      page: safePage,
      limit: safeLimit,
      total: count || 0,
      totalPages: Math.max(1, Math.ceil((count || 0) / safeLimit)),
    },
  };
}

export async function getInvestigationById(
  userId,
  investigationId,
  clientOverride = null
) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }

  const { data: scan, error } = await client
    .from('email_scans')
    .select('*')
    .eq('user_id', userId)
    .eq('investigation_id', investigationId)
    .single();

  if (error || !scan) {
    throw new AppError(
      `Investigation ${investigationId} not found.`,
      404,
      'INVESTIGATION_NOT_FOUND'
    );
  }

  const [headersRes, urlsRes, findingsRes, notesRes, reportRes] = await Promise.all([
    client.from('email_headers').select('*').eq('scan_id', scan.id).eq('user_id', userId).maybeSingle(),
    client.from('url_analysis').select('*').eq('scan_id', scan.id).eq('user_id', userId),
    client.from('threat_findings').select('*').eq('scan_id', scan.id).eq('user_id', userId),
    client.from('analyst_notes').select('*').eq('scan_id', scan.id).eq('user_id', userId).order('updated_at', { ascending: false }).limit(1).maybeSingle(),
    client.from('forensic_reports').select('report_payload').eq('scan_id', scan.id).eq('user_id', userId).order('created_at', { ascending: false }).limit(1).maybeSingle(),
  ]);

  return {
    scan,
    headers: headersRes.data || null,
    urls: urlsRes.data || [],
    findings: findingsRes.data || [],
    analystNote: notesRes.data || null,
    reportPayload: reportRes.data?.report_payload || null,
  };
}

export async function getInvestigationHashRecord(
  userId,
  investigationId,
  clientOverride = null
) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');
  }

  const { data: scan, error } = await client
    .from('email_scans')
    .select('id, investigation_id, sha256_hash, hash_algorithm, file_name, file_size, scanned_at, chain_of_custody')
    .eq('user_id', userId)
    .eq('investigation_id', investigationId)
    .single();

  if (error || !scan) {
    throw new AppError(
      `Investigation ${investigationId} not found.`,
      404,
      'INVESTIGATION_NOT_FOUND'
    );
  }

  return scan;
}

export async function upsertAnalystNote(
  userId,
  investigationId,
  { noteText = '', investigationStatus = 'Open' },
  clientOverride = null,
  actorRole = 'analyst'
) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');
  }
  if (!['analyst', 'authority'].includes(actorRole)) {
    throw new AppError(
      'Only Cyber Officers or Authority personnel can update investigation status and analyst notes.',
      403,
      'FORBIDDEN_ROLE'
    );
  }

  const safeStatus = String(investigationStatus || 'Open');
  if (!ALLOWED_INVESTIGATION_STATUSES.has(safeStatus)) {
    throw new AppError(
      `Invalid investigation status "${safeStatus}".`,
      400,
      'INVALID_INVESTIGATION_STATUS'
    );
  }

  const safeNote = typeof noteText === 'string' ? noteText : '';
  if (safeNote.length > MAX_NOTE_LENGTH) {
    throw new AppError(
      `Analyst notes cannot exceed ${MAX_NOTE_LENGTH} characters.`,
      400,
      'NOTE_TOO_LONG'
    );
  }

  // Officers/Authority can update their own scans OR any user-reported / escalated case.
  let scanQuery = client
    .from('email_scans')
    .select('id, user_id, investigation_status, reported_to_officer, escalated_to_authority')
    .eq('investigation_id', investigationId);

  if (actorRole === 'analyst') {
    scanQuery = scanQuery.or(`user_id.eq.${userId},reported_to_officer.eq.true`);
  }

  const { data: scan, error: findErr } = await scanQuery.single();

  if (findErr || !scan) {
    throw new AppError(
      `Investigation ${investigationId} not found.`,
      404,
      'INVESTIGATION_NOT_FOUND'
    );
  }

  if (
    actorRole === 'authority' &&
    scan.user_id !== userId &&
    !scan.reported_to_officer &&
    !scan.escalated_to_authority
  ) {
    throw new AppError(
      `Investigation ${investigationId} not found.`,
      404,
      'INVESTIGATION_NOT_FOUND'
    );
  }

  const { error: statusErr } = await client
    .from('email_scans')
    .update({ investigation_status: safeStatus })
    .eq('id', scan.id);
  if (statusErr) {
    throw new AppError(statusErr.message, 500, 'DB_STATUS_UPDATE_ERROR');
  }

  const { data: existingNote } = await client
    .from('analyst_notes')
    .select('id')
    .eq('scan_id', scan.id)
    .order('updated_at', { ascending: false })
    .limit(1)
    .maybeSingle();

  if (existingNote?.id) {
    const { data, error } = await client
      .from('analyst_notes')
      .update({
        note_text: safeNote,
        investigation_status: safeStatus,
      })
      .eq('id', existingNote.id)
      .select('*')
      .single();

    if (error) throw new AppError(error.message, 500, 'DB_NOTE_UPDATE_ERROR');
    return data;
  }

  const { data, error } = await client
    .from('analyst_notes')
    .insert({
      scan_id: scan.id,
      user_id: scan.user_id,
      note_text: safeNote,
      investigation_status: safeStatus,
    })
    .select('*')
    .single();

  if (error) throw new AppError(error.message, 500, 'DB_NOTE_INSERT_ERROR');
  return data;
}

/**
 * Computes real dashboard telemetry strictly from the authenticated user's persisted scans.
 * Never fabricates metrics or activity entries.
 */
export async function getDashboardStats(userId, clientOverride = null) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');
  }

  const { data: scans, error } = await client
    .from('email_scans')
    .select(
      'id, investigation_id, subject, sender, risk_score, risk_category, ai_classification, investigation_status, sha256_hash, scanned_at'
    )
    .eq('user_id', userId)
    .order('scanned_at', { ascending: false });

  if (error) {
    throw new AppError(
      `Failed to compute dashboard metrics: ${error.message}`,
      500,
      'DB_STATS_ERROR'
    );
  }

  const rows = scans || [];
  const totalScanned = rows.length;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let phishingDetected = 0;

  for (const row of rows) {
    const cat = String(row.risk_category || 'LOW').toUpperCase();
    const aiCls = String(row.ai_classification || '').toUpperCase();

    if (cat === 'CRITICAL') criticalCount += 1;
    else if (cat === 'HIGH') highCount += 1;
    else if (cat === 'MEDIUM') mediumCount += 1;
    else lowCount += 1;

    if (aiCls === 'PHISHING' || cat === 'CRITICAL' || cat === 'HIGH') {
      phishingDetected += 1;
    }
  }

  const suspiciousEmails = mediumCount;
  const safeEmails = Math.max(0, totalScanned - phishingDetected - suspiciousEmails);
  const threatDetectionPct =
    totalScanned > 0
      ? Math.round(((phishingDetected + suspiciousEmails) / totalScanned) * 1000) / 10
      : 0;

  const distribution = [
    { label: 'Critical Risk (80–100)', count: criticalCount, color: '#ef4444' },
    { label: 'High Risk (60–79)', count: highCount, color: '#f97316' },
    { label: 'Medium Risk (30–59)', count: mediumCount, color: '#f59e0b' },
    { label: 'Low Risk (0–29)', count: lowCount, color: '#3b82f6' },
  ];

  const recentInvestigations = rows.slice(0, 6);
  const recentActivity = rows.slice(0, 5).map((row) => {
    const cat = String(row.risk_category || 'LOW').toUpperCase();
    const severity =
      cat === 'CRITICAL' || cat === 'HIGH'
        ? 'danger'
        : cat === 'MEDIUM'
          ? 'warning'
          : 'success';
    return {
      id: row.investigation_id,
      event: `${cat} scan recorded (${row.investigation_id})`,
      detail: `${row.subject || '(No Subject)'} — Score ${row.risk_score ?? 0}/100`,
      timestamp: row.scanned_at,
      severity,
    };
  });

  return {
    source: 'supabase',
    metrics: {
      totalScanned,
      phishingDetected,
      safeEmails,
      suspiciousEmails,
      threatDetectionPct,
    },
    distribution,
    recentInvestigations,
    recentActivity,
  };
}

/**
 * Extracts deduplicated real IOCs (URLs, domains, sender domains, relay IPs)
 * strictly from the authenticated user's stored investigations.
 */
export async function listThreatIntelIocs(
  { userId, search = '', limit = 100 } = {},
  clientOverride = null
) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'UNAUTHORIZED');
  }

  const [scansRes, urlsRes, headersRes] = await Promise.all([
    client
      .from('email_scans')
      .select('id, investigation_id, risk_category, scanned_at')
      .eq('user_id', userId),
    client
      .from('url_analysis')
      .select('scan_id, url, domain, protocol, risk_level, threat_intel_status, detection_reasons, source_of_evidence, created_at')
      .eq('user_id', userId),
    client
      .from('email_headers')
      .select('scan_id, sender_domain, reply_to_address, received_chain, created_at')
      .eq('user_id', userId),
  ]);

  if (scansRes.error || urlsRes.error || headersRes.error) {
    const msg = scansRes.error?.message || urlsRes.error?.message || headersRes.error?.message;
    throw new AppError(`Failed to query threat intelligence indicators: ${msg}`, 500, 'DB_IOC_ERROR');
  }

  const scanMap = new Map((scansRes.data || []).map((s) => [s.id, s]));
  const iocMap = new Map();

  const recordIoc = ({ indicator, type, threatType, status, source, scanId, timestamp }) => {
    const key = `${type}:${String(indicator || '').toLowerCase()}`;
    if (!indicator || !scanId) return;
    const scan = scanMap.get(scanId);
    const invId = scan?.investigation_id || null;
    const ts = scan?.scanned_at || timestamp || null;

    const existing = iocMap.get(key);
    if (!existing) {
      iocMap.set(key, {
        id: key,
        indicator,
        type,
        threatType,
        status,
        source,
        occurrences: invId ? 1 : 0,
        investigationIds: invId ? [invId] : [],
        firstSeen: ts,
        lastSeen: ts,
      });
      return;
    }

    if (invId && !existing.investigationIds.includes(invId)) {
      existing.investigationIds.push(invId);
      existing.occurrences = existing.investigationIds.length;
    }
    if (status === 'Malicious' || (status === 'High Risk' && existing.status !== 'Malicious')) {
      existing.status = status;
      existing.threatType = threatType;
    }
    if (ts && (!existing.firstSeen || ts < existing.firstSeen)) existing.firstSeen = ts;
    if (ts && (!existing.lastSeen || ts > existing.lastSeen)) existing.lastSeen = ts;
  };

  for (const u of urlsRes.data || []) {
    const tiStatus = String(u.threat_intel_status || 'unavailable').toLowerCase();
    const risk = String(u.risk_level || 'safe').toLowerCase();
    const mappedStatus =
      tiStatus === 'malicious'
        ? 'Malicious'
        : risk === 'critical' || risk === 'high'
          ? 'High Risk'
          : risk === 'medium'
            ? 'Suspicious'
            : tiStatus === 'not-listed'
              ? 'Not Listed'
              : 'Observed';

    const threatType =
      tiStatus === 'malicious'
        ? 'URLhaus Malicious URL'
        : Array.isArray(u.detection_reasons) && u.detection_reasons.length > 0
          ? u.detection_reasons[0]
          : 'Extracted Email URL';

    recordIoc({
      indicator: u.url,
      type: 'URL',
      threatType,
      status: mappedStatus,
      source: Array.isArray(u.source_of_evidence) ? u.source_of_evidence.join(', ') : 'url-analysis',
      scanId: u.scan_id,
      timestamp: u.created_at,
    });

    if (u.domain) {
      recordIoc({
        indicator: u.domain,
        type: 'Domain',
        threatType: tiStatus === 'malicious' ? 'Malicious URL Domain' : 'URL Host Domain',
        status: mappedStatus,
        source: tiStatus === 'malicious' ? 'urlhaus-api' : 'url-structure-analysis',
        scanId: u.scan_id,
        timestamp: u.created_at,
      });
    }
  }

  for (const h of headersRes.data || []) {
    if (h.sender_domain) {
      const scan = scanMap.get(h.scan_id);
      const cat = String(scan?.risk_category || 'LOW').toUpperCase();
      recordIoc({
        indicator: h.sender_domain,
        type: 'Sender Domain',
        threatType: 'Observed From Domain',
        status: cat === 'CRITICAL' || cat === 'HIGH' ? 'High Risk' : cat === 'MEDIUM' ? 'Suspicious' : 'Observed',
        source: 'email-headers',
        scanId: h.scan_id,
        timestamp: h.created_at,
      });
    }

    const hops = Array.isArray(h.received_chain) ? h.received_chain : [];
    for (const hop of hops) {
      if (!hop?.ip) continue;
      const ipCat = hop.ipClassification?.category || 'unknown';
      const version = hop.ipClassification?.version === 6 ? 'IPv6' : 'IPv4';
      recordIoc({
        indicator: hop.ip,
        type: version,
        threatType: `Observed Relay IP (${ipCat})`,
        status: ipCat === 'public' ? 'Observed' : `Non-Public (${ipCat})`,
        source: `received-header:${hop.trustStatus || 'unverified-boundary'}`,
        scanId: h.scan_id,
        timestamp: hop.timestamp || h.created_at,
      });
    }
  }

  const STATUS_PRIORITY = { Malicious: 5, 'High Risk': 4, Suspicious: 3, Observed: 2, 'Not Listed': 1 };
  let items = [...iocMap.values()].sort((a, b) => {
    const pDiff = (STATUS_PRIORITY[b.status] || 0) - (STATUS_PRIORITY[a.status] || 0);
    if (pDiff !== 0) return pDiff;
    return b.occurrences - a.occurrences;
  });

  const q = String(search || '').trim().toLowerCase();
  if (q) {
    items = items.filter(
      (i) =>
        i.indicator.toLowerCase().includes(q) ||
        i.type.toLowerCase().includes(q) ||
        i.threatType.toLowerCase().includes(q) ||
        i.status.toLowerCase().includes(q)
    );
  }

  const safeLimit = Math.min(200, Math.max(1, Number(limit) || 100));
  return {
    source: 'supabase',
    total: items.length,
    items: items.slice(0, safeLimit),
  };
}
