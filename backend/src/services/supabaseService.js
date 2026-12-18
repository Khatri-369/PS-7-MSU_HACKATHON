import { getSupabaseClient } from '../config/supabase.js';
import { isSupabaseConfigured } from '../config/env.js';
import { AppError } from '../middleware/errorHandler.js';

export function getDatabaseStatus() {
  return {
    configured: isSupabaseConfigured(),
    connected: Boolean(getSupabaseClient()),
  };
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
 * Attachments are never stored; only filenames metadata is saved.
 */
export async function saveScanToDatabase(user, scanResult, clientOverride = null) {
  const client = clientOverride || getSupabaseClient();
  if (!client || !user?.id) return { persisted: false };

  // Ensure user profile row exists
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
    investigation_status: 'Open',
    scanned_at: scanResult.scannedAt || new Date().toISOString(),
  };

  const { data: scanRow, error: scanError } = await client
    .from('email_scans')
    .insert(scanInsert)
    .select('id, investigation_id')
    .single();

  if (scanError || !scanRow) {
    throw new AppError(
      `Failed to persist email scan: ${scanError?.message || 'Unknown error'}`,
      500,
      'DB_SCAN_INSERT_ERROR'
    );
  }

  const scanId = scanRow.id;
  const ext = scanResult.headerForensics?.extracted || {};
  const auth = scanResult.headerForensics?.authentication || {};

  // 3. email_headers
  await client.from('email_headers').insert({
    scan_id: scanId,
    user_id: user.id,
    from_address: ext.fromAddress || null,
    reply_to_address: ext.replyToAddress || null,
    return_path: ext.returnPath || null,
    sender_domain: ext.senderDomain || null,
    message_id_domain: ext.messageIdDomain || null,
    spf_status: auth.spf?.status || 'UNKNOWN',
    dkim_status: auth.dkim?.status || 'UNKNOWN',
    dmarc_status: auth.dmarc?.status || 'UNKNOWN',
    received_chain: ext.receivedChain || [],
  });

  // 4. url_analysis
  const urlResults = scanResult.urlIntelligence?.results || [];
  if (urlResults.length > 0) {
    await client.from('url_analysis').insert(
      urlResults.map((u) => ({
        scan_id: scanId,
        user_id: user.id,
        url: u.url,
        domain: u.domain,
        protocol: u.protocol,
        risk_level: u.riskLevel,
        threat_intel_status: u.threatIntel?.status || 'unavailable',
        threat_intel_details: u.threatIntel || {},
        detection_reasons: u.detectionReasons || [],
        source_of_evidence: u.sourceOfEvidence || [],
      }))
    );
  }

  // 5. threat_findings
  const scoreReasons = scanResult.threatScore?.breakdown?.reasons || [];
  if (scoreReasons.length > 0) {
    await client.from('threat_findings').insert(
      scoreReasons.map((r) => ({
        scan_id: scanId,
        user_id: user.id,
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
      }))
    );
  }

  // 6. forensic_reports
  await client.from('forensic_reports').insert({
    scan_id: scanId,
    user_id: user.id,
    report_title: `${scanResult.investigationId} - ${scanResult.subject || 'Email Scan'}`,
    risk_score: scanResult.threatScore?.riskScore ?? 0,
    risk_category: scanResult.threatScore?.riskCategory || 'LOW',
    report_payload: {
      analystExplanation: scanResult.threatScore?.analystExplanation || '',
      epistemicNote: scanResult.headerForensics?.summary?.epistemicNote || '',
    },
  });

  return { persisted: true, scanId };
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
    const term = search.trim();
    query = query.or(
      `investigation_id.ilike.%${term}%,subject.ilike.%${term}%,sender.ilike.%${term}%`
    );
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
    query = query.gte('risk_score', Number(minRiskScore));
  }

  if (maxRiskScore !== null && maxRiskScore !== '' && !Number.isNaN(Number(maxRiskScore))) {
    query = query.lte('risk_score', Number(maxRiskScore));
  }

  if (dateFrom) {
    query = query.gte('scanned_at', new Date(dateFrom).toISOString());
  }

  if (dateTo) {
    const endOfDay = new Date(dateTo);
    endOfDay.setUTCHours(23, 59, 59, 999);
    query = query.lte('scanned_at', endOfDay.toISOString());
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

  const [headersRes, urlsRes, findingsRes, notesRes] = await Promise.all([
    client.from('email_headers').select('*').eq('scan_id', scan.id).eq('user_id', userId).maybeSingle(),
    client.from('url_analysis').select('*').eq('scan_id', scan.id).eq('user_id', userId),
    client.from('threat_findings').select('*').eq('scan_id', scan.id).eq('user_id', userId),
    client.from('analyst_notes').select('*').eq('scan_id', scan.id).eq('user_id', userId).order('updated_at', { ascending: false }).limit(1).maybeSingle(),
  ]);

  return {
    scan,
    headers: headersRes.data || null,
    urls: urlsRes.data || [],
    findings: findingsRes.data || [],
    analystNote: notesRes.data || null,
  };
}

export async function upsertAnalystNote(
  userId,
  investigationId,
  { noteText = '', investigationStatus = 'Open' },
  clientOverride = null
) {
  const client = clientOverride || getSupabaseClient();
  if (!client) {
    throw new AppError('Supabase is not configured.', 503, 'DATABASE_NOT_CONFIGURED');
  }

  const { data: scan, error: findErr } = await client
    .from('email_scans')
    .select('id')
    .eq('user_id', userId)
    .eq('investigation_id', investigationId)
    .single();

  if (findErr || !scan) {
    throw new AppError(
      `Investigation ${investigationId} not found.`,
      404,
      'INVESTIGATION_NOT_FOUND'
    );
  }

  await client
    .from('email_scans')
    .update({ investigation_status: investigationStatus })
    .eq('id', scan.id)
    .eq('user_id', userId);

  const { data: existingNote } = await client
    .from('analyst_notes')
    .select('id')
    .eq('scan_id', scan.id)
    .eq('user_id', userId)
    .maybeSingle();

  if (existingNote?.id) {
    const { data, error } = await client
      .from('analyst_notes')
      .update({
        note_text: noteText,
        investigation_status: investigationStatus,
      })
      .eq('id', existingNote.id)
      .eq('user_id', userId)
      .select('*')
      .single();

    if (error) throw new AppError(error.message, 500, 'DB_NOTE_UPDATE_ERROR');
    return data;
  }

  const { data, error } = await client
    .from('analyst_notes')
    .insert({
      scan_id: scan.id,
      user_id: userId,
      note_text: noteText,
      investigation_status: investigationStatus,
    })
    .select('*')
    .single();

  if (error) throw new AppError(error.message, 500, 'DB_NOTE_INSERT_ERROR');
  return data;
}
