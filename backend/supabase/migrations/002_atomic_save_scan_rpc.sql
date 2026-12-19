-- MailSentinel Migration 002: Atomic Scan Persistence RPC
-- Provides a true single-transaction PostgreSQL function to save an email scan
-- and all child forensic records together (all-or-nothing commit/rollback).
--
-- Security:
--   - Executable ONLY by service_role (backend). Revoked from PUBLIC, anon, authenticated.
--   - Backend must verify the authenticated user JWT before passing p_user_id.
--   - Does not weaken RLS or alter existing tables/data.

CREATE OR REPLACE FUNCTION public.persist_email_scan(
  p_user_id UUID,
  p_user_email TEXT,
  p_scan JSONB,
  p_headers JSONB DEFAULT '{}'::jsonb,
  p_urls JSONB DEFAULT '[]'::jsonb,
  p_findings JSONB DEFAULT '[]'::jsonb,
  p_report JSONB DEFAULT '{}'::jsonb
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_scan_id UUID;
  v_investigation_id TEXT;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'Authenticated user ID is required';
  END IF;

  -- 1. Ensure public.users profile row exists
  INSERT INTO public.users (id, email)
  VALUES (p_user_id, COALESCE(NULLIF(p_user_email, ''), 'analyst@mailsentinel.local'))
  ON CONFLICT (id) DO NOTHING;

  -- 2. Insert main email_scans row
  INSERT INTO public.email_scans (
    user_id,
    investigation_id,
    file_name,
    file_size,
    sender,
    recipient,
    reply_to,
    subject,
    email_date,
    message_id,
    body_preview,
    attachment_filenames,
    risk_score,
    risk_category,
    ai_classification,
    ai_confidence,
    ai_summary,
    investigation_status,
    sha256_hash,
    hash_algorithm,
    upload_timestamp,
    parser_version,
    ai_model,
    url_intel_timestamp,
    analysis_status,
    chain_of_custody,
    scanned_at
  )
  VALUES (
    p_user_id,
    p_scan->>'investigation_id',
    COALESCE(p_scan->>'file_name', 'uploaded.eml'),
    COALESCE((p_scan->>'file_size')::INTEGER, 0),
    p_scan->>'sender',
    p_scan->>'recipient',
    p_scan->>'reply_to',
    COALESCE(p_scan->>'subject', '(No Subject)'),
    NULLIF(p_scan->>'email_date', '')::TIMESTAMPTZ,
    p_scan->>'message_id',
    p_scan->>'body_preview',
    COALESCE(p_scan->'attachment_filenames', '[]'::jsonb),
    COALESCE((p_scan->>'risk_score')::INTEGER, 0),
    COALESCE(p_scan->>'risk_category', 'LOW'),
    NULLIF(p_scan->>'ai_classification', ''),
    NULLIF(p_scan->>'ai_confidence', '')::INTEGER,
    p_scan->>'ai_summary',
    COALESCE(p_scan->>'investigation_status', 'Open'),
    NULLIF(p_scan->>'sha256_hash', ''),
    COALESCE(p_scan->>'hash_algorithm', 'SHA-256'),
    NULLIF(p_scan->>'upload_timestamp', '')::TIMESTAMPTZ,
    p_scan->>'parser_version',
    p_scan->>'ai_model',
    NULLIF(p_scan->>'url_intel_timestamp', '')::TIMESTAMPTZ,
    COALESCE(p_scan->>'analysis_status', 'completed'),
    COALESCE(p_scan->'chain_of_custody', '{}'::jsonb),
    COALESCE(NULLIF(p_scan->>'scanned_at', '')::TIMESTAMPTZ, NOW())
  )
  RETURNING id, investigation_id INTO v_scan_id, v_investigation_id;

  -- 3. Insert email_headers
  INSERT INTO public.email_headers (
    scan_id,
    user_id,
    from_address,
    reply_to_address,
    return_path,
    sender_domain,
    message_id_domain,
    spf_status,
    dkim_status,
    dmarc_status,
    received_chain
  )
  VALUES (
    v_scan_id,
    p_user_id,
    p_headers->>'from_address',
    p_headers->>'reply_to_address',
    p_headers->>'return_path',
    p_headers->>'sender_domain',
    p_headers->>'message_id_domain',
    COALESCE(p_headers->>'spf_status', 'UNKNOWN'),
    COALESCE(p_headers->>'dkim_status', 'UNKNOWN'),
    COALESCE(p_headers->>'dmarc_status', 'UNKNOWN'),
    COALESCE(p_headers->'received_chain', '[]'::jsonb)
  );

  -- 4. Insert url_analysis rows
  IF jsonb_typeof(p_urls) = 'array' AND jsonb_array_length(p_urls) > 0 THEN
    INSERT INTO public.url_analysis (
      scan_id,
      user_id,
      url,
      domain,
      protocol,
      risk_level,
      threat_intel_status,
      threat_intel_details,
      detection_reasons,
      source_of_evidence
    )
    SELECT
      v_scan_id,
      p_user_id,
      u->>'url',
      u->>'domain',
      u->>'protocol',
      COALESCE(u->>'risk_level', 'safe'),
      COALESCE(u->>'threat_intel_status', 'unavailable'),
      COALESCE(u->'threat_intel_details', '{}'::jsonb),
      COALESCE(u->'detection_reasons', '[]'::jsonb),
      COALESCE(u->'source_of_evidence', '[]'::jsonb)
    FROM jsonb_array_elements(p_urls) AS u;
  END IF;

  -- 5. Insert threat_findings rows
  IF jsonb_typeof(p_findings) = 'array' AND jsonb_array_length(p_findings) > 0 THEN
    INSERT INTO public.threat_findings (
      scan_id,
      user_id,
      rule_id,
      category,
      severity,
      evidence_type,
      points,
      title,
      evidence,
      explanation
    )
    SELECT
      v_scan_id,
      p_user_id,
      f->>'rule_id',
      f->>'category',
      f->>'severity',
      f->>'evidence_type',
      COALESCE((f->>'points')::INTEGER, 0),
      f->>'title',
      f->>'evidence',
      f->>'explanation'
    FROM jsonb_array_elements(p_findings) AS f;
  END IF;

  -- 6. Insert forensic_reports row
  INSERT INTO public.forensic_reports (
    scan_id,
    user_id,
    report_title,
    risk_score,
    risk_category,
    report_payload
  )
  VALUES (
    v_scan_id,
    p_user_id,
    COALESCE(p_report->>'report_title', v_investigation_id),
    COALESCE((p_report->>'risk_score')::INTEGER, 0),
    COALESCE(p_report->>'risk_category', 'LOW'),
    COALESCE(p_report->'report_payload', '{}'::jsonb)
  );

  RETURN jsonb_build_object(
    'scan_id', v_scan_id,
    'investigation_id', v_investigation_id
  );
END;
$$;

REVOKE EXECUTE ON FUNCTION public.persist_email_scan(UUID, TEXT, JSONB, JSONB, JSONB, JSONB, JSONB)
  FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.persist_email_scan(UUID, TEXT, JSONB, JSONB, JSONB, JSONB, JSONB)
  TO service_role;
