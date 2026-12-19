-- MailSentinel Migration 001: Digital Forensic Chain of Custody
-- Safe, idempotent upgrade preserving all existing rows and RLS policies.

ALTER TABLE public.email_scans
  ADD COLUMN IF NOT EXISTS sha256_hash TEXT,
  ADD COLUMN IF NOT EXISTS hash_algorithm TEXT NOT NULL DEFAULT 'SHA-256',
  ADD COLUMN IF NOT EXISTS upload_timestamp TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS parser_version TEXT,
  ADD COLUMN IF NOT EXISTS ai_model TEXT,
  ADD COLUMN IF NOT EXISTS url_intel_timestamp TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS analysis_status TEXT NOT NULL DEFAULT 'completed',
  ADD COLUMN IF NOT EXISTS chain_of_custody JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_email_scans_user_sha256
  ON public.email_scans(user_id, sha256_hash)
  WHERE sha256_hash IS NOT NULL;
