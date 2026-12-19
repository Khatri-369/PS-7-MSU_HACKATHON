-- MailSentinel – Safe, Ordered, Idempotent Initial Schema Bootstrap
-- Includes base schema (7 tables, FKs, indexes, triggers, RLS) + Phase 1 Chain of Custody.
--
-- Safety guarantees:
--   - Preserves existing Supabase Auth (references auth.users(id), never modifies auth.*).
--   - No DROP, TRUNCATE, DELETE, or destructive ALTER statements.
--   - Safe to run in Supabase SQL Editor on a fresh database or one with partial tables.
--   - Wrapped in a transaction (BEGIN / COMMIT) for atomic execution.

BEGIN;

-- ============================================================================
-- 0. Extensions & Reusable Trigger Function
-- ============================================================================
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$;

-- ============================================================================
-- 1. public.users (linked to Supabase Auth auth.users)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.users (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT,
  role TEXT NOT NULL DEFAULT 'analyst',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 2. public.email_scans (Core investigations + Phase 1 Chain of Custody)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.email_scans (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  investigation_id TEXT NOT NULL UNIQUE,
  file_name TEXT NOT NULL,
  file_size INTEGER NOT NULL DEFAULT 0,
  sender TEXT,
  recipient TEXT,
  reply_to TEXT,
  subject TEXT,
  email_date TIMESTAMPTZ,
  message_id TEXT,
  body_preview TEXT, -- Masked/truncated preview; raw .eml and attachments are never stored
  attachment_filenames JSONB NOT NULL DEFAULT '[]'::jsonb,
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_category TEXT NOT NULL DEFAULT 'LOW',
  ai_classification TEXT,
  ai_confidence INTEGER,
  ai_summary TEXT,
  investigation_status TEXT NOT NULL DEFAULT 'Open',
  sha256_hash TEXT,
  hash_algorithm TEXT NOT NULL DEFAULT 'SHA-256',
  upload_timestamp TIMESTAMPTZ,
  parser_version TEXT,
  ai_model TEXT,
  url_intel_timestamp TIMESTAMPTZ,
  analysis_status TEXT NOT NULL DEFAULT 'completed',
  chain_of_custody JSONB NOT NULL DEFAULT '{}'::jsonb,
  scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Ensure Phase 1 Chain of Custody columns exist even if email_scans was created earlier
ALTER TABLE public.email_scans
  ADD COLUMN IF NOT EXISTS sha256_hash TEXT,
  ADD COLUMN IF NOT EXISTS hash_algorithm TEXT NOT NULL DEFAULT 'SHA-256',
  ADD COLUMN IF NOT EXISTS upload_timestamp TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS parser_version TEXT,
  ADD COLUMN IF NOT EXISTS ai_model TEXT,
  ADD COLUMN IF NOT EXISTS url_intel_timestamp TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS analysis_status TEXT NOT NULL DEFAULT 'completed',
  ADD COLUMN IF NOT EXISTS chain_of_custody JSONB NOT NULL DEFAULT '{}'::jsonb;

-- ============================================================================
-- 3. public.email_headers
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.email_headers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  from_address TEXT,
  reply_to_address TEXT,
  return_path TEXT,
  sender_domain TEXT,
  message_id_domain TEXT,
  spf_status TEXT NOT NULL DEFAULT 'UNKNOWN',
  dkim_status TEXT NOT NULL DEFAULT 'UNKNOWN',
  dmarc_status TEXT NOT NULL DEFAULT 'UNKNOWN',
  received_chain JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 4. public.url_analysis
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.url_analysis (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  domain TEXT,
  protocol TEXT,
  risk_level TEXT NOT NULL DEFAULT 'safe',
  threat_intel_status TEXT NOT NULL DEFAULT 'unavailable',
  threat_intel_details JSONB NOT NULL DEFAULT '{}'::jsonb,
  detection_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  source_of_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 5. public.threat_findings
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.threat_findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  evidence_type TEXT NOT NULL,
  points INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL,
  evidence TEXT,
  explanation TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 6. public.forensic_reports
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.forensic_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  report_title TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  risk_category TEXT NOT NULL DEFAULT 'LOW',
  report_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 7. public.analyst_notes
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.analyst_notes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  note_text TEXT NOT NULL DEFAULT '',
  investigation_status TEXT NOT NULL DEFAULT 'Open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================================
-- 8. Indexes (including Phase 1 SHA-256 partial index)
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_email_scans_user_scanned
  ON public.email_scans(user_id, scanned_at DESC);

CREATE INDEX IF NOT EXISTS idx_email_scans_risk_category
  ON public.email_scans(user_id, risk_category);

CREATE INDEX IF NOT EXISTS idx_email_scans_risk_score
  ON public.email_scans(user_id, risk_score);

CREATE INDEX IF NOT EXISTS idx_email_scans_user_sha256
  ON public.email_scans(user_id, sha256_hash)
  WHERE sha256_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_email_headers_scan_id
  ON public.email_headers(scan_id);

CREATE INDEX IF NOT EXISTS idx_url_analysis_scan_id
  ON public.url_analysis(scan_id);

CREATE INDEX IF NOT EXISTS idx_threat_findings_scan_id
  ON public.threat_findings(scan_id);

CREATE INDEX IF NOT EXISTS idx_forensic_reports_scan_id
  ON public.forensic_reports(scan_id);

CREATE INDEX IF NOT EXISTS idx_analyst_notes_scan_id
  ON public.analyst_notes(scan_id);

-- ============================================================================
-- 9. Idempotent updated_at Triggers (no DROP statements)
-- ============================================================================
DO $$
DECLARE
  tbl TEXT;
  trg_name TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'users',
    'email_scans',
    'email_headers',
    'url_analysis',
    'threat_findings',
    'forensic_reports',
    'analyst_notes'
  ]
  LOOP
    trg_name := 'trg_' || tbl || '_updated_at';
    IF NOT EXISTS (
      SELECT 1
      FROM pg_trigger t
      JOIN pg_class c ON c.oid = t.tgrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE t.tgname = trg_name
        AND c.relname = tbl
        AND n.nspname = 'public'
        AND NOT t.tgisinternal
    ) THEN
      EXECUTE format(
        'CREATE TRIGGER %I BEFORE UPDATE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();',
        trg_name,
        tbl
      );
    END IF;
  END LOOP;
END;
$$;

-- ============================================================================
-- 10. Row Level Security (RLS) & Idempotent Policies
-- ============================================================================
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.email_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.email_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.url_analysis ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.forensic_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analyst_notes ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  -- users policies (scoped to auth.uid() = id)
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'users' AND policyname = 'users_select_own'
  ) THEN
    CREATE POLICY users_select_own ON public.users
      FOR SELECT USING (auth.uid() = id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'users' AND policyname = 'users_insert_own'
  ) THEN
    CREATE POLICY users_insert_own ON public.users
      FOR INSERT WITH CHECK (auth.uid() = id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'users' AND policyname = 'users_update_own'
  ) THEN
    CREATE POLICY users_update_own ON public.users
      FOR UPDATE USING (auth.uid() = id) WITH CHECK (auth.uid() = id);
  END IF;

  -- Investigation table policies (scoped to auth.uid() = user_id)
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'email_scans' AND policyname = 'email_scans_own_all'
  ) THEN
    CREATE POLICY email_scans_own_all ON public.email_scans
      FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'email_headers' AND policyname = 'email_headers_own_all'
  ) THEN
    CREATE POLICY email_headers_own_all ON public.email_headers
      FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'url_analysis' AND policyname = 'url_analysis_own_all'
  ) THEN
    CREATE POLICY url_analysis_own_all ON public.url_analysis
      FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'threat_findings' AND policyname = 'threat_findings_own_all'
  ) THEN
    CREATE POLICY threat_findings_own_all ON public.threat_findings
      FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'forensic_reports' AND policyname = 'forensic_reports_own_all'
  ) THEN
    CREATE POLICY forensic_reports_own_all ON public.forensic_reports
      FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public' AND tablename = 'analyst_notes' AND policyname = 'analyst_notes_own_all'
  ) THEN
    CREATE POLICY analyst_notes_own_all ON public.analyst_notes
      FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
  END IF;
END;
$$;

COMMIT;
