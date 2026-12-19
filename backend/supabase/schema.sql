-- MailSentinel – AI Email Threat Forensics
-- Supabase PostgreSQL Schema with Foreign Keys, Timestamps, Indexes, and RLS

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Reusable updated_at trigger function
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 1. users (linked to Supabase Auth auth.users)
CREATE TABLE IF NOT EXISTS public.users (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT,
  role TEXT NOT NULL DEFAULT 'analyst',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TRIGGER trg_users_updated_at
  BEFORE UPDATE ON public.users
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 2. email_scans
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

CREATE INDEX IF NOT EXISTS idx_email_scans_user_scanned
  ON public.email_scans(user_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_scans_risk_category
  ON public.email_scans(user_id, risk_category);
CREATE INDEX IF NOT EXISTS idx_email_scans_risk_score
  ON public.email_scans(user_id, risk_score);
CREATE INDEX IF NOT EXISTS idx_email_scans_user_sha256
  ON public.email_scans(user_id, sha256_hash)
  WHERE sha256_hash IS NOT NULL;

CREATE TRIGGER trg_email_scans_updated_at
  BEFORE UPDATE ON public.email_scans
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 3. email_headers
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

CREATE INDEX IF NOT EXISTS idx_email_headers_scan_id
  ON public.email_headers(scan_id);

CREATE TRIGGER trg_email_headers_updated_at
  BEFORE UPDATE ON public.email_headers
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 4. url_analysis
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

CREATE INDEX IF NOT EXISTS idx_url_analysis_scan_id
  ON public.url_analysis(scan_id);

CREATE TRIGGER trg_url_analysis_updated_at
  BEFORE UPDATE ON public.url_analysis
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 5. threat_findings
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

CREATE INDEX IF NOT EXISTS idx_threat_findings_scan_id
  ON public.threat_findings(scan_id);

CREATE TRIGGER trg_threat_findings_updated_at
  BEFORE UPDATE ON public.threat_findings
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 6. forensic_reports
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

CREATE INDEX IF NOT EXISTS idx_forensic_reports_scan_id
  ON public.forensic_reports(scan_id);

CREATE TRIGGER trg_forensic_reports_updated_at
  BEFORE UPDATE ON public.forensic_reports
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- 7. analyst_notes
CREATE TABLE IF NOT EXISTS public.analyst_notes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  note_text TEXT NOT NULL DEFAULT '',
  investigation_status TEXT NOT NULL DEFAULT 'Open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_analyst_notes_scan_id
  ON public.analyst_notes(scan_id);

CREATE TRIGGER trg_analyst_notes_updated_at
  BEFORE UPDATE ON public.analyst_notes
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

-- ============================================================================
-- Row Level Security (RLS): Users can only access their own investigations
-- ============================================================================

ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.email_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.email_headers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.url_analysis ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.forensic_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analyst_notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY users_select_own ON public.users
  FOR SELECT USING (auth.uid() = id);
CREATE POLICY users_insert_own ON public.users
  FOR INSERT WITH CHECK (auth.uid() = id);
CREATE POLICY users_update_own ON public.users
  FOR UPDATE USING (auth.uid() = id) WITH CHECK (auth.uid() = id);

CREATE POLICY email_scans_own_all ON public.email_scans
  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

CREATE POLICY email_headers_own_all ON public.email_headers
  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

CREATE POLICY url_analysis_own_all ON public.url_analysis
  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

CREATE POLICY threat_findings_own_all ON public.threat_findings
  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

CREATE POLICY forensic_reports_own_all ON public.forensic_reports
  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

CREATE POLICY analyst_notes_own_all ON public.analyst_notes
  FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
