-- MailSentinel Migration 003: 3-Panel Role-Based Workflow (user / analyst / authority),
-- Escalations, and Immutable Investigation Audit Logs
--
-- Safe, idempotent, non-destructive upgrade.
-- Does NOT drop, delete, truncate, or modify auth.* tables.

BEGIN;

-- 1. Constrain public.users.role to supported RBAC roles (keeps existing 'analyst' rows valid)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'chk_users_role_valid'
      AND conrelid = 'public.users'::regclass
  ) THEN
    ALTER TABLE public.users
      ADD CONSTRAINT chk_users_role_valid
      CHECK (role IN ('user', 'analyst', 'authority'));
  END IF;
END;
$$;

-- New public signups default to 'user' (least privilege); officers/authorities are promoted by DB admin.
ALTER TABLE public.users
  ALTER COLUMN role SET DEFAULT 'user';

-- 2. Workflow columns on public.email_scans
ALTER TABLE public.email_scans
  ADD COLUMN IF NOT EXISTS reported_to_officer BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS reported_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS reported_note TEXT,
  ADD COLUMN IF NOT EXISTS escalated_to_authority BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS escalated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS escalated_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS escalation_reason TEXT,
  ADD COLUMN IF NOT EXISTS department_decision TEXT,
  ADD COLUMN IF NOT EXISTS department_decision_note TEXT,
  ADD COLUMN IF NOT EXISTS department_decided_by UUID REFERENCES public.users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS department_decided_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_email_scans_reported_queue
  ON public.email_scans(reported_to_officer, scanned_at DESC)
  WHERE reported_to_officer = TRUE;

CREATE INDEX IF NOT EXISTS idx_email_scans_authority_queue
  ON public.email_scans(escalated_to_authority, escalated_at DESC)
  WHERE escalated_to_authority = TRUE;

-- 3. Immutable append-only audit log table
CREATE TABLE IF NOT EXISTS public.investigation_audit_logs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id UUID NOT NULL REFERENCES public.email_scans(id) ON DELETE CASCADE,
  actor_id UUID REFERENCES public.users(id) ON DELETE SET NULL,
  actor_email TEXT,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  previous_status TEXT,
  new_status TEXT,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_scan_created
  ON public.investigation_audit_logs(scan_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor
  ON public.investigation_audit_logs(actor_id);

-- 4. Explicit least-privilege grants & RLS (append-only for authenticated)
REVOKE ALL ON TABLE public.investigation_audit_logs FROM anon;
GRANT SELECT, INSERT ON TABLE public.investigation_audit_logs TO authenticated;
GRANT ALL ON TABLE public.investigation_audit_logs TO service_role;

ALTER TABLE public.investigation_audit_logs ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'investigation_audit_logs'
      AND policyname = 'audit_logs_select_own_scan'
  ) THEN
    CREATE POLICY audit_logs_select_own_scan ON public.investigation_audit_logs
      FOR SELECT TO authenticated
      USING (
        EXISTS (
          SELECT 1 FROM public.email_scans s
          WHERE s.id = investigation_audit_logs.scan_id
            AND s.user_id = (SELECT auth.uid())
        )
      );
  END IF;
END;
$$;

COMMIT;
