-- ============================================================
-- MailSentinel - Migration 004: Privacy & Retention Settings
-- ============================================================
-- Additive, non-destructive migration.
-- Preserves all existing tables, auth, and RLS policies.
-- ============================================================

BEGIN;

CREATE TABLE IF NOT EXISTS public.user_privacy_settings (
  user_id UUID PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  retention_days INTEGER NOT NULL DEFAULT 90
    CHECK (retention_days IN (30, 90, 180, 365)),
  mask_email_previews BOOLEAN NOT NULL DEFAULT true,
  store_body_preview BOOLEAN NOT NULL DEFAULT true,
  last_purge_at TIMESTAMPTZ,
  last_purge_count INTEGER NOT NULL DEFAULT 0 CHECK (last_purge_count >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_trigger t
    JOIN pg_class c ON c.oid = t.tgrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE t.tgname = 'trg_user_privacy_settings_updated_at'
      AND c.relname = 'user_privacy_settings'
      AND n.nspname = 'public'
      AND NOT t.tgisinternal
  ) THEN
    CREATE TRIGGER trg_user_privacy_settings_updated_at
      BEFORE UPDATE ON public.user_privacy_settings
      FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
  END IF;
END;
$$;

REVOKE ALL ON TABLE public.user_privacy_settings FROM anon;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.user_privacy_settings TO authenticated;
GRANT ALL ON TABLE public.user_privacy_settings TO service_role;

ALTER TABLE public.user_privacy_settings ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname = 'public'
      AND tablename = 'user_privacy_settings'
      AND policyname = 'user_privacy_settings_own_all'
  ) THEN
    CREATE POLICY user_privacy_settings_own_all ON public.user_privacy_settings
      FOR ALL TO authenticated
      USING ((SELECT auth.uid()) = user_id)
      WITH CHECK ((SELECT auth.uid()) = user_id);
  END IF;
END;
$$;

COMMIT;
