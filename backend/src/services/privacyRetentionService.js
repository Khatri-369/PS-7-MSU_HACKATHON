import { getSupabaseClient } from '../config/supabase.js';
import { isSupabaseConfigured } from '../config/env.js';
import { AppError } from '../middleware/errorHandler.js';

export const ALLOWED_RETENTION_DAYS = new Set([30, 90, 180, 365]);

export const DEFAULT_PRIVACY_SETTINGS = {
  retentionDays: 90,
  maskEmailPreviews: true,
  storeBodyPreview: true,
  lastPurgeAt: null,
  lastPurgeCount: 0,
};

export function getDataRetentionPolicyDocumentation() {
  return [
    {
      dataType: 'Raw uploaded .eml files',
      retained: 'Never (deleted immediately after parsing)',
      storage: 'Temporary processing only',
    },
    {
      dataType: 'Uploaded email screenshots',
      retained: 'Never (deleted immediately after inspection)',
      storage: 'Temporary processing only',
    },
    {
      dataType: 'Email attachments',
      retained: 'Metadata filenames only (never executed or stored)',
      storage: 'Encrypted workspace storage',
    },
    {
      dataType: 'SHA-256 hash & Chain of Custody',
      retained: 'Per account retention window (30 / 90 / 180 / 365 days)',
      storage: 'Encrypted workspace storage',
    },
    {
      dataType: 'Headers, URL intel, threat findings & reports',
      retained: 'Per account retention window (removed together on purge)',
      storage: 'Encrypted workspace storage',
    },
    {
      dataType: 'Sensitive email previews & Reporter PII',
      retained: 'Masked when privacy masking is enabled or in Officer Queue',
      storage: 'Masked dynamically before display',
    },
  ];
}

export function validateRetentionDays(raw) {
  const num = Number(raw);
  if (!Number.isInteger(num) || !ALLOWED_RETENTION_DAYS.has(num)) {
    throw new AppError(
      'Retention window must be one of: 30, 90, 180, or 365 days.',
      400,
      'INVALID_RETENTION_DAYS'
    );
  }
  return num;
}

export function computeRetentionCutoffIso(retentionDays, nowMs = Date.now()) {
  const days = validateRetentionDays(retentionDays);
  return new Date(nowMs - days * 24 * 60 * 60 * 1000).toISOString();
}

function isMissingTableError(error) {
  const code = String(error?.code || '');
  const msg = String(error?.message || '');
  return code === '42P01' || code === 'PGRST205' || /user_privacy_settings/i.test(msg) && /not found|does not exist/i.test(msg);
}

export async function getUserPrivacySettings(userId) {
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'AUTH_REQUIRED');
  }
  if (!isSupabaseConfigured()) {
    throw new AppError('Supabase is not configured.', 503, 'SUPABASE_NOT_CONFIGURED');
  }

  const supabase = getSupabaseClient();
  const { data, error } = await supabase
    .from('user_privacy_settings')
    .select('retention_days, mask_email_previews, store_body_preview, last_purge_at, last_purge_count, updated_at')
    .eq('user_id', userId)
    .maybeSingle();

  if (error) {
    if (isMissingTableError(error)) {
      return {
        ...DEFAULT_PRIVACY_SETTINGS,
        persisted: false,
        migrationRequired: true,
        policy: getDataRetentionPolicyDocumentation(),
      };
    }
    throw new AppError(`Failed to load privacy settings: ${error.message}`, 500, 'DB_READ_ERROR');
  }

  if (!data) {
    return {
      ...DEFAULT_PRIVACY_SETTINGS,
      persisted: false,
      migrationRequired: false,
      policy: getDataRetentionPolicyDocumentation(),
    };
  }

  return {
    retentionDays: data.retention_days,
    maskEmailPreviews: Boolean(data.mask_email_previews),
    storeBodyPreview: Boolean(data.store_body_preview),
    lastPurgeAt: data.last_purge_at || null,
    lastPurgeCount: data.last_purge_count ?? 0,
    updatedAt: data.updated_at || null,
    persisted: true,
    migrationRequired: false,
    policy: getDataRetentionPolicyDocumentation(),
  };
}

export async function updateUserPrivacySettings(userId, payload = {}) {
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'AUTH_REQUIRED');
  }
  if (!isSupabaseConfigured()) {
    throw new AppError('Supabase is not configured.', 503, 'SUPABASE_NOT_CONFIGURED');
  }

  const retentionDays = validateRetentionDays(payload.retentionDays ?? DEFAULT_PRIVACY_SETTINGS.retentionDays);
  const maskEmailPreviews = Boolean(payload.maskEmailPreviews ?? true);
  const storeBodyPreview = Boolean(payload.storeBodyPreview ?? true);

  const supabase = getSupabaseClient();
  const { data, error } = await supabase
    .from('user_privacy_settings')
    .upsert(
      {
        user_id: userId,
        retention_days: retentionDays,
        mask_email_previews: maskEmailPreviews,
        store_body_preview: storeBodyPreview,
      },
      { onConflict: 'user_id' }
    )
    .select('retention_days, mask_email_previews, store_body_preview, last_purge_at, last_purge_count, updated_at')
    .single();

  if (error) {
    if (isMissingTableError(error)) {
      throw new AppError(
        'Database migration 004_privacy_retention_policies.sql must be applied in Supabase SQL Editor before saving privacy preferences.',
        503,
        'MIGRATION_REQUIRED'
      );
    }
    throw new AppError(`Failed to save privacy settings: ${error.message}`, 500, 'DB_WRITE_ERROR');
  }

  return {
    retentionDays: data.retention_days,
    maskEmailPreviews: Boolean(data.mask_email_previews),
    storeBodyPreview: Boolean(data.store_body_preview),
    lastPurgeAt: data.last_purge_at || null,
    lastPurgeCount: data.last_purge_count ?? 0,
    updatedAt: data.updated_at || null,
    persisted: true,
    migrationRequired: false,
    policy: getDataRetentionPolicyDocumentation(),
  };
}

export async function previewExpiredInvestigations(userId, rawRetentionDays) {
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'AUTH_REQUIRED');
  }
  if (!isSupabaseConfigured()) {
    throw new AppError('Supabase is not configured.', 503, 'SUPABASE_NOT_CONFIGURED');
  }

  const settings = rawRetentionDays
    ? { retentionDays: validateRetentionDays(rawRetentionDays) }
    : await getUserPrivacySettings(userId);
  const retentionDays = settings.retentionDays;
  const cutoffIso = computeRetentionCutoffIso(retentionDays);

  const supabase = getSupabaseClient();
  const { count, error } = await supabase
    .from('email_scans')
    .select('id', { count: 'exact', head: true })
    .eq('user_id', userId)
    .lt('scanned_at', cutoffIso);

  if (error) {
    throw new AppError(`Failed to preview expired investigations: ${error.message}`, 500, 'DB_READ_ERROR');
  }

  return {
    retentionDays,
    cutoffIso,
    expiredCount: count ?? 0,
  };
}

export async function purgeExpiredInvestigations(userId, rawRetentionDays) {
  if (!userId) {
    throw new AppError('Authentication required.', 401, 'AUTH_REQUIRED');
  }
  if (!isSupabaseConfigured()) {
    throw new AppError('Supabase is not configured.', 503, 'SUPABASE_NOT_CONFIGURED');
  }

  const settings = rawRetentionDays
    ? { retentionDays: validateRetentionDays(rawRetentionDays) }
    : await getUserPrivacySettings(userId);
  const retentionDays = settings.retentionDays;
  const cutoffIso = computeRetentionCutoffIso(retentionDays);
  const nowIso = new Date().toISOString();

  const supabase = getSupabaseClient();
  // Strictly scoped to userId; child tables cascade delete via ON DELETE CASCADE FK.
  const { data: deletedRows, error } = await supabase
    .from('email_scans')
    .delete()
    .eq('user_id', userId)
    .lt('scanned_at', cutoffIso)
    .select('id, investigation_id');

  if (error) {
    throw new AppError(`Failed to purge expired investigations: ${error.message}`, 500, 'DB_DELETE_ERROR');
  }

  const deletedCount = Array.isArray(deletedRows) ? deletedRows.length : 0;

  // Record purge telemetry if user_privacy_settings table is installed
  const { error: metaErr } = await supabase
    .from('user_privacy_settings')
    .upsert(
      {
        user_id: userId,
        retention_days: retentionDays,
        last_purge_at: nowIso,
        last_purge_count: deletedCount,
      },
      { onConflict: 'user_id' }
    );
  if (metaErr && !isMissingTableError(metaErr)) {
    console.warn('[MailSentinel] Could not update last_purge telemetry:', metaErr.message);
  }

  return {
    retentionDays,
    cutoffIso,
    deletedCount,
    deletedInvestigationIds: (deletedRows || []).map((r) => r.investigation_id),
    purgedAt: nowIso,
  };
}
