import { getSupabaseClient } from '../config/supabase.js';
import { isSupabaseConfigured } from '../config/env.js';
import { AppError } from '../middleware/errorHandler.js';

/**
 * Service wrapper for PostgreSQL persistence via Supabase.
 */
export function getDatabaseStatus() {
  return {
    configured: isSupabaseConfigured(),
    connected: Boolean(getSupabaseClient()),
  };
}

export async function listEmailAnalyses() {
  const client = getSupabaseClient();
  if (!client) {
    throw new AppError(
      'Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in backend/.env.',
      503,
      'DATABASE_NOT_CONFIGURED'
    );
  }

  throw new AppError(
    'Database query for email analyses is scaffolded and pending schema setup.',
    501,
    'NOT_IMPLEMENTED'
  );
}
