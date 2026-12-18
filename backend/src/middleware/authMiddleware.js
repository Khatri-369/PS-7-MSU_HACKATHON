import { getSupabaseClient } from '../config/supabase.js';
import { AppError } from './errorHandler.js';

function extractBearerToken(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return '';
  return header.slice(7).trim();
}

export async function requireAuth(req, _res, next) {
  const client = getSupabaseClient();
  if (!client) {
    return next(
      new AppError(
        'Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in backend/.env.',
        503,
        'DATABASE_NOT_CONFIGURED'
      )
    );
  }

  const token = extractBearerToken(req);
  if (!token) {
    return next(
      new AppError(
        'Authentication required. Provide a valid Supabase Bearer token.',
        401,
        'UNAUTHORIZED'
      )
    );
  }

  try {
    const { data, error } = await client.auth.getUser(token);
    if (error || !data?.user) {
      return next(
        new AppError(
          'Invalid or expired authentication token.',
          401,
          'INVALID_TOKEN'
        )
      );
    }

    req.user = {
      id: data.user.id,
      email: data.user.email || '',
    };
    return next();
  } catch (err) {
    return next(
      new AppError(
        `Authentication verification failed: ${err.message}`,
        401,
        'AUTH_ERROR'
      )
    );
  }
}

export async function optionalAuth(req, _res, next) {
  const client = getSupabaseClient();
  const token = extractBearerToken(req);

  if (!client || !token) {
    req.user = null;
    return next();
  }

  try {
    const { data, error } = await client.auth.getUser(token);
    req.user =
      !error && data?.user
        ? { id: data.user.id, email: data.user.email || '' }
        : null;
  } catch {
    req.user = null;
  }

  return next();
}
