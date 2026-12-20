import { getSupabaseClient } from '../config/supabase.js';
import { AppError } from './errorHandler.js';

const VALID_ROLES = new Set(['user', 'analyst', 'authority']);

function extractBearerToken(req) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) return '';
  return header.slice(7).trim();
}

async function resolveUserRole(client, userId) {
  try {
    const { data, error } = await client
      .from('users')
      .select('role, full_name')
      .eq('id', userId)
      .maybeSingle();

    if (error || !data?.role || !VALID_ROLES.has(data.role)) {
      return { role: 'user', fullName: '' };
    }
    return {
      role: data.role,
      fullName: data.full_name || '',
    };
  } catch {
    return { role: 'user', fullName: '' };
  }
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

    const profile = await resolveUserRole(client, data.user.id);
    req.user = {
      id: data.user.id,
      email: data.user.email || '',
      role: profile.role,
      fullName: profile.fullName,
    };
    return next();
  } catch {
    return next(
      new AppError(
        'Authentication verification failed.',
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
    if (!error && data?.user) {
      const profile = await resolveUserRole(client, data.user.id);
      req.user = {
        id: data.user.id,
        email: data.user.email || '',
        role: profile.role,
        fullName: profile.fullName,
      };
    } else {
      req.user = null;
    }
  } catch {
    req.user = null;
  }

  return next();
}

/**
 * Enforces server-side RBAC using the role loaded from public.users (never frontend input).
 */
export function requireRole(...allowedRoles) {
  return (req, _res, next) => {
    if (!req.user?.id) {
      return next(new AppError('Authentication required.', 401, 'UNAUTHORIZED'));
    }
    if (!allowedRoles.includes(req.user.role)) {
      return next(
        new AppError(
          'Access denied. Your account role does not have permission for this panel.',
          403,
          'FORBIDDEN_ROLE'
        )
      );
    }
    return next();
  };
}
