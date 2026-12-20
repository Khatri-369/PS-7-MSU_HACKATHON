import { createClient } from '@supabase/supabase-js';
import env, { isSupabaseConfigured } from '../config/env.js';
import { getSupabaseClient } from '../config/supabase.js';
import { AppError } from '../middleware/errorHandler.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function createEphemeralAuthClient() {
  return createClient(env.supabase.url, env.supabase.serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });
}

function ensureConfigured() {
  const adminClient = getSupabaseClient();
  if (!isSupabaseConfigured() || !adminClient) {
    throw new AppError(
      'Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in backend/.env.',
      503,
      'DATABASE_NOT_CONFIGURED'
    );
  }
  return adminClient;
}

export async function registerUser(req, res, next) {
  try {
    const adminClient = ensureConfigured();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const fullName = String(req.body?.fullName || '').trim().slice(0, 120);

    if (!EMAIL_REGEX.test(email)) {
      throw new AppError('Please provide a valid email address.', 400, 'INVALID_EMAIL');
    }
    if (password.length < 8) {
      throw new AppError('Password must be at least 8 characters long.', 400, 'WEAK_PASSWORD');
    }

    const authClient = createEphemeralAuthClient();
    let user = null;
    let session = null;

    if (env.supabase.autoConfirmSignup) {
      // Local dev/demo mode ONLY (strictly disabled when NODE_ENV=production).
      const { data: created, error: createErr } = await adminClient.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        ...(fullName ? { user_metadata: { full_name: fullName } } : {}),
      });

      if (createErr) {
        const lowerMsg = String(createErr.message || '').toLowerCase();
        const isDuplicate =
          lowerMsg.includes('already') ||
          lowerMsg.includes('registered') ||
          lowerMsg.includes('exists');
        throw new AppError(
          createErr.message || 'Registration failed.',
          isDuplicate ? 409 : 400,
          'AUTH_REGISTER_ERROR'
        );
      }

      user = created?.user || null;
      const { data: signedIn, error: signInErr } = await authClient.auth.signInWithPassword({
        email,
        password,
      });
      if (signInErr) {
        throw new AppError(
          signInErr.message || 'Account created but auto sign-in failed.',
          500,
          'AUTH_SIGNIN_ERROR'
        );
      }
      session = signedIn?.session || null;
    } else {
      const { data, error } = await authClient.auth.signUp({
        email,
        password,
        options: {
          data: fullName ? { full_name: fullName } : undefined,
        },
      });

      if (error) {
        const status = error.message?.toLowerCase().includes('already') ? 409 : 400;
        throw new AppError(error.message || 'Registration failed.', status, 'AUTH_REGISTER_ERROR');
      }

      user = data?.user || null;
      session = data?.session || null;
    }

    if (user?.id) {
      // New public signups ALWAYS get least-privilege role 'user' (ignore any client-supplied role).
      const { error: profileErr } = await adminClient.from('users').upsert(
        {
          id: user.id,
          email: user.email || email,
          role: 'user',
          ...(fullName ? { full_name: fullName } : {}),
        },
        { onConflict: 'id', ignoreDuplicates: true }
      );
      if (profileErr) {
        console.error('[MailSentinel Auth] Failed to sync public.users on signup:', profileErr);
      }
    }

    res.status(201).json({
      success: true,
      data: {
        user: user ? { id: user.id, email: user.email || email, fullName, role: 'user' } : null,
        accessToken: session?.access_token || null,
        emailConfirmationRequired: !session,
        message: session
          ? 'Account created and signed in.'
          : 'Account created. Please confirm your email address in Supabase before signing in.',
      },
    });
  } catch (error) {
    next(error);
  }
}

export async function loginUser(req, res, next) {
  try {
    const adminClient = ensureConfigured();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!EMAIL_REGEX.test(email) || !password) {
      throw new AppError('Valid email and password are required.', 400, 'INVALID_CREDENTIALS');
    }

    // Ephemeral client prevents overwriting the singleton admin client's Authorization header.
    const authClient = createEphemeralAuthClient();
    const { data, error } = await authClient.auth.signInWithPassword({
      email,
      password,
    });

    if (error || !data?.session?.access_token || !data?.user) {
      throw new AppError(
        error?.message || 'Invalid email or password.',
        401,
        'INVALID_CREDENTIALS'
      );
    }

    // Ensure public.users row exists immediately upon sign-in without overwriting existing role.
    const { data: existingProfile } = await adminClient
      .from('users')
      .select('role, full_name')
      .eq('id', data.user.id)
      .maybeSingle();

    let resolvedRole = existingProfile?.role || 'user';
    let resolvedName = existingProfile?.full_name || '';

    if (!existingProfile) {
      const { error: profileErr } = await adminClient.from('users').insert({
        id: data.user.id,
        email: data.user.email || email,
        role: 'user',
      });
      if (profileErr) {
        console.error('[MailSentinel Auth] Failed to create public.users on login:', profileErr);
      }
    }

    res.status(200).json({
      success: true,
      data: {
        user: {
          id: data.user.id,
          email: data.user.email || email,
          fullName: resolvedName,
          role: resolvedRole,
        },
        accessToken: data.session.access_token,
        expiresAt: data.session.expires_at || null,
      },
    });
  } catch (error) {
    next(error);
  }
}

export function getCurrentUser(req, res) {
  res.status(200).json({
    success: true,
    data: {
      user: req.user,
    },
  });
}
