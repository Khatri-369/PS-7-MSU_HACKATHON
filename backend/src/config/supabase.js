import { createClient } from '@supabase/supabase-js';
import env, { isSupabaseConfigured } from './env.js';

let supabaseClient = null;

if (isSupabaseConfigured()) {
  supabaseClient = createClient(env.supabase.url, env.supabase.serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });
}

export function getSupabaseClient() {
  return supabaseClient;
}

export default supabaseClient;
