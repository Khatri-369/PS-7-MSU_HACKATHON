import dotenv from 'dotenv';

dotenv.config();

const env = Object.freeze({
  port: Number(process.env.PORT) || 5000,
  nodeEnv: process.env.NODE_ENV || 'development',
  corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:5173',
  supabase: {
    url: process.env.SUPABASE_URL || '',
    serviceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
  },
  ai: {
    apiKey: process.env.AI_API_KEY || '',
    model: process.env.AI_MODEL || 'gemini-2.5-flash',
    apiUrl: process.env.AI_API_URL || '',
  },
  urlIntel: {
    urlhausAuthKey: process.env.URLHAUS_AUTH_KEY || '',
    enabled: process.env.URL_INTEL_ENABLED !== 'false',
    timeoutMs: Number(process.env.URL_INTEL_TIMEOUT_MS) || 4000,
  },
});

export function isSupabaseConfigured() {
  return Boolean(env.supabase.url && env.supabase.serviceRoleKey);
}

export function isAiConfigured() {
  return Boolean(env.ai.apiKey);
}

export default env;
