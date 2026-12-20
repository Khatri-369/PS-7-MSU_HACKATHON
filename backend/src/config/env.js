import dotenv from 'dotenv';

dotenv.config();

function parseCsvList(raw = '') {
  return raw
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

const env = Object.freeze({
  port: Number(process.env.PORT) || 5000,
  nodeEnv: process.env.NODE_ENV || 'development',
  corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:5173',
  supabase: {
    url: process.env.SUPABASE_URL || '',
    serviceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
    // Explicitly disabled in production so public deployments always enforce email confirmation.
    autoConfirmSignup:
      (process.env.NODE_ENV || 'development') !== 'production' &&
      process.env.AUTO_CONFIRM_SIGNUP === 'true',
  },
  ai: {
    apiKey: process.env.AI_API_KEY || '',
    model: process.env.AI_MODEL || 'gemini-3.5-flash-lite',
    apiUrl: process.env.AI_API_URL || '',
  },
  urlIntel: {
    urlhausAuthKey: process.env.URLHAUS_AUTH_KEY || '',
    enabled: process.env.URL_INTEL_ENABLED !== 'false',
    timeoutMs: Number(process.env.URL_INTEL_TIMEOUT_MS) || 4000,
  },
  ipIntel: {
    enabled: process.env.IP_INTEL_ENABLED !== 'false',
    providerUrl: process.env.IP_INTEL_PROVIDER_URL || '',
    timeoutMs: Number(process.env.IP_INTEL_TIMEOUT_MS) || 4000,
  },
  domainIntel: {
    enabled: process.env.DOMAIN_INTEL_ENABLED !== 'false',
    timeoutMs: Number(process.env.DOMAIN_INTEL_TIMEOUT_MS) || 3500,
  },
  security: {
    trustedMtaDomains: parseCsvList(process.env.TRUSTED_MTA_DOMAINS || ''),
    scanTimeoutMs: Number(process.env.SCAN_TIMEOUT_MS) || 25000,
    rateLimitWindowMs: Number(process.env.RATE_LIMIT_WINDOW_MS) || 60000,
    rateLimitScanMax: Number(process.env.RATE_LIMIT_SCAN_MAX) || 20,
    rateLimitAiMax: Number(process.env.RATE_LIMIT_AI_MAX) || 10,
    rateLimitPreviewMax: Number(process.env.RATE_LIMIT_PREVIEW_MAX) || 30,
    rateLimitVerifyMax: Number(process.env.RATE_LIMIT_VERIFY_MAX) || 20,
  },
});

export function isSupabaseConfigured() {
  return Boolean(env.supabase.url && env.supabase.serviceRoleKey);
}

export function isAiConfigured() {
  return Boolean(env.ai.apiKey);
}

export default env;
