import env, { isAiConfigured } from '../config/env.js';
import { AppError } from '../middleware/errorHandler.js';

/**
 * Service wrapper for external AI threat-analysis API calls.
 * Reads credentials strictly from environment variables.
 */
export function getAiServiceStatus() {
  return {
    configured: isAiConfigured(),
    model: env.ai.model,
  };
}

export async function analyzeEmailWithAi(_emailPayload) {
  if (!isAiConfigured()) {
    throw new AppError(
      'AI API key is not configured. Set AI_API_KEY in backend/.env.',
      503,
      'AI_NOT_CONFIGURED'
    );
  }

  throw new AppError(
    'AI email threat analysis engine is scaffolded and pending implementation.',
    501,
    'NOT_IMPLEMENTED'
  );
}
