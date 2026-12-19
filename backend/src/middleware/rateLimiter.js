import { AppError } from './errorHandler.js';

const MAX_TRACKED_KEYS = 5000;

/**
 * Creates a lightweight sliding-window in-memory rate limiter middleware.
 */
export function createRateLimiter({
  windowMs = 60000,
  maxRequests = 20,
  keyPrefix = 'global',
  message = 'Too many requests. Please wait before trying again.',
} = {}) {
  const hits = new Map();

  function pruneOldEntries(now) {
    if (hits.size < MAX_TRACKED_KEYS) return;
    for (const [k, timestamps] of hits.entries()) {
      const fresh = timestamps.filter((t) => now - t < windowMs);
      if (fresh.length === 0) {
        hits.delete(k);
      } else {
        hits.set(k, fresh);
      }
    }
    // Hard eviction fallback if map is still full
    if (hits.size >= MAX_TRACKED_KEYS) {
      const oldestKey = hits.keys().next().value;
      if (oldestKey !== undefined) hits.delete(oldestKey);
    }
  }

  return (req, res, next) => {
    const now = Date.now();
    const clientIp = req.ip || req.socket?.remoteAddress || 'unknown';
    const identity = req.user?.id ? `user:${req.user.id}` : `ip:${clientIp}`;
    const key = `${keyPrefix}:${identity}`;

    pruneOldEntries(now);

    const existing = hits.get(key) || [];
    const recent = existing.filter((ts) => now - ts < windowMs);

    if (recent.length >= maxRequests) {
      const retryAfterSec = Math.max(
        1,
        Math.ceil((windowMs - (now - recent[0])) / 1000)
      );
      res.set('Retry-After', String(retryAfterSec));
      return next(
        new AppError(message, 429, 'RATE_LIMIT_EXCEEDED', {
          retryAfterSeconds: retryAfterSec,
          limit: maxRequests,
          windowMs,
        })
      );
    }

    recent.push(now);
    hits.set(key, recent);
    res.set('X-RateLimit-Limit', String(maxRequests));
    res.set('X-RateLimit-Remaining', String(Math.max(0, maxRequests - recent.length)));
    return next();
  };
}
