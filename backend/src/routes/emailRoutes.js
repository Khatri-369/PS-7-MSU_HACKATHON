import { Router } from 'express';
import env from '../config/env.js';
import {
  analyzeEmailAiEndpoint,
  getDashboardStatsEndpoint,
  getInvestigationDetail,
  getRecentAnalyses,
  getThreatIntelIocsEndpoint,
  previewParsedEmail,
  scanUploadedEmail,
  updateInvestigationNote,
  verifyInvestigationIntegrity,
  verifyUploadedIntegrity,
} from '../controllers/emailController.js';
import { optionalAuth, requireAuth } from '../middleware/authMiddleware.js';
import { createRateLimiter } from '../middleware/rateLimiter.js';
import { uploadEmlMiddleware } from '../middleware/uploadMiddleware.js';
import { requireFields } from '../middleware/validateRequest.js';

const router = Router();

const scanLimiter = createRateLimiter({
  windowMs: env.security.rateLimitWindowMs,
  maxRequests: env.security.rateLimitScanMax,
  keyPrefix: 'email-scan',
  message: 'Scan rate limit exceeded. Please wait before uploading another .eml file.',
});

const aiLimiter = createRateLimiter({
  windowMs: env.security.rateLimitWindowMs,
  maxRequests: env.security.rateLimitAiMax,
  keyPrefix: 'email-ai',
  message: 'AI analysis rate limit exceeded. Please retry shortly.',
});

const previewLimiter = createRateLimiter({
  windowMs: env.security.rateLimitWindowMs,
  maxRequests: env.security.rateLimitPreviewMax,
  keyPrefix: 'email-preview',
  message: 'Preview rate limit exceeded. Please retry shortly.',
});

const verifyLimiter = createRateLimiter({
  windowMs: env.security.rateLimitWindowMs,
  maxRequests: env.security.rateLimitVerifyMax,
  keyPrefix: 'email-verify',
  message: 'Integrity verification rate limit exceeded. Please retry shortly.',
});

router.get('/', requireAuth, getRecentAnalyses);
router.get('/dashboard/stats', requireAuth, getDashboardStatsEndpoint);
router.get('/intelligence/iocs', requireAuth, getThreatIntelIocsEndpoint);
router.post('/verify-integrity', optionalAuth, verifyLimiter, uploadEmlMiddleware, verifyUploadedIntegrity);
router.post('/scan', optionalAuth, scanLimiter, uploadEmlMiddleware, scanUploadedEmail);
router.post('/analyze-ai', requireAuth, aiLimiter, requireFields(['subject']), analyzeEmailAiEndpoint);
router.post('/parse-preview', previewLimiter, requireFields(['rawEmail']), previewParsedEmail);

router.get('/:investigationId', requireAuth, getInvestigationDetail);
router.put('/:investigationId/notes', requireAuth, updateInvestigationNote);
router.post(
  '/:investigationId/verify-integrity',
  requireAuth,
  verifyLimiter,
  uploadEmlMiddleware,
  verifyInvestigationIntegrity
);

export default router;
