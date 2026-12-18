import { Router } from 'express';
import {
  analyzeEmailAiEndpoint,
  getInvestigationDetail,
  getRecentAnalyses,
  previewParsedEmail,
  scanUploadedEmail,
  updateInvestigationNote,
} from '../controllers/emailController.js';
import { optionalAuth, requireAuth } from '../middleware/authMiddleware.js';
import { uploadEmlMiddleware } from '../middleware/uploadMiddleware.js';
import { requireFields } from '../middleware/validateRequest.js';

const router = Router();

router.get('/', requireAuth, getRecentAnalyses);
router.get('/:investigationId', requireAuth, getInvestigationDetail);
router.put('/:investigationId/notes', requireAuth, updateInvestigationNote);

router.post('/scan', optionalAuth, uploadEmlMiddleware, scanUploadedEmail);
router.post('/analyze-ai', requireFields(['subject']), analyzeEmailAiEndpoint);
router.post('/parse-preview', requireFields(['rawEmail']), previewParsedEmail);

export default router;
