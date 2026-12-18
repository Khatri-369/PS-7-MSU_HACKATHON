import { Router } from 'express';
import {
  getRecentAnalyses,
  previewParsedEmail,
  scanUploadedEmail,
} from '../controllers/emailController.js';
import { uploadEmlMiddleware } from '../middleware/uploadMiddleware.js';
import { requireFields } from '../middleware/validateRequest.js';

const router = Router();

router.get('/', getRecentAnalyses);
router.post('/scan', uploadEmlMiddleware, scanUploadedEmail);
router.post('/parse-preview', requireFields(['rawEmail']), previewParsedEmail);

export default router;
