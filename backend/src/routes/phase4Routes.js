import { Router } from 'express';
import {
  getPrivacyPolicy,
  getPrivacySettings,
  getRetentionPreview,
  postRetentionPurge,
  putPrivacySettings,
} from '../controllers/phase4Controller.js';
import { optionalAuth, requireAuth } from '../middleware/authMiddleware.js';

const router = Router();

router.get('/privacy/policy', optionalAuth, getPrivacyPolicy);
router.get('/privacy/settings', requireAuth, getPrivacySettings);
router.put('/privacy/settings', requireAuth, putPrivacySettings);
router.get('/privacy/retention/preview', requireAuth, getRetentionPreview);
router.post('/privacy/retention/purge', requireAuth, postRetentionPurge);

export default router;
