import { Router } from 'express';
import {
  getCampaignCorrelations,
  getEvaluationSummary,
  runEvaluationEndpoint,
} from '../controllers/phase3Controller.js';
import { optionalAuth, requireAuth } from '../middleware/authMiddleware.js';

const router = Router();

// Strictly authenticated & user-scoped (or Officer/Authority role-checked for scope=officer)
router.get('/campaigns', requireAuth, getCampaignCorrelations);

// Evaluation dashboard (uses zero-PII synthetic corpus, separate from real investigations)
router.get('/evaluation/summary', optionalAuth, getEvaluationSummary);
router.post('/evaluation/run', requireAuth, runEvaluationEndpoint);

export default router;
