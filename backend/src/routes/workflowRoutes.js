import { Router } from 'express';
import {
  escalateCaseEndpoint,
  getAuthorityCaseDetailEndpoint,
  getOfficerCaseDetailEndpoint,
  listAuthorityEscalationsEndpoint,
  listOfficerQueueEndpoint,
  recordAuthorityDecisionEndpoint,
  verifyAuthorityCaseHashEndpoint,
  verifyOfficerCaseHashEndpoint,
} from '../controllers/workflowController.js';
import { requireAuth, requireRole } from '../middleware/authMiddleware.js';

export const officerRouter = Router();
officerRouter.use(requireAuth, requireRole('analyst', 'authority'));
officerRouter.get('/cases', listOfficerQueueEndpoint);
officerRouter.get('/cases/:investigationId', getOfficerCaseDetailEndpoint);
officerRouter.post('/cases/:investigationId/escalate', escalateCaseEndpoint);
officerRouter.post('/cases/:investigationId/verify-hash', verifyOfficerCaseHashEndpoint);

export const authorityRouter = Router();
authorityRouter.use(requireAuth, requireRole('authority'));
authorityRouter.get('/escalations', listAuthorityEscalationsEndpoint);
authorityRouter.get('/escalations/:investigationId', getAuthorityCaseDetailEndpoint);
authorityRouter.post('/escalations/:investigationId/decision', recordAuthorityDecisionEndpoint);
authorityRouter.post('/escalations/:investigationId/verify-hash', verifyAuthorityCaseHashEndpoint);
