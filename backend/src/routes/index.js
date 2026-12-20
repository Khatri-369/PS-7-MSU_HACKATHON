import { Router } from 'express';
import authRoutes from './authRoutes.js';
import healthRoutes from './healthRoutes.js';
import emailRoutes from './emailRoutes.js';
import phase3Routes from './phase3Routes.js';
import phase4Routes from './phase4Routes.js';
import { authorityRouter, officerRouter } from './workflowRoutes.js';

const router = Router();

router.use('/auth', authRoutes);
router.use('/health', healthRoutes);
router.use('/emails', emailRoutes);
router.use('/officer', officerRouter);
router.use('/authority', authorityRouter);
router.use('/', phase3Routes);
router.use('/', phase4Routes);

export default router;
