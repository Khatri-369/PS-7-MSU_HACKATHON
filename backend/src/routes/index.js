import { Router } from 'express';
import authRoutes from './authRoutes.js';
import healthRoutes from './healthRoutes.js';
import emailRoutes from './emailRoutes.js';
import { authorityRouter, officerRouter } from './workflowRoutes.js';

const router = Router();

router.use('/auth', authRoutes);
router.use('/health', healthRoutes);
router.use('/emails', emailRoutes);
router.use('/officer', officerRouter);
router.use('/authority', authorityRouter);

export default router;
