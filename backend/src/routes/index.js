import { Router } from 'express';
import healthRoutes from './healthRoutes.js';
import emailRoutes from './emailRoutes.js';

const router = Router();

router.use('/health', healthRoutes);
router.use('/emails', emailRoutes);

export default router;
