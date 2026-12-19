import { Router } from 'express';
import {
  getCurrentUser,
  loginUser,
  registerUser,
} from '../controllers/authController.js';
import { requireAuth } from '../middleware/authMiddleware.js';
import { createRateLimiter } from '../middleware/rateLimiter.js';
import { requireFields } from '../middleware/validateRequest.js';

const router = Router();

const authLimiter = createRateLimiter({
  windowMs: 60000,
  maxRequests: 15,
  keyPrefix: 'auth',
  message: 'Too many authentication attempts. Please wait a minute and retry.',
});

router.post('/register', authLimiter, requireFields(['email', 'password']), registerUser);
router.post('/login', authLimiter, requireFields(['email', 'password']), loginUser);
router.get('/me', requireAuth, getCurrentUser);

export default router;
