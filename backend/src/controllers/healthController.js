import env from '../config/env.js';
import { getAiServiceStatus } from '../services/aiService.js';
import { getDatabaseStatus } from '../services/supabaseService.js';

export function getHealthStatus(req, res) {
  res.status(200).json({
    success: true,
    data: {
      service: 'MailSentinel – AI Email Threat Forensics API',
      status: 'operational',
      environment: env.nodeEnv,
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
      integrations: {
        supabase: getDatabaseStatus(),
        ai: getAiServiceStatus(),
        mailparser: { ready: true },
      },
    },
  });
}
