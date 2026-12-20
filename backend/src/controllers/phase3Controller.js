import {
  loadOfficerQueueCorrelations,
  loadUserScopedCorrelations,
} from '../services/campaignCorrelationService.js';
import { getLatestEvaluation, runEvaluation } from '../services/evaluationService.js';
import { AppError } from '../middleware/errorHandler.js';

export async function getCampaignCorrelations(req, res, next) {
  try {
    const scope = String(req.query.scope || 'user').toLowerCase();
    const minScoreRaw = req.query.minScore !== undefined ? Number(req.query.minScore) : 20;
    const minScore = Number.isFinite(minScoreRaw) ? Math.min(100, Math.max(10, minScoreRaw)) : 20;
    const limitRaw = req.query.limit !== undefined ? Number(req.query.limit) : 100;
    const limit = Number.isFinite(limitRaw) ? Math.min(200, Math.max(2, limitRaw)) : 100;

    if (scope === 'officer') {
      if (req.user?.role !== 'analyst' && req.user?.role !== 'authority') {
        throw new AppError(
          'Only Cyber Officers or Authority users can correlate Officer Queue cases.',
          403,
          'FORBIDDEN_ROLE'
        );
      }
      const data = await loadOfficerQueueCorrelations({ minScore, limit });
      return res.json({ success: true, data });
    }

    const data = await loadUserScopedCorrelations(req.user.id, { minScore, limit });
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function getEvaluationSummary(_req, res, next) {
  try {
    const data = await getLatestEvaluation();
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function runEvaluationEndpoint(req, res, next) {
  try {
    const thresholdRaw = req.body?.threshold !== undefined ? Number(req.body.threshold) : 30;
    const threshold = Number.isFinite(thresholdRaw)
      ? Math.min(90, Math.max(10, thresholdRaw))
      : 30;
    const data = await runEvaluation({ threshold });
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}
