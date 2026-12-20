import {
  getDataRetentionPolicyDocumentation,
  getUserPrivacySettings,
  previewExpiredInvestigations,
  purgeExpiredInvestigations,
  updateUserPrivacySettings,
} from '../services/privacyRetentionService.js';

export async function getPrivacyPolicy(_req, res) {
  return res.json({
    success: true,
    data: {
      policy: getDataRetentionPolicyDocumentation(),
    },
  });
}

export async function getPrivacySettings(req, res, next) {
  try {
    const data = await getUserPrivacySettings(req.user.id);
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function putPrivacySettings(req, res, next) {
  try {
    const data = await updateUserPrivacySettings(req.user.id, req.body || {});
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function getRetentionPreview(req, res, next) {
  try {
    const days = req.query.retentionDays !== undefined ? Number(req.query.retentionDays) : undefined;
    const data = await previewExpiredInvestigations(req.user.id, days);
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}

export async function postRetentionPurge(req, res, next) {
  try {
    const days = req.body?.retentionDays !== undefined ? Number(req.body.retentionDays) : undefined;
    const data = await purgeExpiredInvestigations(req.user.id, days);
    return res.json({ success: true, data });
  } catch (error) {
    return next(error);
  }
}
