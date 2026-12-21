import {
  escalateCaseToAuthority,
  getAuditTrail,
  getAuthorityCaseDetail,
  getOfficerCaseDetail,
  listAuthorityEscalations,
  listOfficerQueue,
  recordAuthorityDecision,
  reportCaseToOfficer,
  verifyPortalTransferHash,
} from '../services/workflowService.js';

export async function reportToOfficerEndpoint(req, res, next) {
  try {
    const result = await reportCaseToOfficer(req.user, req.params.investigationId, {
      note: req.body?.note,
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}

export async function getAuditTrailEndpoint(req, res, next) {
  try {
    const logs = await getAuditTrail(req.user, req.params.investigationId);
    res.status(200).json({ success: true, data: { items: logs } });
  } catch (error) {
    next(error);
  }
}

export async function listOfficerQueueEndpoint(req, res, next) {
  try {
    const result = await listOfficerQueue(req.user, {
      page: req.query.page,
      limit: req.query.limit,
      status: req.query.status,
      search: req.query.search,
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}

export async function getOfficerCaseDetailEndpoint(req, res, next) {
  try {
    const detail = await getOfficerCaseDetail(req.user, req.params.investigationId);
    res.status(200).json({ success: true, data: detail });
  } catch (error) {
    next(error);
  }
}

export async function escalateCaseEndpoint(req, res, next) {
  try {
    const result = await escalateCaseToAuthority(req.user, req.params.investigationId, {
      reason: req.body?.reason,
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}

export async function listAuthorityEscalationsEndpoint(req, res, next) {
  try {
    const result = await listAuthorityEscalations(req.user, {
      page: req.query.page,
      limit: req.query.limit,
      decision: req.query.decision,
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}

export async function getAuthorityCaseDetailEndpoint(req, res, next) {
  try {
    const detail = await getAuthorityCaseDetail(req.user, req.params.investigationId);
    res.status(200).json({ success: true, data: detail });
  } catch (error) {
    next(error);
  }
}

export async function recordAuthorityDecisionEndpoint(req, res, next) {
  try {
    const result = await recordAuthorityDecision(req.user, req.params.investigationId, {
      decision: req.body?.decision,
      decisionNote: req.body?.decisionNote,
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}

export async function verifyOfficerCaseHashEndpoint(req, res, next) {
  try {
    const result = await verifyPortalTransferHash(req.user, req.params.investigationId, {
      expectedSha256: req.body?.expectedSha256,
      scope: 'officer',
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}

export async function verifyAuthorityCaseHashEndpoint(req, res, next) {
  try {
    const result = await verifyPortalTransferHash(req.user, req.params.investigationId, {
      expectedSha256: req.body?.expectedSha256,
      scope: 'authority',
    });
    res.status(200).json({ success: true, data: result });
  } catch (error) {
    next(error);
  }
}
