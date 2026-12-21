import apiClient from './apiClient.js';

export async function fetchHealthStatus() {
  const response = await apiClient.get('/health');
  return response.data;
}

export async function scanEmlFile(file, { demoMode = false } = {}) {
  const formData = new FormData();
  formData.append('emailFile', file);
  if (demoMode) {
    formData.append('demoMode', 'true');
  }
  const response = await apiClient.post('/emails/scan', formData);
  return response.data;
}

export async function scanPastedEmailText({ rawText, sender = '', subject = '', replyTo = '' }) {
  const response = await apiClient.post('/emails/scan-text', {
    rawText,
    sender,
    subject,
    replyTo,
  });
  return response.data;
}

export async function scanScreenshotImage(file) {
  const formData = new FormData();
  formData.append('screenshotFile', file);
  const response = await apiClient.post('/emails/scan-screenshot', formData);
  return response.data;
}

export async function loginAccount({ email, password }) {
  const response = await apiClient.post('/auth/login', { email, password });
  return response.data;
}

export async function registerAccount({ email, password, fullName = '' }) {
  const response = await apiClient.post('/auth/register', { email, password, fullName });
  return response.data;
}

export async function fetchCurrentUser() {
  const response = await apiClient.get('/auth/me');
  return response.data;
}

export async function reportCaseToOfficer(investigationId, note = '') {
  const response = await apiClient.post(
    `/emails/${encodeURIComponent(investigationId)}/report-to-officer`,
    { note }
  );
  return response.data;
}

export async function fetchAuditLog(investigationId) {
  const response = await apiClient.get(
    `/emails/${encodeURIComponent(investigationId)}/audit-log`
  );
  return response.data;
}

export async function fetchOfficerQueue(params = {}) {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') sp.set(k, String(v));
  });
  const qs = sp.toString();
  const response = await apiClient.get(`/officer/cases${qs ? `?${qs}` : ''}`);
  return response.data;
}

export async function fetchOfficerCaseDetail(investigationId) {
  const response = await apiClient.get(
    `/officer/cases/${encodeURIComponent(investigationId)}`
  );
  return response.data;
}

export async function escalateCaseToAuthority(investigationId, reason) {
  const response = await apiClient.post(
    `/officer/cases/${encodeURIComponent(investigationId)}/escalate`,
    { reason }
  );
  return response.data;
}

export async function fetchAuthorityEscalations(params = {}) {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') sp.set(k, String(v));
  });
  const qs = sp.toString();
  const response = await apiClient.get(`/authority/escalations${qs ? `?${qs}` : ''}`);
  return response.data;
}

export async function fetchAuthorityCaseDetail(investigationId) {
  const response = await apiClient.get(
    `/authority/escalations/${encodeURIComponent(investigationId)}`
  );
  return response.data;
}

export async function recordAuthorityDecision(investigationId, { decision, decisionNote }) {
  const response = await apiClient.post(
    `/authority/escalations/${encodeURIComponent(investigationId)}/decision`,
    { decision, decisionNote }
  );
  return response.data;
}

export async function previewParsedEmail(rawEmail) {
  const response = await apiClient.post('/emails/parse-preview', { rawEmail });
  return response.data;
}

export async function fetchInvestigationHistory(params = {}) {
  const searchParams = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      searchParams.set(key, String(value));
    }
  });
  const qs = searchParams.toString();
  const response = await apiClient.get(`/emails${qs ? `?${qs}` : ''}`);
  return response.data;
}

export async function fetchInvestigationDetail(investigationId) {
  const response = await apiClient.get(`/emails/${encodeURIComponent(investigationId)}`);
  return response.data;
}

export async function saveInvestigationNote(investigationId, payload) {
  const response = await apiClient.put(
    `/emails/${encodeURIComponent(investigationId)}/notes`,
    payload
  );
  return response.data;
}

export async function verifyEvidenceIntegrity(file, { expectedSha256 = '', investigationId = '' } = {}) {
  const formData = new FormData();
  formData.append('emailFile', file);
  if (expectedSha256) formData.append('expectedSha256', expectedSha256);
  if (investigationId) formData.append('investigationId', investigationId);
  const response = await apiClient.post('/emails/verify-integrity', formData);
  return response.data;
}

export async function fetchDashboardStats() {
  const response = await apiClient.get('/emails/dashboard/stats');
  return response.data;
}

export async function fetchThreatIntelIocs(params = {}) {
  const searchParams = new URLSearchParams();
  if (params.search) searchParams.set('search', String(params.search));
  if (params.limit) searchParams.set('limit', String(params.limit));
  const qs = searchParams.toString();
  const response = await apiClient.get(`/emails/intelligence/iocs${qs ? `?${qs}` : ''}`);
  return response.data;
}

export async function verifyInvestigationIntegrity(investigationId, file) {
  const formData = new FormData();
  formData.append('emailFile', file);
  const response = await apiClient.post(
    `/emails/${encodeURIComponent(investigationId)}/verify-integrity`,
    formData
  );
  return response.data;
}

export async function fetchCampaignCorrelations(params = {}) {
  const sp = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') sp.set(k, String(v));
  });
  const qs = sp.toString();
  const response = await apiClient.get(`/campaigns${qs ? `?${qs}` : ''}`);
  return response.data;
}

export async function fetchEvaluationSummary() {
  const response = await apiClient.get('/evaluation/summary');
  return response.data;
}

export async function runDetectionEvaluation({ threshold = 30 } = {}) {
  const response = await apiClient.post('/evaluation/run', { threshold });
  return response.data;
}

export async function fetchPrivacyPolicy() {
  const response = await apiClient.get('/privacy/policy');
  return response.data;
}

export async function fetchPrivacySettings() {
  const response = await apiClient.get('/privacy/settings');
  return response.data;
}

export async function savePrivacySettings(payload) {
  const response = await apiClient.put('/privacy/settings', payload);
  return response.data;
}

export async function previewExpiredRecords(retentionDays) {
  const qs = retentionDays ? `?retentionDays=${encodeURIComponent(retentionDays)}` : '';
  const response = await apiClient.get(`/privacy/retention/preview${qs}`);
  return response.data;
}

export async function purgeExpiredRecords(retentionDays) {
  const qs = retentionDays ? `?retentionDays=${encodeURIComponent(retentionDays)}` : '';
  const response = await apiClient.post(`/privacy/retention/purge${qs}`, {});
  return response.data;
}

export async function verifyOfficerCaseHash(investigationId, expectedSha256 = '') {
  const response = await apiClient.post(
    `/officer/cases/${encodeURIComponent(investigationId)}/verify-hash`,
    expectedSha256 ? { expectedSha256 } : {}
  );
  return response.data;
}

export async function verifyAuthorityCaseHash(investigationId, expectedSha256 = '') {
  const response = await apiClient.post(
    `/authority/escalations/${encodeURIComponent(investigationId)}/verify-hash`,
    expectedSha256 ? { expectedSha256 } : {}
  );
  return response.data;
}
