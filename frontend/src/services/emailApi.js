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
