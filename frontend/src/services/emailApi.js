import apiClient from './apiClient.js';

export async function fetchHealthStatus() {
  const response = await apiClient.get('/health');
  return response.data;
}

export async function scanEmlFile(file) {
  const formData = new FormData();
  formData.append('emailFile', file);
  const response = await apiClient.post('/emails/scan', formData);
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
