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

export async function fetchRecentAnalyses() {
  const response = await apiClient.get('/emails');
  return response.data;
}
