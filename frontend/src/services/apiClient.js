const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000/api';

export class ApiError extends Error {
  constructor(message, status = 500, code = 'API_ERROR', details = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function request(endpoint, options = {}) {
  const url = `${API_BASE_URL}${endpoint}`;
  const isFormData = options.body instanceof FormData;
  const authToken = localStorage.getItem('mailsentinel_auth_token') || '';

  const authHeader = authToken ? { Authorization: `Bearer ${authToken}` } : {};

  const headers = isFormData
    ? { ...authHeader, ...(options.headers || {}) }
    : {
        'Content-Type': 'application/json',
        ...authHeader,
        ...(options.headers || {}),
      };

  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers,
    });
  } catch (networkError) {
    throw new ApiError(
      'Unable to reach the MailSentinel backend server. Verify it is running.',
      0,
      'NETWORK_ERROR',
      networkError.message
    );
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok || payload?.success === false) {
    const errInfo = payload?.error || {};
    throw new ApiError(
      errInfo.message || `Request failed with status ${response.status}`,
      response.status,
      errInfo.code || 'REQUEST_FAILED',
      errInfo.details || null
    );
  }

  return payload;
}

export const apiClient = {
  get: (endpoint, options = {}) =>
    request(endpoint, { ...options, method: 'GET' }),
  post: (endpoint, body, options = {}) =>
    request(endpoint, {
      ...options,
      method: 'POST',
      body: body instanceof FormData ? body : JSON.stringify(body),
    }),
  put: (endpoint, body, options = {}) =>
    request(endpoint, {
      ...options,
      method: 'PUT',
      body: JSON.stringify(body),
    }),
};

export default apiClient;
