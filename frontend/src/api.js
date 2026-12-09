/**
 * API client for Automated Malware Analysis & Threat Intelligence Platform
 */

const API_BASE = '/api';
const TOKEN_KEY = 'soc_auth_token';
const USER_KEY = 'soc_auth_user';

export function getAuthToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function clearAuth() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

function authHeaders(extra = {}) {
  const token = getAuthToken();
  return token ? { ...extra, Authorization: `Bearer ${token}` } : { ...extra };
}

async function apiFetch(url, options = {}) {
  const headers = authHeaders(options.headers || {});
  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    clearAuth();
    window.dispatchEvent(new Event('soc-unauthorized'));
  }
  return res;
}

export async function login(username, password) {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Authentication failed');
  }
  const data = await res.json();
  localStorage.setItem(TOKEN_KEY, data.access_token);
  localStorage.setItem(USER_KEY, JSON.stringify(data.user));
  return data;
}

export async function fetchCurrentUser() {
  const res = await apiFetch(`${API_BASE}/auth/me`);
  if (!res.ok) throw new Error('Session expired');
  const user = await res.json();
  localStorage.setItem(USER_KEY, JSON.stringify(user));
  return user;
}

export async function fetchHealth() {
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) throw new Error(`Health check failed: ${res.statusText}`);
  return res.json();
}

export async function fetchStats() {
  const res = await apiFetch(`${API_BASE}/stats`);
  if (!res.ok) throw new Error(`Failed to fetch stats: ${res.statusText}`);
  return res.json();
}

export async function uploadAndAnalyze(file, onProgress) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await apiFetch(`${API_BASE}/analyze`, {
    method: 'POST',
    body: formData,
  });

  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Analysis request failed with status ${res.status}`);
  }

  return res.json();
}

export async function fetchAnalyses(params = {}) {
  const query = new URLSearchParams();
  if (params.limit) query.append('limit', params.limit);
  if (params.offset) query.append('offset', params.offset);
  if (params.search) query.append('search', params.search);
  if (params.verdict) query.append('verdict', params.verdict);
  if (params.file_type) query.append('file_type', params.file_type);

  const res = await apiFetch(`${API_BASE}/analyses?${query.toString()}`);
  if (!res.ok) throw new Error(`Failed to fetch analyses: ${res.statusText}`);
  return res.json();
}

export async function fetchAnalysisById(id) {
  const res = await apiFetch(`${API_BASE}/analyses/${id}`);
  if (!res.ok) throw new Error(`Failed to fetch investigation ${id}: ${res.statusText}`);
  return res.json();
}

export async function fetchInvestigationStrings(id, params = {}) {
  const query = new URLSearchParams();
  if (params.limit !== undefined) query.append('limit', params.limit);
  if (params.offset !== undefined) query.append('offset', params.offset);
  if (params.search) query.append('search', params.search);
  if (params.encoding && params.encoding !== 'all') query.append('encoding', params.encoding);

  const res = await apiFetch(`${API_BASE}/analyses/${id}/strings?${query.toString()}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to load strings: ${res.statusText}`);
  }
  return res.json();
}

export async function deleteAnalysisById(id) {
  const res = await apiFetch(`${API_BASE}/analyses/${id}`, {
    method: 'DELETE',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Failed to delete investigation ${id}`);
  }
  return res.json();
}

export function getExportUrl(id) {
  return `${API_BASE}/analyses/${id}/export`;
}

export async function downloadExportReport(id, filename = 'sample') {
  const res = await apiFetch(`${API_BASE}/analyses/${id}/export`);
  if (!res.ok) {
    throw new Error('Failed to export analysis report.');
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `static_analysis_${filename}_${id.slice(0, 8)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function fetchBundledSamples() {
  const res = await apiFetch(`${API_BASE}/samples`);
  if (!res.ok) return [];
  return res.json();
}

export async function analyzeBundledSample(sampleName) {
  const res = await apiFetch(`${API_BASE}/analyze-sample/${encodeURIComponent(sampleName)}`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Analysis of sample ${sampleName} failed.`);
  }
  return res.json();
}

// ---------------------------------------------------------------------------
// Cases, evidence, jobs, indicators and reports (Phase 3 API)
// ---------------------------------------------------------------------------

function queryString(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') query.append(key, value);
  });
  const text = query.toString();
  return text ? `?${text}` : '';
}

async function apiJson(path, options = {}) {
  const res = await apiFetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    const error = new Error(typeof err.detail === 'string' ? err.detail : `Request failed (HTTP ${res.status})`);
    error.status = res.status;
    throw error;
  }
  return res.json();
}

function postJson(path, body) {
  return apiJson(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export const fetchModules = () => apiJson('/modules');

export function uploadEvidence(file, { caseId, kind } = {}) {
  const form = new FormData();
  form.append('file', file);
  if (caseId) form.append('case_id', caseId);
  if (kind) form.append('kind', kind);
  return apiJson('/evidence', { method: 'POST', body: form });
}

export const fetchJobs = (params) => apiJson(`/jobs${queryString(params)}`);
export const fetchJob = (id) => apiJson(`/jobs/${encodeURIComponent(id)}`);
export const fetchJobResult = (id) => apiJson(`/jobs/${encodeURIComponent(id)}/result`);
export const fetchDiskEntries = (id, params) =>
  apiJson(`/jobs/${encodeURIComponent(id)}/disk-entries${queryString(params)}`);

export function requestJob(submissionId, module, confirmExecution = false) {
  const body = { submission_id: submissionId, module };
  if (confirmExecution) body.confirm_execution = true;
  return postJson('/jobs', body);
}

export const fetchCases = (params) => apiJson(`/cases${queryString(params)}`);
export const fetchCase = (id) => apiJson(`/cases/${encodeURIComponent(id)}`);
export const createCase = (title, description) => postJson('/cases', { title, description: description || null });
export const deleteCase = (id) => apiJson(`/cases/${encodeURIComponent(id)}`, { method: 'DELETE' });

export const fetchIocs = (params) => apiJson(`/iocs${queryString(params)}`);
export const fetchIoc = (id, params) => apiJson(`/iocs/${encodeURIComponent(id)}${queryString(params)}`);

export const fetchReports = (params) => apiJson(`/reports${queryString(params)}`);
export const generateReport = (caseId, title) =>
  postJson(`/cases/${encodeURIComponent(caseId)}/reports`, title ? { title } : {});

export async function downloadReport(id, format) {
  const res = await apiFetch(`${API_BASE}/reports/${encodeURIComponent(id)}/download${queryString({ format })}`);
  if (!res.ok) throw new Error('The report could not be downloaded.');
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = `maltrace-report-${id}.${format}`;   // the server's name; nothing from the evidence
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
