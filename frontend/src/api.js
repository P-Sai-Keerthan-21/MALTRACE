/**
 * API client for Automated Malware Analysis & Threat Intelligence Platform
 */

const API_BASE = '/api';

export async function fetchHealth() {
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) throw new Error(`Health check failed: ${res.statusText}`);
  return res.json();
}

export async function fetchStats() {
  const res = await fetch(`${API_BASE}/stats`);
  if (!res.ok) throw new Error(`Failed to fetch stats: ${res.statusText}`);
  return res.json();
}

export async function uploadAndAnalyze(file, onProgress) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/analyze`, {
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

  const res = await fetch(`${API_BASE}/analyses?${query.toString()}`);
  if (!res.ok) throw new Error(`Failed to fetch analyses: ${res.statusText}`);
  return res.json();
}

export async function fetchAnalysisById(id) {
  const res = await fetch(`${API_BASE}/analyses/${id}`);
  if (!res.ok) throw new Error(`Failed to fetch investigation ${id}: ${res.statusText}`);
  return res.json();
}

export async function deleteAnalysisById(id) {
  const res = await fetch(`${API_BASE}/analyses/${id}`, {
    method: 'DELETE',
  });
  if (!res.ok) throw new Error(`Failed to delete investigation ${id}`);
  return res.json();
}

export function getExportUrl(id) {
  return `${API_BASE}/analyses/${id}/export`;
}

export async function fetchBundledSamples() {
  const res = await fetch(`${API_BASE}/samples`);
  if (!res.ok) return [];
  return res.json();
}

export async function analyzeBundledSample(sampleName) {
  const res = await fetch(`${API_BASE}/analyze-sample/${encodeURIComponent(sampleName)}`, {
    method: 'POST',
  });
  if (!res.ok) {
    const errorData = await res.json().catch(() => ({}));
    throw new Error(errorData.detail || `Analysis of sample ${sampleName} failed.`);
  }
  return res.json();
}

