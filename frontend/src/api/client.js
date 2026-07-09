const API_BASE = import.meta.env.VITE_API_BASE || 'http://localhost:4000/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `Request failed with status ${res.status}`);
  }
  return res.json();
}

export function scanUrl(url) {
  return request('/scan', { method: 'POST', body: JSON.stringify({ url }) });
}

export function fetchScans(params = {}) {
  const qs = new URLSearchParams(params).toString();
  return request(`/scans${qs ? `?${qs}` : ''}`);
}

export function fetchStats() {
  return request('/stats');
}

export function fetchHealth() {
  return request('/health');
}

export function reportUrl(scanId) {
  return `${API_BASE}/scans/${scanId}/report`;
}
