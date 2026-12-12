async function request(base, path, { method = 'GET', body, token } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    if (data.verify) err.verify = data.verify;
    if (data.email) err.email = data.email;
    throw err;
  }
  return data;
}

export const api = (path, opts) => request('/api/auth', path, opts);
export const alertsApi = (path, opts) => request('/api/alerts', path, opts);
export const sensorsApi = (path, opts) => request('/api/sensors', path, opts);

export const DEFAULT_BLOCK_MINUTES = 60;

export function blockIp(token, { ip, alertId = null, minutes = DEFAULT_BLOCK_MINUTES, reason } = {}) {
  const body = {
    ip,
    alert_id: alertId,
    minutes: Number(minutes),
  };
  if (reason) body.reason = reason;
  return alertsApi('/block-ip', { method: 'POST', token, body });
}

export function unblockIpRequest(token, blockId) {
  return alertsApi(`/blocked-ips/${blockId}/unblock`, { method: 'POST', token });
}

export async function downloadReport(token, hours = 24) {
  const res = await fetch(`/api/analytics/report.pdf?hours=${hours}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(`Report failed (${res.status})`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'nids-report.pdf';
  a.click();
  URL.revokeObjectURL(url);
}
export const analyticsApi = (path, opts) => request('/api/analytics', path, opts);