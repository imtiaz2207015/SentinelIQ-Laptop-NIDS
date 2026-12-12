import { useState, useMemo } from 'react';
import { useAuth } from '../AuthContext';
import { alertsApi, blockIp, DEFAULT_BLOCK_MINUTES } from '../api';
import { usePolling } from '../utils';
import { ErrorBox, Skeleton } from '../ui';

export default function LiveApps() {
  const { token, user } = useAuth();
  const isViewer = String(user?.role || '').toLowerCase() === 'viewer';
  const { data, error } = usePolling('/live-apps', 5000);
  const [search, setSearch] = useState('');
  const [busyKey, setBusyKey] = useState('');
  const [toast, setToast] = useState('');
  const [toastErr, setToastErr] = useState('');

  const connections = data?.connections || [];
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return connections;
    return connections.filter(
      (c) =>
        String(c.process || '').toLowerCase().includes(q) ||
        String(c.remote_ip || '').toLowerCase().includes(q) ||
        String(c.remote_port || '').includes(q) ||
        String(c.pid || '').includes(q)
    );
  }, [connections, search]);

  const uniqueApps = useMemo(
    () => new Set(connections.map((c) => c.process)).size,
    [connections]
  );

  function flash(msg, isErr = false) {
    if (isErr) {
      setToastErr(msg);
      setToast('');
      setTimeout(() => setToastErr(''), 3500);
    } else {
      setToast(msg);
      setToastErr('');
      setTimeout(() => setToast(''), 3000);
    }
  }

  async function handleTrust(ip, proc) {
    setBusyKey(`trust:${ip}`);
    try {
      await alertsApi('/trusted-ips', {
        method: 'POST',
        token,
        body: { ip, label: `Trusted via Live Apps (${proc})` },
      });
      flash(`Trusted ${ip} — will never be auto-blocked.`);
    } catch (e) {
      flash(e.message || 'Could not trust IP.', true);
    } finally {
      setBusyKey('');
    }
  }

  async function handleBlock(ip, proc) {
    setBusyKey(`block:${ip}`);
    try {
      await blockIp(token, {
        ip,
        duration_minutes: DEFAULT_BLOCK_MINUTES,
        reason: `Manual block from Live Apps (${proc})`,
      });
      flash(`Blocked ${ip} in Windows Defender Firewall.`);
    } catch (e) {
      flash(e.message || 'Could not block IP.', true);
    } finally {
      setBusyKey('');
    }
  }

  return (
    <div className="st-page" style={{ maxWidth: 1120 }}>
      <div className="st-page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h2>Live Apps</h2>
          <p style={{ margin: '4px 0 0', color: 'var(--text-2)', fontSize: 13 }}>
            Real-time view of Windows applications communicating over the network{data?.host ? ` on ${data.host}` : ''}.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <span className="badge mono">{uniqueApps} apps</span>
          <span className="badge mono">{connections.length} active connections</span>
        </div>
      </div>

      {error && <ErrorBox message={error} />}
      {toast && (
        <div className="help-banner ok" role="status" style={{ marginBottom: 12 }}>
          <span>✓</span>
          <span>{toast}</span>
        </div>
      )}
      {toastErr && (
        <div className="help-banner err" role="alert" style={{ marginBottom: 12 }}>
          <span>!</span>
          <span>{toastErr}</span>
        </div>
      )}

      <div className="card" style={{ padding: 16 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 14, flexWrap: 'wrap' }}>
          <input
            type="search"
            className="input"
            placeholder="Filter by app (.exe), PID, remote IP, or port..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ maxWidth: 360 }}
          />
          <span className="mono" style={{ fontSize: 12, color: 'var(--text-2)' }}>
            {data?.online ? '● Live (updates every 5s)' : '○ Waiting for laptop heartbeat'}
          </span>
        </div>

        {!data ? (
          <Skeleton rows={6} />
        ) : filtered.length === 0 ? (
          <div style={{ padding: '28px 12px', textAlign: 'center', color: 'var(--text-2)', fontSize: 14 }}>
            {connections.length === 0
              ? 'No active external app connections reported yet. Restart or update your laptop sensor to stream Live Apps.'
              : 'No connections match your filter.'}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>PID</th>
                  <th>Protocol</th>
                  <th>Remote Endpoint</th>
                  <th>State</th>
                  {!isViewer && <th style={{ textAlign: 'right' }}>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {filtered.map((c, idx) => (
                  <tr key={`${c.pid}-${c.remote_ip}-${c.remote_port}-${idx}`}>
                    <td>
                      <strong className="mono" style={{ fontSize: 13 }}>{c.process}</strong>
                    </td>
                    <td className="mono" style={{ color: 'var(--text-2)' }}>{c.pid}</td>
                    <td><span className="badge mono">{c.proto}</span></td>
                    <td className="mono">{c.remote_ip}:{c.remote_port}</td>
                    <td><span className="badge mono">{c.status}</span></td>
                    {!isViewer && (
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button
                          type="button"
                          className="btn ghost sm"
                          style={{ marginRight: 6 }}
                          disabled={busyKey === `trust:${c.remote_ip}`}
                          onClick={() => handleTrust(c.remote_ip, c.process)}
                        >
                          Trust IP
                        </button>
                        <button
                          type="button"
                          className="btn danger sm"
                          disabled={busyKey === `block:${c.remote_ip}`}
                          onClick={() => handleBlock(c.remote_ip, c.process)}
                        >
                          Block IP
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
