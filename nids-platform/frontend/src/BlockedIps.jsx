import { useState, useEffect, useRef, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { usePolling, plainName } from './utils';
import { alertsApi } from './api';
import { useAuth } from './AuthContext';
import { formatTimeParts, formatAbsoluteTime, parseTimeMs } from './format';

const LIVE_STATUSES = new Set(['active', 'unblock_requested', 'pending_apply']);

export const DURATION_OPTIONS = [
  { value: 60, label: '1 hour' },
  { value: 1440, label: '24 hours' },
  { value: 10080, label: '7 days' },
  { value: 0, label: 'Until I unblock' },
];

export function isCurrentlyBlocked(status) {
  return LIVE_STATUSES.has(status);
}

export function isPendingApply(row) {
  return String(row?.status || '').toLowerCase() === 'pending_apply';
}

export function pendingBadgeLabel(row) {
  const act = String(row?.pending_action || 'block').toLowerCase();
  if (act === 'unblock') return 'Pending unblock';
  if (act === 'expire') return 'Pending expiry';
  return 'Pending sync';
}

export function formatBlockActor(row) {
  const src = String(row?.source || '').toLowerCase();
  const blkLow = String(row?.blocked_by || '').trim().toLowerCase();

  if (src === 'auto' || blkLow === 'auto' || blkLow === 'system') {
    return 'system';
  }
  return 'user';
}

export function parseReasonDisplay(r) {
  const raw = String(r?.reason || r?.attack_type || r?.type || '').trim();
  if (!raw || raw.toLowerCase() === 'manual block') {
    return {
      title: r?.alert_id ? `Alert #${r.alert_id}` : 'Direct IP block',
      sub: '',
      includesAlertId: Boolean(r?.alert_id),
    };
  }
  const baseAttack = raw.replace(/\s*\(Alert\s*#\d+\)\s*$/i, '').split(/\s+x\d+\b/i)[0].trim();
  return {
    title: baseAttack || (r?.alert_id ? `Alert #${r.alert_id}` : 'Direct IP block'),
    sub: '',
    includesAlertId: !baseAttack && Boolean(r?.alert_id),
  };
}

export function formatRemaining(sec, status) {
  if (sec === null || sec === undefined) {
    return isCurrentlyBlocked(status) ? 'Until unblocked' : '—';
  }
  if (sec <= 0) return 'expired';
  const s = Math.floor(sec);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (d > 0) {
    return `${d}d ${String(h).padStart(2, '0')}h ${String(m).padStart(2, '0')}m`;
  }
  if (h > 0) {
    return `${h}h ${String(m).padStart(2, '0')}m ${String(r).padStart(2, '0')}s`;
  }
  if (m > 0) {
    return `${m}m ${String(r).padStart(2, '0')}s`;
  }
  return `${r}s`;
}

export function useBlockedIps() {
  const { token, user } = useAuth();
  const { data, error, reload } = usePolling('/blocked-ips', 5000);
  const [rows, setRows] = useState([]);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [toastErr, setToastErr] = useState('');
  const expiredRefetchedRef = useRef(new Set());

  // Sync rows when polled data arrives
  useEffect(() => {
    if (!data || !Array.isArray(data.blocked)) return;
    const stamp = Date.now();
    setNowMs(stamp);
    setRows(
      data.blocked.map((r) => ({
        ...r,
        _syncedAt: stamp,
      }))
    );
  }, [data]);

  // 1-second local countdown tick (paused when tab is hidden)
  const hasActive = useMemo(
    () => rows.some((r) => isCurrentlyBlocked(r.status)),
    [rows]
  );

  useEffect(() => {
    if (!hasActive) return;
    const id = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(id);
  }, [hasActive]);

  // Compute live seconds remaining directly from expires_at (UTC ISO with 'Z')
  const computedRows = useMemo(() => {
    return rows.map((r) => {
      if (!isCurrentlyBlocked(r.status)) {
        return { ...r, liveSeconds: null };
      }
      if (r.expires_at !== null && r.expires_at !== undefined && r.expires_at !== '') {
        const expMs = parseTimeMs(r.expires_at);
        if (!isNaN(expMs)) {
          const left = Math.max(0, Math.floor((expMs - nowMs) / 1000));
          return { ...r, liveSeconds: left };
        }
      }
      if (r.seconds_left === null || r.seconds_left === undefined) {
        return { ...r, liveSeconds: null };
      }
      const elapsed = Math.max(0, Math.floor((nowMs - (r._syncedAt || nowMs)) / 1000));
      const left = Math.max(0, r.seconds_left - elapsed);
      return { ...r, liveSeconds: left };
    });
  }, [rows, nowMs]);

  // When an active countdown reaches 0, show "expired" and refetch once
  useEffect(() => {
    let shouldRefetch = false;
    for (const r of computedRows) {
      if (isCurrentlyBlocked(r.status) && r.liveSeconds === 0) {
        if (!expiredRefetchedRef.current.has(r.id)) {
          expiredRefetchedRef.current.add(r.id);
          shouldRefetch = true;
        }
      }
    }
    if (shouldRefetch) {
      const t = setTimeout(() => reload(), 650);
      return () => clearTimeout(t);
    }
  }, [computedRows, reload]);

  const activeList = useMemo(
    () => computedRows.filter((r) => isCurrentlyBlocked(r.status)),
    [computedRows]
  );

  const historyList = useMemo(
    () => computedRows.filter((r) => !isCurrentlyBlocked(r.status)),
    [computedRows]
  );

  const activeMap = useMemo(() => {
    const m = new Map();
    for (const r of activeList) {
      if (r.ip && !m.has(r.ip)) m.set(r.ip, r);
    }
    return m;
  }, [activeList]);

  function addOptimisticBlock(newRow) {
    const stamp = Date.now();
    setNowMs(stamp);
    setRows((prev) => [
      { ...newRow, _syncedAt: stamp },
      ...prev.filter((x) => x.id !== newRow.id),
    ]);
    reload();
  }

  async function unblockIp(row) {
    setToastErr('');
    const snapshot = rows;
    const nowStr = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    // Optimistic update
    setRows((prev) =>
      prev.map((r) =>
        r.id === row.id
          ? {
            ...r,
            status: 'unblocked',
            resolved_by: user?.username || 'you',
            resolved_at: nowStr,
            seconds_left: null,
          }
          : r
      )
    );
    try {
      await alertsApi(`/blocked-ips/${row.id}/unblock`, {
        method: 'POST',
        token,
      });
      reload();
    } catch (err) {
      setRows(snapshot);
      setToastErr(err.message || 'Could not unblock IP.');
    }
  }

  return {
    loading: !data && !error,
    error,
    activeList,
    historyList,
    activeMap,
    toastErr,
    clearToast: () => setToastErr(''),
    unblockIp,
    addOptimisticBlock,
    reload,
  };
}

export function BlockIpModal({ target, onClose, onBlocked }) {
  const { token } = useAuth();
  const [minutes, setMinutes] = useState(60);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const dialogRef = useRef(null);
  const selectRef = useRef(null);

  useEffect(() => {
    if (!target) return;
    setMinutes(60);
    setErr('');
    setBusy(false);

    const prevFocus = document.activeElement;
    const focusTimer = setTimeout(() => {
      if (selectRef.current) selectRef.current.focus();
    }, 20);

    function onKeyDown(e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll(
          'button:not(:disabled), select:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])'
        );
        if (!focusables.length) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    }

    window.addEventListener('keydown', onKeyDown);
    return () => {
      clearTimeout(focusTimer);
      window.removeEventListener('keydown', onKeyDown);
      if (prevFocus && typeof prevFocus.focus === 'function') {
        prevFocus.focus();
      }
    };
  }, [target, onClose]);

  if (!target) return null;

  async function handleConfirm(e) {
    e.preventDefault();
    setBusy(true);
    setErr('');
    try {
      const created = await alertsApi('/block-ip', {
        method: 'POST',
        token,
        body: {
          ip: target.ip,
          alert_id: target.alertId ?? null,
          minutes: Number(minutes),
        },
      });
      if (onBlocked) onBlocked(created);
      onClose();
    } catch (e2) {
      setErr(e2.message || 'Could not block this IP.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="blk-modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="card blk-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="blk-modal-title"
      >
        <div className="blk-modal-head">
          <div>
            <h3 id="blk-modal-title" style={{ margin: 0 }}>Block IP address</h3>
          </div>
          <button
            type="button"
            className="btn ghost sm blk-close-btn"
            onClick={onClose}
            disabled={busy}
            aria-label="Close block IP dialog"
          >
            ✕
          </button>
        </div>

        <form onSubmit={handleConfirm} className="blk-modal-body">
          <div className="blk-target-box">
            <small>IP address</small>
            <strong className="mono">{target.ip}</strong>
            {target.alertId && (
              <span className="mono" style={{ color: 'var(--text-2)', fontSize: 12 }}>
                From Alert #{target.alertId}
              </span>
            )}
          </div>

          <div className="help-field">
            <label htmlFor="blk-duration-select" style={{ fontSize: 13, fontWeight: 600 }}>
              Block duration
            </label>
            <select
              id="blk-duration-select"
              ref={selectRef}
              className="input"
              value={minutes}
              disabled={busy}
              onChange={(e) => setMinutes(Number(e.target.value))}
            >
              {DURATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <p className="blk-modal-note">
            This IP will remain on the blocklist until the timer ends. You can unblock it any time.
          </p>

          {err && (
            <div className="help-banner err" role="alert">
              <span>!</span>
              <span>{err}</span>
            </div>
          )}

          <div className="blk-modal-actions">
            <button
              type="button"
              className="btn ghost sm"
              onClick={onClose}
              disabled={busy}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn sm help-submit-btn"
              disabled={busy}
            >
              {busy && <span className="help-spinner" aria-hidden="true" />}
              <span>{busy ? 'Blocking...' : 'Confirm Block IP'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function BlockedIpChip({ blockRow }) {
  if (!blockRow) return null;
  if (isPendingApply(blockRow)) {
    return (
      <span className="blk-active-chip pending mono" title="Queued for Windows Firewall — will be enforced when laptop protection reconnects">
        <span className="blk-chip-dot" aria-hidden="true" />
        <span>{pendingBadgeLabel(blockRow)}</span>
      </span>
    );
  }
  const label = formatRemaining(blockRow.liveSeconds, blockRow.status);
  return (
    <span className="blk-active-chip mono" title={`Blocked by ${blockRow.blocked_by || 'user'}`}>
      <span className="blk-chip-dot" aria-hidden="true" />
      <span>Blocked · {label}</span>
    </span>
  );
}

export function BlockedIpsSection({ blockedState, compact = false, id = 'blocked-ips' }) {
  const { user } = useAuth();
  const isViewer = String(user?.role || '').toLowerCase() === 'viewer';
  const internalState = useBlockedIps();
  const state = blockedState || internalState;
  const { activeList, historyList, toastErr, clearToast, unblockIp } = state;
  const [showHistory, setShowHistory] = useState(false);

  const visibleActive = compact ? activeList.slice(0, 5) : activeList;
  const visibleHistory = compact ? historyList.slice(0, 6) : historyList.slice(0, 30);

  return (
    <section id={id} className="card blk-section-card" aria-labelledby={`${id}-heading`}>
      <div className="band-head">
        <h3 id={`${id}-heading`}>Blocked IPs</h3>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <span className="badge mono">
            {activeList.length} active
          </span>
          {compact && (
            <Link to="/blocked" className="btn ghost sm">
              Manage all →
            </Link>
          )}
        </div>
      </div>

      {toastErr && (
        <div className="help-banner err" role="alert" style={{ marginBottom: 12, justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span>!</span>
            <span>{toastErr}</span>
          </div>
          <button
            type="button"
            className="btn ghost sm"
            onClick={clearToast}
            aria-label="Dismiss error message"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeList.length === 0 ? (
        historyList.length === 0 && (
          <div className="blk-empty">
            <div className="blk-empty-icon" aria-hidden="true">
              <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
                <polyline points="9 12 11 14 15 10" />
              </svg>
            </div>
            <div>
              <strong>No IPs have been blocked yet</strong>
              <p>You can block any suspicious device directly from the Alerts page.</p>
            </div>
          </div>
        )
      ) : (
        <>
          {/* Desktop Table */}
          <div className="table-scroll-wrap blk-desktop-table">
            <table className="table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Reason</th>
                  <th>Blocked</th>
                  <th>Time Left</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {visibleActive.map((r) => {
                  const leftStr = formatRemaining(r.liveSeconds, r.status);
                  const isExpired = leftStr === 'expired';
                  const reason = parseReasonDisplay(r);
                  const actor = formatBlockActor(r, user?.username);
                  const pending = isPendingApply(r);
                  const isRequestedAction = pending && r.pending_action && r.pending_action !== 'block';
                  return (
                    <tr key={r.id}>
                      <td className="mono" style={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
                        {r.ip}
                      </td>
                      <td>
                        <span className="alert-plain-title">{reason.title}</span>
                        {reason.sub && <span className="alert-tech-sub">{reason.sub}</span>}
                        {r.alert_id && !reason.includesAlertId && (
                          <Link to={`/alerts?alert=${r.alert_id}`} className="alert-tech-sub" style={{ color: 'var(--accent)' }}>
                            Alert #{r.alert_id} →
                          </Link>
                        )}
                      </td>
                      <td>
                        <span style={{ display: 'block', fontSize: 13 }}>
                          {pending ? `Requested by ${actor}` : `Blocked by ${actor}`}
                        </span>
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        {isPendingApply(r) ? (
                          <span className="blk-countdown pending mono" title="Queued while sensor is offline — will apply automatically when sensor reconnects">
                            {pendingBadgeLabel(r)}
                          </span>
                        ) : (
                          <span
                            className={'blk-countdown mono' + (isExpired ? ' expired' : '')}
                            title={r.expires_at ? `Expires ${formatAbsoluteTime(r.expires_at)}` : undefined}
                          >
                            {leftStr}
                          </span>
                        )}
                      </td>
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button
                          type="button"
                          className="btn ghost sm blk-unblock-btn"
                          disabled={isRequestedAction}
                          onClick={() => unblockIp(r)}
                          aria-label={`Unblock ${r.ip}`}
                        >
                          {isRequestedAction ? 'Requested' : 'Unblock'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile Cards (<= 640px) */}
          <div className="blk-mobile-cards">
            {visibleActive.map((r) => {
              const leftStr = formatRemaining(r.liveSeconds, r.status);
              const isExpired = leftStr === 'expired';
              const reason = parseReasonDisplay(r);
              const actor = formatBlockActor(r, user?.username);
              const pending = isPendingApply(r);
              const isRequestedAction = pending && r.pending_action && r.pending_action !== 'block';
              return (
                <div key={r.id} className="blk-mobile-card">
                  <div className="blk-mobile-top">
                    <span className="mono blk-mobile-ip">{r.ip}</span>
                    {isPendingApply(r) ? (
                      <span className="blk-countdown pending mono">
                        {pendingBadgeLabel(r)}
                      </span>
                    ) : (
                      <span className={'blk-countdown mono' + (isExpired ? ' expired' : '')}>
                        {leftStr}
                      </span>
                    )}
                  </div>
                  <div style={{ marginTop: 2 }}>
                    <span className="alert-plain-title">{reason.title}</span>
                    {reason.sub && <span className="alert-tech-sub">{reason.sub}</span>}
                  </div>
                  <div className="blk-mobile-meta">
                    <span>{pending ? 'Requested' : 'Blocked'} by <b>{actor}</b></span>
                  </div>
                  <button
                    type="button"
                    className="btn ghost sm blk-unblock-btn"
                    style={{ width: '100%', marginTop: 6 }}
                    disabled={isRequestedAction}
                    onClick={() => unblockIp(r)}
                    aria-label={`Unblock ${r.ip}`}
                  >
                    {isRequestedAction ? 'Requested' : `Unblock ${r.ip}`}
                  </button>
                </div>
              );
            })}
          </div>
        </>
      )}

      {/* Collapsible Recent History (auto-expanded when there are no active blocks) */}
      {historyList.length > 0 && (
        <div className="blk-history-wrap" style={activeList.length === 0 ? { marginTop: 0, borderTop: 'none', paddingTop: 0 } : undefined}>
          {activeList.length > 0 && (
            <button
              type="button"
              className="blk-history-toggle"
              aria-expanded={showHistory}
              onClick={() => setShowHistory((v) => !v)}
            >
              <span>Recent history ({historyList.length})</span>
              <span className={'faq-chev' + (showHistory ? ' open' : '')} aria-hidden="true">▾</span>
            </button>
          )}

          {(showHistory || activeList.length === 0) && (
            <div className="blk-history-list">
              {visibleHistory.map((h) => {
                const actor = formatBlockActor(h, user?.username);
                return (
                  <div key={h.id} className="blk-history-row">
                    <span className="mono blk-history-ip">{h.ip}</span>
                    <span className="blk-history-badge mono">{h.status}</span>
                    <span className="blk-history-meta">
                      Blocked by {actor}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
}

