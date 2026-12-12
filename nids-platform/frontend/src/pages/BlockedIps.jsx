import { useState, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useBlockedIps, formatRemaining, parseReasonDisplay, formatBlockActor, isPendingApply, pendingBadgeLabel } from '../BlockedIps';
import { formatTimeParts, formatAbsoluteTime, parseTimeMs } from '../format';
import { useAuth } from '../AuthContext';
import { Skeleton, ErrorBox, Empty } from '../ui';

const HISTORY_PAGE_SIZE = 10;

function sourceOf(r) {
  const s = String(r.source || (r.blocked_by === 'auto' ? 'auto' : 'manual')).toLowerCase();
  return s === 'auto' ? 'auto' : 'manual';
}

export default function BlockedIps() {
  const { user } = useAuth();
  const isViewer = String(user?.role || '').toLowerCase() === 'viewer';
  const {
    loading,
    error,
    activeList,
    historyList,
    toastErr,
    clearToast,
    unblockIp,
  } = useBlockedIps();

  const [histFilter, setHistFilter] = useState('all');
  const [visibleCount, setVisibleCount] = useState(HISTORY_PAGE_SIZE);
  const [showHistory, setShowHistory] = useState(false);

  const expiredCount = useMemo(
    () => historyList.filter((r) => String(r.status || '').toLowerCase() === 'expired').length,
    [historyList]
  );

  const unblockedCount = useMemo(
    () => historyList.filter((r) => String(r.status || '').toLowerCase() === 'unblocked').length,
    [historyList]
  );

  const sortedHistory = useMemo(() => {
    return [...historyList].sort((a, b) => {
      const ta = parseTimeMs(a.resolved_at || a.blocked_at);
      const tb = parseTimeMs(b.resolved_at || b.blocked_at);
      const aOk = !isNaN(ta);
      const bOk = !isNaN(tb);
      if (aOk && bOk && ta !== tb) return tb - ta;
      if (aOk !== bOk) return bOk ? 1 : -1;
      return (Number(b.id) || 0) - (Number(a.id) || 0);
    });
  }, [historyList]);

  const filteredHistory = useMemo(() => {
    if (histFilter === 'all') return sortedHistory;
    return sortedHistory.filter(
      (r) => String(r.status || '').toLowerCase() === histFilter
    );
  }, [sortedHistory, histFilter]);

  const visibleHistory = filteredHistory.slice(0, visibleCount);

  function selectHistFilter(f) {
    setHistFilter(f);
    setVisibleCount(HISTORY_PAGE_SIZE);
  }

  return (
    <div className="blk-page" style={{ display: 'grid', gap: 18 }}>
      <div>
        <h2>Blocked IPs</h2>
      </div>

      {error && <ErrorBox message={error} />}

      {toastErr && (
        <div className="help-banner err" role="alert" style={{ justifyContent: 'space-between' }}>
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

      {/* Active Blocks (shown when there are active blocks, or as the single onboarding empty state when no blocks exist at all) */}
      {(loading || activeList.length > 0 || sortedHistory.length === 0) && (
        <section className="card blk-section-card" aria-labelledby="active-blocks-heading">
          <div className="band-head">
            <div>
              <h3 id="active-blocks-heading">Active blocks</h3>
            </div>
            <span className="badge mono">{activeList.length} active</span>
          </div>

          {loading ? (
            <div style={{ display: 'grid', gap: 10 }}>
              {[0, 1, 2].map((i) => <Skeleton key={i} h={46} r={8} />)}
            </div>
          ) : activeList.length === 0 ? (
            <div className="blk-empty">
              <div className="blk-empty-icon" aria-hidden="true">
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
                  <polyline points="9 12 11 14 15 10" />
                </svg>
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <p style={{ margin: 0, color: 'var(--text)', fontWeight: 500 }}>
                  No IPs have been blocked yet. You can block a suspicious device from any alert on the Alerts page.
                </p>
              </div>
              <Link to="/alerts" className="btn sm" style={{ whiteSpace: 'nowrap' }}>
                Go to Alerts
              </Link>
            </div>
          ) : (
            <>
              {/* Desktop Table (clean 5 columns) */}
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
                    {activeList.map((r) => {
                      const leftStr = formatRemaining(r.liveSeconds, r.status);
                      const isExpired = leftStr === 'expired';
                      const reason = parseReasonDisplay(r);
                      const actor = formatBlockActor(r, user?.username);
                      const pending = isPendingApply(r);
                      const isRequestedAction = pending && r.pending_action && r.pending_action !== 'block';
                      return (
                        <tr key={r.id}>
                          <td className="mono" style={{ whiteSpace: 'nowrap', fontWeight: 600 }}>
                            {r.ip}
                          </td>
                          <td>
                            {r.alert_id && reason.includesAlertId ? (
                              <Link to={`/alerts?alert=${r.alert_id}`} className="alert-plain-title blk-alert-link">
                                {reason.title} →
                              </Link>
                            ) : (
                              <span className="alert-plain-title">{reason.title}</span>
                            )}
                            {(reason.sub || (r.alert_id && !reason.includesAlertId)) && (
                              <div className="alerts-type-subline">
                                {reason.sub && <span className="alert-tech-sub">{reason.sub}</span>}
                                {r.alert_id && !reason.includesAlertId && (
                                  <Link to={`/alerts?alert=${r.alert_id}`} className="blk-alert-link mono" style={{ fontSize: 12 }}>
                                    Alert #{r.alert_id} →
                                  </Link>
                                )}
                              </div>
                            )}
                          </td>
                          <td style={{ whiteSpace: 'nowrap' }}>
                            <span style={{ display: 'block', fontSize: 13 }}>
                              {pending ? `Requested by ${actor}` : `Blocked by ${actor}`}
                            </span>
                          </td>
                          <td style={{ whiteSpace: 'nowrap' }}>
                            {isPendingApply(r) ? (
                              <span
                                className="blk-countdown pending mono"
                                title="Queued while sensor is offline — will apply automatically when sensor reconnects"
                              >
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

              {/* Mobile Stacked Cards */}
              <div className="blk-mobile-cards">
                {activeList.map((r) => {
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
                          <span
                            className={'blk-countdown mono' + (isExpired ? ' expired' : '')}
                            title={r.expires_at ? `Expires ${formatAbsoluteTime(r.expires_at)}` : undefined}
                          >
                            {leftStr}
                          </span>
                        )}
                      </div>
                      <div style={{ marginTop: 2 }}>
                        {r.alert_id && reason.includesAlertId ? (
                          <Link to={`/alerts?alert=${r.alert_id}`} className="alert-plain-title blk-alert-link">
                            {reason.title} →
                          </Link>
                        ) : (
                          <span className="alert-plain-title">{reason.title}</span>
                        )}
                        {reason.sub && <span className="alert-tech-sub">{reason.sub}</span>}
                      </div>
                      <div className="blk-mobile-meta">
                        <span>{pending ? 'Requested' : 'Blocked'} by <b>{actor}</b></span>
                        {r.alert_id && !reason.includesAlertId && (
                          <Link to={`/alerts?alert=${r.alert_id}`} className="mono blk-alert-link">
                            Alert #{r.alert_id} →
                          </Link>
                        )}
                      </div>
                      <button
                        type="button"
                        className="btn ghost sm blk-unblock-btn"
                        style={{ width: '100%', marginTop: 6 }}
                        disabled={isRequestedAction}
                        onClick={() => unblockIp(r)}
                        aria-label={`Unblock ${r.ip}`}
                      >
                        {isRequestedAction ? 'Requested' : 'Unblock'}
                      </button>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </section>
      )}

      {/* Collapsible History Section (folded by default) */}
      {!loading && sortedHistory.length > 0 && (
        <section className="card blk-section-card" aria-labelledby="history-blocks-heading">
          <div className="band-head" style={{ marginBottom: showHistory ? undefined : 0 }}>
            <h3 id="history-blocks-heading">History</h3>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              {showHistory && (
                <div className="alerts-sev-row" role="group" aria-label="Filter block history" style={{ margin: 0 }}>
                  {[
                    { key: 'all', label: 'All', count: sortedHistory.length },
                    { key: 'expired', label: 'Expired', count: expiredCount },
                    { key: 'unblocked', label: 'Unblocked', count: unblockedCount },
                  ].map((chip) => {
                    const active = histFilter === chip.key;
                    return (
                      <button
                        key={chip.key}
                        type="button"
                        aria-pressed={active}
                        className={'alerts-sev-pill' + (active ? ' active' : '')}
                        onClick={() => selectHistFilter(chip.key)}
                      >
                        <span>{chip.label}</span>
                        <span className="mono alerts-sev-pill-count">{chip.count}</span>
                      </button>
                    );
                  })}
                </div>
              )}
              <button
                type="button"
                className="btn ghost sm"
                aria-expanded={showHistory}
                onClick={() => setShowHistory((v) => !v)}
              >
                {showHistory ? 'Hide history ▴' : `Show history (${sortedHistory.length}) ▾`}
              </button>
            </div>
          </div>

          {showHistory && (filteredHistory.length === 0 ? (
          <Empty
            title={sortedHistory.length === 0 ? 'No block history yet' : `No ${histFilter} entries`}
            note="Expired and manually unblocked IPs will appear here newest first."
          />
        ) : (
          <>
            {/* Desktop History Table (clean 4 columns) */}
            <div className="table-scroll-wrap blk-desktop-table">
              <table className="table">
                <thead>
                  <tr>
                    <th>IP Address</th>
                    <th>Reason</th>
                    <th>Status</th>
                    <th>Activity</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleHistory.map((h) => {
                    const st = String(h.status || 'expired').toLowerCase();
                    const reason = parseReasonDisplay(h);
                    const actor = formatBlockActor(h, user?.username);
                    return (
                      <tr key={h.id}>
                        <td className="mono" style={{ whiteSpace: 'nowrap', fontWeight: 600 }}>
                          {h.ip}
                        </td>
                        <td>
                          {h.alert_id && reason.includesAlertId ? (
                            <Link to={`/alerts?alert=${h.alert_id}`} className="alert-plain-title blk-alert-link">
                              {reason.title} →
                            </Link>
                          ) : (
                            <span className="alert-plain-title">{reason.title}</span>
                          )}
                          {(reason.sub || (h.alert_id && !reason.includesAlertId)) && (
                            <div className="alerts-type-subline">
                              {reason.sub && <span className="alert-tech-sub">{reason.sub}</span>}
                              {h.alert_id && !reason.includesAlertId && (
                                <Link to={`/alerts?alert=${h.alert_id}`} className="blk-alert-link mono" style={{ fontSize: 12 }}>
                                  Alert #{h.alert_id} →
                                </Link>
                              )}
                            </div>
                          )}
                        </td>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <span className={'blk-history-badge mono ' + st}>{st}</span>
                        </td>
                        <td>
                          <span style={{ display: 'block', fontSize: 13 }}>
                            Blocked by {actor}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile History Cards */}
            <div className="blk-mobile-cards">
              {visibleHistory.map((h) => {
                const st = String(h.status || 'expired').toLowerCase();
                const reason = parseReasonDisplay(h);
                const actor = formatBlockActor(h, user?.username);
                return (
                  <div key={h.id} className="blk-mobile-card">
                    <div className="blk-mobile-top">
                      <span className="mono blk-mobile-ip">{h.ip}</span>
                      <span className={'blk-history-badge mono ' + st}>{st}</span>
                    </div>
                    <div style={{ marginTop: 2 }}>
                      {h.alert_id && reason.includesAlertId ? (
                        <Link to={`/alerts?alert=${h.alert_id}`} className="alert-plain-title blk-alert-link">
                          {reason.title} →
                        </Link>
                      ) : (
                        <span className="alert-plain-title">{reason.title}</span>
                      )}
                      {reason.sub && <span className="alert-tech-sub">{reason.sub}</span>}
                    </div>
                    <div className="blk-mobile-meta">
                      <span>
                        Blocked by <b>{actor}</b>
                      </span>
                      {h.alert_id && !reason.includesAlertId && (
                        <Link to={`/alerts?alert=${h.alert_id}`} className="mono blk-alert-link">
                          Alert #{h.alert_id} →
                        </Link>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {filteredHistory.length > visibleCount && (
              <div style={{ display: 'flex', justifyContent: 'center', marginTop: 14 }}>
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() => setVisibleCount((n) => n + HISTORY_PAGE_SIZE)}
                >
                  Show more ({filteredHistory.length - visibleCount} remaining)
                </button>
              </div>
            )}
          </>
          ))}
        </section>
      )}
    </div>
  );
}
