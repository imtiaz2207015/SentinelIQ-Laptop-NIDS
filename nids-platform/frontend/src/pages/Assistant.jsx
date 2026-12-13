import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useSearchParams } from 'react-router-dom';
import { alertsApi } from '../api';
import { useAuth } from '../AuthContext';
import { severity as sevOf, plainName, parseAlertTimeMs, groupRepeatedAlerts } from '../utils';
import { formatTimeParts, formatAbsoluteTime } from '../format';
import { Skeleton, Empty, SeverityBadge } from '../ui';
import '../assistant.css';

function splitVerdict(text = '') {
  const str = String(text || '');
  const m = str.match(/^\[(HIGH|MEDIUM|LOW)\]\s*/i);
  if (!m) return { level: '', verdict: '', body: str };
  const rest = str.slice(m[0].length);
  const k = rest.search(/[.!?](\s|$)/);
  const level = m[1].toLowerCase();
  if (k < 0) return { level, verdict: rest, body: '' };
  return { level, verdict: rest.slice(0, k + 1), body: rest.slice(k + 1).trim() };
}

function dayKey(t = '') {
  const ms = parseAlertTimeMs(t);
  if (!isNaN(ms)) {
    const d = new Date(ms);
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${dd}`;
  }
  return String(t || '').slice(0, 10);
}

function dayLabel(key) {
  const [y, m, d] = String(key || '').split('-').map(Number);
  if (!y || !m || !d) return key || 'Unknown date';
  const date = new Date(y, m - 1, d);
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const diff = Math.round((today - date) / 86400000);
  if (diff === 0) return 'Today';
  if (diff === 1) return 'Yesterday';
  return date.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

function groupByDay(burstGroups) {
  const sorted = [...burstGroups].sort((a, b) => {
    const ma = parseAlertTimeMs(a.primary?.time);
    const mb = parseAlertTimeMs(b.primary?.time);
    if (!isNaN(ma) && !isNaN(mb) && ma !== mb) return mb - ma;
    return String(b.primary?.time || '').localeCompare(String(a.primary?.time || ''));
  });
  const groups = [];
  for (const grp of sorted) {
    const key = dayKey(grp.primary?.time);
    let g = groups[groups.length - 1];
    if (!g || g.key !== key) {
      g = { key, label: dayLabel(key), items: [] };
      groups.push(g);
    }
    g.items.push(grp);
  }
  return groups;
}

function portOf(a) {
  return a && a.dport && a.dport !== '-' ? ':' + a.dport : '';
}

function Chevron() {
  return (
    <svg className="as-chev" width="18" height="18" viewBox="0 0 24 24" fill="none"
      stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

export default function Assistant() {
  const { token, user } = useAuth();
  const [searchParams] = useSearchParams();
  const targetAlertParam = searchParams.get('alert');
  const handledAlertRef = useRef(null);
  const [alerts, setAlerts] = useState([]);
  const [sel, setSel] = useState(null);
  const [selCount, setSelCount] = useState(1);
  const [res, setRes] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [closed, setClosed] = useState({});
  const [sevFilter, setSevFilter] = useState('');
  const [query, setQuery] = useState('');
  const [isMobile480, setIsMobile480] = useState(
    () => typeof window !== 'undefined' && window.matchMedia('(max-width: 480px)').matches
  );
  const reqId = useRef(0);
  const canRefresh = !!user;

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(max-width: 480px)');
    const onChange = (e) => setIsMobile480(e.matches);
    setIsMobile480(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    let alive = true;
    alertsApi('/?limit=100', { token })
      .then((d) => alive && setAlerts(Array.isArray(d?.alerts) ? d.alerts : []))
      .catch((e) => alive && setError(e.message))
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [token]);

  useEffect(() => {
    if (!targetAlertParam || !/^\d+$/.test(targetAlertParam.trim()) || loading) return;
    const aid = Number(targetAlertParam.trim());
    if (handledAlertRef.current === aid) return;
    handledAlertRef.current = aid;
    const found = alerts.find((a) => Number(a.id) === aid);
    if (found) {
      open(found);
      return;
    }
    alertsApi(`/${aid}`, { token })
      .then((a) => {
        if (a && a.id) open(a);
      })
      .catch(() => {});
  }, [targetAlertParam, alerts, loading, token]);

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    const qId = q.replace(/^#/, '').trim();
    return alerts.filter((a) => {
      if (sevFilter && sevOf(a.type) !== sevFilter) return false;
      if (!q) return true;
      return (
        (qId && String(a.id || '').includes(qId)) ||
        String(a.type || '').toLowerCase().includes(q) ||
        String(a.src || '').toLowerCase().includes(q) ||
        String(a.dst || '').toLowerCase().includes(q) ||
        String(a.dport || '').toLowerCase().includes(q) ||
        String(a.detail || '').toLowerCase().includes(q)
      );
    });
  }, [alerts, sevFilter, query]);

  const burstGroups = useMemo(() => {
    const sorted = [...filteredAlerts].sort((a, b) => {
      const ma = parseAlertTimeMs(a.time);
      const mb = parseAlertTimeMs(b.time);
      if (!isNaN(ma) && !isNaN(mb) && ma !== mb) return mb - ma;
      return String(b.time || '').localeCompare(String(a.time || ''));
    });
    return groupRepeatedAlerts(sorted);
  }, [filteredAlerts]);

  const groups = useMemo(() => groupByDay(burstGroups), [burstGroups]);

  useEffect(() => {
    if (!sel) return;
    const onKey = (e) => e.key === 'Escape' && close();
    window.addEventListener('keydown', onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKey);
      document.body.style.overflow = prev;
    };
  }, [sel]);

  function toggleDay(key) {
    setClosed((c) => ({ ...c, [key]: !c[key] }));
  }

  async function explainFor(a, refresh) {
    const id = ++reqId.current;
    setBusy(true);
    setError('');
    try {
      const r = await alertsApi(`/${a.id}/explain${refresh ? '?refresh=1' : ''}`, { token });
      if (id === reqId.current) setRes(r);
    } catch (e) {
      if (id === reqId.current) setError(e.message);
    } finally {
      if (id === reqId.current) setBusy(false);
    }
  }

  function open(a, count = 1) {
    setSel(a);
    setSelCount(count);
    setRes(null);
    setError('');
    explainFor(a, false);
  }

  function close() {
    reqId.current++;
    setSel(null);
    setSelCount(1);
    setRes(null);
    setBusy(false);
    setError('');
  }

  const sev = sel ? sevOf(sel.type) : '';
  const v = res ? splitVerdict(res.what) : null;
  const stepsList = Array.isArray(res?.steps) ? res.steps : [];

  const modal = sel && (
    <div className="as-overlay" onClick={close}>
      <section className="as-modal" onClick={(e) => e.stopPropagation()}>
        <button className="as-x" onClick={close} aria-label="Close">✕</button>

        <div className="as-top">
          <SeverityBadge level={sev} />
          <div>
            <h2>
              {plainName(sel.type, sel)}
              {selCount > 1 && (
                <span className="alerts-group-badge mono" style={{ marginLeft: 8 }} title={`${selCount} repeated alerts grouped within 10 minutes`}>
                  ×{selCount}
                </span>
              )}
            </h2>
            {plainName(sel.type, sel).toLowerCase() !== String(sel.type || '').toLowerCase() && (
              <span className="alert-tech-sub">{sel.type}</span>
            )}
          </div>
          <span className="mono as-alert-id">Alert #{sel.id}</span>
        </div>

        <div className="as-ipbox">
          <div><small>Source (attacker)</small><b>{sel.src || '—'}</b></div>
          <div><small>Target</small><b>{sel.dst || '-'}{portOf(sel)}</b></div>
          <div>
            <small>Time</small>
            {(() => {
              const tp = formatTimeParts(sel.time);
              return (
                <b className="mono" title={formatAbsoluteTime(sel.time)}>
                  {tp.date}{tp.age ? ` (${tp.age})` : ''}
                </b>
              );
            })()}
          </div>
        </div>
        {sel.detail && <p className="as-detail mono">{sel.detail}</p>}

        {busy && (
          <div className="as-thinking">
            <span className="as-spinner" />
            <span>Synthesizing incident explanation &amp; mitigation playbook...</span>
          </div>
        )}
        {error && <p className="as-error">{error}</p>}

        {res && (
          <div className="as-res">
            <div className="as-res-meta">
              <div className="as-res-badges">
                <span className={'as-from mono' + (res.source === 'claude' ? ' claude' : res.source === 'verified_fallback' ? ' fallback' : '')}>
                  {res.source === 'claude'
                    ? 'Explained by Claude AI'
                    : res.source === 'verified_fallback'
                      ? 'Verified Playbook Fallback'
                      : 'Built-in Security Playbook'}
                  {res.cached ? ' · saved' : ''}
                </span>
                {res.verification && (
                  <span
                    className={'as-verify-pill mono ' + (res.verification.accepted ? 'ok' : 'blocked')}
                    title={
                      `Faithfulness F=${Number(res.verification.faithfulness_score ?? 1).toFixed(2)} | ` +
                      `Entity=${Number(res.verification.entity_score ?? 1).toFixed(2)} | ` +
                      `Evidence=${Number(res.verification.evidence_score ?? 1).toFixed(2)} | ` +
                      `Safety=${Number(res.verification.safety_score ?? 1).toFixed(2)}`
                    }
                  >
                    {res.verification.accepted
                      ? `✓ SHAP-Verified (F=${Number(res.verification.faithfulness_score ?? 1).toFixed(2)})`
                      : `🛡 Injection/Hallucination Guard (F=${Number(res.verification.faithfulness_score ?? 0).toFixed(2)})`}
                  </span>
                )}
                {res.verification?.sanitized_input && (
                  <span className="as-verify-pill mono warn" title="Adversarial prompt-injection tokens were stripped from raw telemetry before LLM inference">
                    🛡 Prompt Sanitized
                  </span>
                )}
              </div>
              {res.note && <span className="as-note-inline">{res.note}</span>}
            </div>

            {v && v.level && <div className={'as-verdict as-v-' + v.level}>{v.verdict}</div>}

            <div className="as-card">
              <h3>What happened</h3>
              <p>{v && v.level ? (v.body || v.verdict) : (res.what || 'Suspicious network flow detected.')}</p>
            </div>
            <div className="as-card">
              <h3>How serious</h3>
              <p>{res.risk || 'Requires analyst verification.'}</p>
            </div>
            {stepsList.length > 0 && (
              <div className="as-card">
                <h3>What to do</h3>
                <ol>
                  {stepsList.map((s, i) => <li key={i}>{s}</li>)}
                </ol>
              </div>
            )}
            {res.source === 'claude' && (
              <p className="as-note">AI-generated analysis. Verify against firewall rules before blocking production hosts.</p>
            )}
          </div>
        )}

        <div className="as-actions">
          {canRefresh && res && res.ai_enabled && (
            <button className="as-btn ghost" onClick={() => explainFor(sel, true)} disabled={busy}>
              ↻ Ask Claude again
            </button>
          )}
          <button className="as-btn ghost" onClick={close}>Close</button>
        </div>
      </section>
    </div>
  );

  return (
    <div className="as">
      <div className="as-header">
        <div>
          <h2>AI Incident Assistant</h2>
        </div>
        <div className="as-header-meta mono">
          <span>{burstGroups.length} {burstGroups.length === 1 ? 'alert' : 'alerts'}</span>
          <span>{groups.length} {groups.length === 1 ? 'day' : 'days'}</span>
        </div>
      </div>

      {/* Quick Filter Bar */}
      {!loading && alerts.length > 0 && (
        <div className="card as-toolbar">
          <div className="as-search-wrap">
            <svg
              className="as-search-icon"
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <circle cx="11" cy="11" r="8" />
              <line x1="21" y1="21" x2="16.65" y2="16.65" />
            </svg>
            <input
              className="input as-search"
              placeholder={
                isMobile480
                  ? 'Search #ID, IP, attack'
                  : 'Search by #ID, IP, port, or threat...'
              }
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="as-sev-pills" role="group" aria-label="Filter by severity">
            {['', 'Critical', 'High', 'Medium'].map((sv) => (
              <button
                key={sv || 'all'}
                type="button"
                className={'an-pill' + (sevFilter === sv ? ' active' : '')}
                onClick={() => setSevFilter(sv)}
              >
                {sv || 'All'}
              </button>
            ))}
          </div>
        </div>
      )}

      {loading && (
        <div className="as-feed" style={{ display: 'grid', gap: 12 }}>
          {[0, 1, 2].map((i) => <Skeleton key={i} h={110} r={8} />)}
        </div>
      )}

      {!loading && filteredAlerts.length === 0 && (
        <div className="card as-feed">
          <Empty
            title={alerts.length === 0 ? 'No alerts to explain yet' : 'No alerts match your filter'}
            note={
              alerts.length === 0
                ? 'Detections from the live sensor will be grouped by day here for instant AI triage.'
                : 'Try clearing your search or selecting All severities above.'
            }
          />
        </div>
      )}

      {!sel && error && <p className="as-error">{error}</p>}

      <div className="as-feed">
        {groups.map((g) => {
          const isClosed = !!closed[g.key];
          return (
            <div key={g.key} className={'as-day' + (isClosed ? ' closed' : '')}>
              <div
                className="as-day-head"
                role="button"
                tabIndex={0}
                aria-expanded={!isClosed}
                onClick={() => toggleDay(g.key)}
                onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), toggleDay(g.key))}
              >
                <div className="as-day-title">
                  <span>{g.label}</span>
                </div>
                <span className="as-day-right">
                  <small className="mono">{g.items.length} {g.items.length === 1 ? 'alert' : 'alerts'}</small>
                  <Chevron />
                </span>
              </div>

              {!isClosed && (
                <div className="as-day-list">
                  {g.items.map((grp) => {
                    const a = grp.primary;
                    const count = grp.items.length;
                    const s = sevOf(a.type);
                    const friendly = plainName(a.type, a);
                    const showTech = friendly.toLowerCase() !== String(a.type || '').toLowerCase();
                    const tp = formatTimeParts(a.time);
                    return (
                      <div key={grp.key} className="as-row" onClick={() => open(a, count)}>
                        <div className="as-r-sev">
                          <SeverityBadge level={s} />
                        </div>
                        <div className="as-r-attack">
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                            <span className="mono" style={{ opacity: 0.6, fontSize: 12 }}>#{a.id}</span>
                            <b className="alert-plain-title">{friendly}</b>
                            {count > 1 && (
                              <span
                                className="alerts-group-badge mono"
                                title={`${count} repeated alerts grouped within 10 minutes`}
                              >
                                ×{count}
                              </span>
                            )}
                          </div>
                          {showTech && <span className="alert-tech-sub">{a.type}</span>}
                        </div>
                        <div className="as-r-ip mono">
                          <span className="as-ip-src">{a.src || '—'}</span>
                        </div>
                        <div className="as-r-time mono" title={formatAbsoluteTime(a.time)}>
                          <span className="as-time-main">{tp.clock}</span>
                        </div>
                        <button
                          type="button"
                          className="as-btn sm as-explain-btn"
                          onClick={(e) => { e.stopPropagation(); open(a, count); }}
                        >
                          Explain
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {modal && createPortal(modal, document.body)}
    </div>
  );
}
