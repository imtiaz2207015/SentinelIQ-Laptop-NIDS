import { useState, useEffect, useRef } from 'react';
import { useAuth } from '../AuthContext';
import { alertsApi } from '../api';
import { formatTimestamp, formatAbsoluteTime } from '../format';

const STARTER_CARDS = [
  {
    title: 'Summarize today’s threats',
    sub: 'Overview of alerts from the last 24 hours',
    prompt: 'Summarize recent threats on my laptop (last 24h)',
    icon: (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
      </svg>
    ),
  },
  {
    title: 'Top attacker IP analysis',
    sub: 'Check who scanned or flooded most & block advice',
    prompt: 'Which IP attacked me most & should I block it?',
    icon: (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="10" />
        <line x1="12" y1="8" x2="12" y2="12" />
        <line x1="12" y1="16" x2="12.01" y2="16" />
      </svg>
    ),
  },
  {
    title: 'Inspect live .exe apps',
    sub: 'Review active Windows processes using the network',
    prompt: 'Are any suspicious .exe apps running right now?',
    icon: (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="2" y="3" width="20" height="14" rx="2" />
        <line x1="8" y1="21" x2="16" y2="21" />
        <line x1="12" y1="17" x2="12" y2="21" />
      </svg>
    ),
  },
  {
    title: 'Firewall & protection audit',
    sub: 'Review active IP blocks and sensor health',
    prompt: 'Check my firewall blocks & protection status',
    icon: (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" />
        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
      </svg>
    ),
  },
];

const MAX_CHARS = 500;

function renderInline(text) {
  const parts = String(text || '').split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      return <strong key={idx}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith('`') && part.endsWith('`') && part.length > 2) {
      return <code key={idx} className="sc-inline-code mono">{part.slice(1, -1)}</code>;
    }
    return part;
  });
}

function isTableSep(line) {
  return /^\|?[\s:-]+\|[\s|:-]*$/.test(line.trim());
}

function splitTableRow(line) {
  let s = line.trim();
  if (s.startsWith('|')) s = s.slice(1);
  if (s.endsWith('|')) s = s.slice(0, -1);
  return s.split('|').map((c) => c.trim());
}

function FormattedMessage({ content }) {
  const lines = String(content || '').split('\n');
  const blocks = [];
  let listItems = [];
  let listType = null;
  let tableRows = [];
  let inCode = false;
  let codeLines = [];

  function flushList() {
    if (!listItems.length) return;
    const Tag = listType === 'ol' ? 'ol' : 'ul';
    blocks.push(
      <Tag key={`list-${blocks.length}`} className="sc-fmt-list">
        {listItems.map((item, i) => (
          <li key={i}>{renderInline(item)}</li>
        ))}
      </Tag>
    );
    listItems = [];
    listType = null;
  }

  function flushTable() {
    if (!tableRows.length) return;
    const filtered = tableRows.filter((r) => !isTableSep(r));
    if (filtered.length > 0) {
      const head = splitTableRow(filtered[0]);
      const body = filtered.slice(1).map(splitTableRow);
      blocks.push(
        <div key={`tbl-${blocks.length}`} className="sc-fmt-table-wrap">
          <table className="sc-fmt-table">
            <thead>
              <tr>
                {head.map((h, idx) => (
                  <th key={idx}>{renderInline(h)}</th>
                ))}
              </tr>
            </thead>
            {body.length > 0 && (
              <tbody>
                {body.map((row, rIdx) => (
                  <tr key={rIdx}>
                    {row.map((cell, cIdx) => (
                      <td key={cIdx}>{renderInline(cell)}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            )}
          </table>
        </div>
      );
    }
    tableRows = [];
  }

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();

    if (trimmed.startsWith('```')) {
      flushList();
      flushTable();
      if (inCode) {
        blocks.push(
          <pre key={`code-${blocks.length}`} className="sc-fmt-pre mono">
            <code>{codeLines.join('\n')}</code>
          </pre>
        );
        codeLines = [];
        inCode = false;
      } else {
        inCode = true;
      }
      continue;
    }

    if (inCode) {
      codeLines.push(raw);
      continue;
    }

    if (!trimmed) {
      flushList();
      flushTable();
      continue;
    }

    // Markdown table row
    if (trimmed.includes('|') && (trimmed.startsWith('|') || trimmed.endsWith('|') || tableRows.length > 0)) {
      flushList();
      tableRows.push(trimmed);
      continue;
    } else if (tableRows.length > 0) {
      flushTable();
    }

    // Markdown headings (#, ##, ###, ####)
    const hMatch = trimmed.match(/^#{1,4}\s+(.+)$/);
    if (hMatch) {
      flushList();
      blocks.push(
        <h4 key={`h-${blocks.length}`} className="sc-fmt-h">
          {renderInline(hMatch[1])}
        </h4>
      );
      continue;
    }

    const ulMatch = trimmed.match(/^[-*•]\s+(.+)$/);
    const olMatch = trimmed.match(/^\d+[.)]\s+(.+)$/);
    if (ulMatch) {
      if (listType && listType !== 'ul') flushList();
      listType = 'ul';
      listItems.push(ulMatch[1]);
      continue;
    }
    if (olMatch) {
      if (listType && listType !== 'ol') flushList();
      listType = 'ol';
      listItems.push(olMatch[1]);
      continue;
    }
    flushList();
    blocks.push(
      <p key={`p-${blocks.length}`} className="sc-fmt-p">
        {renderInline(trimmed)}
      </p>
    );
  }
  if (codeLines.length > 0) {
    blocks.push(
      <pre key={`code-${blocks.length}`} className="sc-fmt-pre mono">
        <code>{codeLines.join('\n')}</code>
      </pre>
    );
  }
  flushList();
  flushTable();

  return <div className="sc-fmt">{blocks}</div>;
}

export default function SecurityChat() {
  const { token } = useAuth();
  const [sessions, setSessions] = useState([]);
  const [activeSessionId, setActiveSessionId] = useState(null);
  const [todayDay, setTodayDay] = useState('');
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [messages, setMessages] = useState([]);
  const [used, setUsed] = useState(0);
  const [limit, setLimit] = useState(20);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [error, setError] = useState('');
  const [copiedId, setCopiedId] = useState(null);

  function formatDayHeading(dayStr, refToday) {
    if (!dayStr) return 'Earlier';
    if (refToday && dayStr === refToday) return 'Today';
    const [y, m, d] = dayStr.split('-').map(Number);
    if (!y || !m || !d) return dayStr;
    const dt = new Date(y, m - 1, d);
    const ref = refToday ? new Date(...refToday.split('-').map((n, i) => (i === 1 ? Number(n) - 1 : Number(n)))) : new Date();
    ref.setHours(0, 0, 0, 0);
    const diff = Math.round((ref - dt) / 86400000);
    if (diff === 0) return 'Today';
    if (diff === 1) return 'Yesterday';
    return dt.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  }

  async function selectSession(sid) {
    if (sending) return;
    setActiveSessionId(sid);
    setError('');
    setLoading(true);
    try {
      const hist = await alertsApi(`/chat/history?session_id=${encodeURIComponent(sid)}`, { token });
      setMessages(Array.isArray(hist?.messages) ? hist.messages : []);
    } catch (e) {
      setError(e.message || 'Could not load conversation.');
    } finally {
      setLoading(false);
    }
  }

  function startNewChat() {
    if (sending) return;
    setActiveSessionId(null);
    setMessages([]);
    setError('');
    if (textareaRef.current) textareaRef.current.focus();
  }

  async function deleteSession(sid, e) {
    if (e) e.stopPropagation();
    if (sending) return;
    try {
      await alertsApi(`/chat/sessions/${encodeURIComponent(sid)}`, { method: 'DELETE', token });
      setSessions((prev) => prev.filter((s) => s.id !== sid));
      if (activeSessionId === sid) {
        setActiveSessionId(null);
        setMessages([]);
      }
    } catch (err) {
      setError(err.message || 'Could not delete conversation.');
    }
  }

  async function copyReply(id, text) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
    } catch {
      /* ignore */
    }
  }

  const listEndRef = useRef(null);
  const textareaRef = useRef(null);
  const tmpSeqRef = useRef(1);

  useEffect(() => {
    let alive = true;
    Promise.all([
      alertsApi('/chat/sessions', { token }),
      alertsApi('/chat/history', { token }),
      alertsApi('/chat/usage', { token }),
    ])
      .then(([sessRes, hist, usage]) => {
        if (!alive) return;
        const sessList = Array.isArray(sessRes?.sessions) ? sessRes.sessions : [];
        setSessions(sessList);
        setTodayDay(sessRes?.today || hist?.today || usage?.today || '');
        setActiveSessionId(hist?.session_id || null);
        setMessages(Array.isArray(hist?.messages) ? hist.messages : []);
        setUsed(Number(usage?.used) || 0);
        setLimit(Number(usage?.limit) || 20);
      })
      .catch((e) => {
        if (alive) setError(e.message || 'Could not load chat history.');
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [token]);

  useEffect(() => {
    if (listEndRef.current && typeof listEndRef.current.scrollIntoView === 'function') {
      listEndRef.current.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [messages, sending]);

  const atLimit = used >= limit;

  async function sendMessage(rawText) {
    const text = String(rawText ?? input).trim();
    if (!text || sending || atLimit) return;
    if (text.length > MAX_CHARS) {
      setError(`Message is too long (maximum ${MAX_CHARS} characters).`);
      return;
    }

    setError('');
    setInput('');
    if (textareaRef.current) {
      textareaRef.current.style.height = '34px';
    }

    const tempId = `tmp-${tmpSeqRef.current++}`;
    const optimisticUser = {
      id: tempId,
      role: 'user',
      content: text,
      created_at: new Date().toISOString().slice(0, 19).replace('T', ' '),
    };
    setMessages((prev) => [...prev, optimisticUser]);
    setSending(true);

    try {
      const res = await alertsApi('/chat', {
        method: 'POST',
        token,
        body: activeSessionId ? { message: text, session_id: activeSessionId } : { message: text },
      });
      setMessages((prev) => {
        const withoutTmp = prev.filter((m) => m.id !== tempId);
        const savedUser = res.user_message || optimisticUser;
        const savedAssistant = res.assistant_message || {
          id: `asst-${tmpSeqRef.current++}`,
          role: 'assistant',
          content: res.reply,
          created_at: new Date().toISOString().slice(0, 19).replace('T', ' '),
        };
        return [...withoutTmp, savedUser, savedAssistant];
      });
      if (res.session?.id) {
        setActiveSessionId(res.session.id);
        setSessions((prev) => {
          const rest = prev.filter((s) => s.id !== res.session.id);
          return [{ ...res.session, message_count: (res.session.message_count || 0) + 2 }, ...rest];
        });
      }
      if (typeof res.used === 'number') setUsed(res.used);
      if (typeof res.limit === 'number') setLimit(res.limit);
    } catch (e) {
      setMessages((prev) => prev.filter((m) => m.id !== tempId));
      setInput(text);
      setError(e.message || 'Could not reach AI Chat. Please try again.');
      if (e.status === 429) {
        setUsed(limit);
      }
    } finally {
      setSending(false);
    }
  }

  async function handleClear() {
    if (clearing || sending || messages.length === 0) return;
    setClearing(true);
    setError('');
    try {
      const qs = activeSessionId ? `?session_id=${encodeURIComponent(activeSessionId)}` : '';
      await alertsApi(`/chat/history${qs}`, { method: 'DELETE', token });
      if (activeSessionId) {
        setSessions((prev) => prev.filter((s) => s.id !== activeSessionId));
        setActiveSessionId(null);
      } else {
        setSessions([]);
      }
      setMessages([]);
    } catch (e) {
      setError(e.message || 'Could not clear chat history.');
    } finally {
      setClearing(false);
    }
  }

  function handleKeyDown(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  }

  function handleInputChange(e) {
    const val = e.target.value;
    setInput(val);
    if (error) setError('');
    const el = e.target;
    el.style.height = '34px';
    el.style.height = `${Math.min(Math.max(el.scrollHeight, 34), 130)}px`;
  }

  function findPromptBefore(idx) {
    for (let i = idx - 1; i >= 0; i--) {
      if (messages[i]?.role === 'user' && messages[i]?.content) {
        return messages[i].content;
      }
    }
    return '';
  }

  const groupedSessions = [];
  for (const s of sessions) {
    const heading = formatDayHeading(s.day, todayDay);
    let grp = groupedSessions[groupedSessions.length - 1];
    if (!grp || grp.heading !== heading) {
      grp = { heading, items: [] };
      groupedSessions.push(grp);
    }
    grp.items.push(s);
  }

  return (
    <div className="sc-page">
      <aside className={'sc-sidebar' + (sidebarOpen ? '' : ' collapsed')} aria-label="Daily chat conversations">
        <div className="sc-side-top">
          <button type="button" className="sc-new-btn" onClick={startNewChat} disabled={sending}>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <line x1="12" y1="5" x2="12" y2="19" />
              <line x1="5" y1="12" x2="19" y2="12" />
            </svg>
            <span>New Chat</span>
          </button>
        </div>
        <div className="sc-side-list">
          {groupedSessions.length === 0 ? (
            <p className="sc-side-empty">No past conversations yet. Each new day opens a fresh feed.</p>
          ) : (
            groupedSessions.map((grp) => (
              <div key={grp.heading} className="sc-side-group">
                <div className="sc-side-day mono">{grp.heading}</div>
                {grp.items.map((s) => (
                  <div
                    key={s.id}
                    role="button"
                    tabIndex={0}
                    className={'sc-side-item' + (activeSessionId === s.id ? ' active' : '')}
                    onClick={() => selectSession(s.id)}
                    onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && selectSession(s.id)}
                    title={s.title}
                  >
                    <svg className="sc-side-ico" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
                    </svg>
                    <span className="sc-side-title">{s.title}</span>
                    <button
                      type="button"
                      className="sc-side-del"
                      aria-label="Delete conversation"
                      title="Delete conversation"
                      onClick={(e) => deleteSession(s.id, e)}
                    >
                      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                        <line x1="18" y1="6" x2="6" y2="18" />
                        <line x1="6" y1="6" x2="18" y2="18" />
                      </svg>
                    </button>
                  </div>
                ))}
              </div>
            ))
          )}
        </div>
      </aside>

      <section className="sc-shell" aria-label="Security advisor conversation">
        <div className="sc-chat-bar">
          <button
            type="button"
            className="sc-side-toggle"
            onClick={() => setSidebarOpen((o) => !o)}
            title={sidebarOpen ? 'Hide chat history' : 'Show chat history'}
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <rect x="3" y="3" width="18" height="18" rx="2" />
              <line x1="9" y1="3" x2="9" y2="21" />
            </svg>
            <span>{sidebarOpen ? 'Hide History' : 'Chat History'}</span>
          </button>
          <span className="sc-live-pill mono">
            <span className="sc-live-dot" aria-hidden="true" />
            Live Copilot · {todayDay || 'Today'}
          </span>
        </div>

        {/* Scrollable Editorial Message Stream */}
        <div className="sc-messages" role="log" aria-live="polite" aria-label="Chat messages">
          <div className="sc-stream">
            {loading ? (
              <div className="sc-empty">
                <p className="mono" style={{ color: 'var(--muted)' }}>Loading conversation...</p>
              </div>
            ) : messages.length === 0 && !sending ? (
              <div className="sc-empty">
                <div className="sc-hero-badge" aria-hidden="true">
                  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
                    <circle cx="12" cy="12" r="2.2" fill="currentColor" />
                  </svg>
                </div>
                <h3>SentinelIQ Security Copilot</h3>
                <p>
                  Fresh daily feed connected to your laptop&apos;s live alerts, firewall blocks, and running apps.
                </p>
                <div className="sc-card-grid" role="group" aria-label="Starter questions">
                  {STARTER_CARDS.map((card) => (
                    <button
                      key={card.title}
                      type="button"
                      className="sc-starter-card"
                      disabled={sending || atLimit}
                      onClick={() => sendMessage(card.prompt)}
                    >
                      <span className="sc-starter-ico" aria-hidden="true">{card.icon}</span>
                      <span className="sc-starter-txt">
                        <strong>{card.title}</strong>
                        <small>{card.sub}</small>
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              <>
                {messages.map((m, idx) => {
                  const isUser = m.role === 'user';
                  if (isUser) {
                    return (
                      <div key={m.id} className="sc-msg-row is-user">
                        <div
                          className="sc-user-pill"
                          title={m.created_at ? formatAbsoluteTime(m.created_at) : ''}
                        >
                          {m.content}
                        </div>
                      </div>
                    );
                  }

                  const prevPrompt = findPromptBefore(idx);
                  const isCopied = copiedId === m.id;

                  return (
                    <article key={m.id} className="sc-ai-turn">
                      <div className="sc-ai-head">
                        <span className="sc-ai-avatar" aria-hidden="true">
                          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
                            <circle cx="12" cy="12" r="2.2" fill="currentColor" />
                          </svg>
                        </span>
                        <span className="sc-ai-name">SentinelIQ Live Copilot</span>
                      </div>

                      <div className="sc-ai-body">
                        <div className="sc-ai-prose">
                          <FormattedMessage content={m.content} />
                        </div>

                        {/* Subtle AI Action Toolbar (Copy + Regenerate + Timestamp) */}
                        <div className="sc-ai-toolbar">
                          <button
                            type="button"
                            className={'sc-icon-btn' + (isCopied ? ' active' : '')}
                            onClick={() => copyReply(m.id, m.content)}
                            title={isCopied ? 'Copied' : 'Copy response'}
                            aria-label="Copy response"
                          >
                            {isCopied ? (
                              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                                <polyline points="20 6 9 17 4 12" />
                              </svg>
                            ) : (
                              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                                <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                              </svg>
                            )}
                          </button>

                          {prevPrompt && (
                            <button
                              type="button"
                              className="sc-icon-btn"
                              disabled={sending || atLimit}
                              onClick={() => sendMessage(prevPrompt)}
                              title="Regenerate response"
                              aria-label="Regenerate response"
                            >
                              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
                                <polyline points="1 4 1 10 7 10" />
                                <polyline points="23 20 23 14 17 14" />
                                <path d="M20.49 9A9 9 0 0 0 5.64 5.64L1 10m22 4l-4.64 4.36A9 9 0 0 1 3.51 15" />
                              </svg>
                            </button>
                          )}

                          {m.created_at && (
                            <span
                              className="sc-turn-time mono"
                              title={formatAbsoluteTime(m.created_at)}
                            >
                              {formatTimestamp(m.created_at)}
                            </span>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })}

                {sending && (
                  <div className="sc-ai-turn" role="status" aria-label="Thinking">
                    <div className="sc-ai-head">
                      <span className="sc-ai-avatar" aria-hidden="true">
                        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
                          <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
                          <circle cx="12" cy="12" r="2.2" fill="currentColor" />
                        </svg>
                      </span>
                      <span className="sc-ai-name">SentinelIQ AI</span>
                    </div>
                    <div className="sc-ai-body">
                      <div className="sc-typing">
                        <span className="sc-dot" />
                        <span className="sc-dot" />
                        <span className="sc-dot" />
                      </div>
                    </div>
                  </div>
                )}
              </>
            )}
            <div ref={listEndRef} />
          </div>
        </div>

        {/* Error Banner */}
        {error && (
          <div className="sc-error-wrap">
            <div className="help-banner err" role="alert">
              <span>!</span>
              <span>{error}</span>
            </div>
          </div>
        )}

        {/* Floating Pill Composer Bar */}
        <div className="sc-composer-outer">
          <form
            className="sc-pill-bar"
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
          >
            <button
              type="button"
              className="sc-plus-btn"
              onClick={handleClear}
              disabled={clearing || sending || messages.length === 0}
              title={messages.length ? 'New conversation (clear chat)' : 'New conversation'}
              aria-label="New conversation"
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <line x1="12" y1="5" x2="12" y2="19" />
                <line x1="5" y1="12" x2="19" y2="12" />
              </svg>
            </button>

            <textarea
              ref={textareaRef}
              className="sc-pill-input"
              rows={1}
              maxLength={MAX_CHARS}
              placeholder={
                atLimit
                  ? `Daily limit reached (${limit}/${limit} messages today)`
                  : 'Write a message...'
              }
              aria-label="Write a message"
              value={input}
              disabled={sending || atLimit}
              onChange={handleInputChange}
              onKeyDown={handleKeyDown}
            />

            <span
              className={'mono sc-quota-tag' + (atLimit ? ' at-limit' : '')}
              title={`${used} of ${limit} daily AI messages used`}
            >
              {used}/{limit}
            </span>

            <button
              type="submit"
              className="sc-pill-send"
              disabled={sending || atLimit || !input.trim()}
              aria-label="Send message"
              title="Send message"
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
                <line x1="12" y1="19" x2="12" y2="5" />
                <polyline points="5 12 12 5 19 12" />
              </svg>
            </button>
          </form>
        </div>
      </section>
    </div>
  );
}
