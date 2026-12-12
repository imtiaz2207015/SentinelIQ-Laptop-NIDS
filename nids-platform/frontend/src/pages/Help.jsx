import { useState, useEffect, useRef } from 'react';
import { useLocation } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { api } from '../api';
import { SENSOR_OFFLINE_GUIDE } from '../helpText';

const FAQS = [
  {
    id: 'offline',
    aliases: ['sensor-offline'],
    q: 'Sensor shows Offline',
    a: SENSOR_OFFLINE_GUIDE.subtitle,
    steps: SENSOR_OFFLINE_GUIDE.steps,
  },
  {
    id: 'no-alerts',
    q: 'No alerts are showing',
    a: 'Check that the sensor badge in the top bar shows Online and that your time-range or status filters are not hiding alerts. Make sure attacks come from another device on the network, because traffic on the same machine’s loopback is invisible.',
  },
  {
    id: 'ai-explanation',
    q: 'AI explanation does not load',
    a: 'AI explanations need an active internet connection and available API credit. Try again later if it fails—the rule-based mitigation advice on every alert still works without it.',
  },
  {
    id: 'forgot-password',
    q: 'I forgot my password',
    a: 'Use the "Forgot password" link on the login page to send a reset link to your registered email. Open the link promptly, as it expires after 15 minutes.',
  },
  {
    id: 'alert-colors',
    q: 'What do alert colors mean?',
    a: 'Critical (red) means an active attack like a DoS or SYN flood that could disrupt your network right away. High (orange) means serious activity such as brute-force password guessing or heavy UDP/ICMP packet bursts. Medium (amber/yellow) marks early probing like a port scan or unusual behavior, and Low (slate/muted) covers informational or benign events.',
  },
];

export default function Help() {
  const { token } = useAuth();
  const { hash } = useLocation();
  const reportRef = useRef(null);
  const collapseTimerRef = useRef(null);

  const [openIdx, setOpenIdx] = useState(-1);
  const [reportOpen, setReportOpen] = useState(() => hash === '#report');

  const [subject, setSubject] = useState('');
  const [message, setMessage] = useState('');
  const [context, setContext] = useState('');
  const [touched, setTouched] = useState({ subject: false, message: false, context: false });
  const [sending, setSending] = useState(false);
  const [okMsg, setOkMsg] = useState('');
  const [errMsg, setErrMsg] = useState('');

  useEffect(() => {
    return () => {
      if (collapseTimerRef.current) clearTimeout(collapseTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (hash === '#report') {
      setReportOpen(true);
      const t = setTimeout(() => {
        if (reportRef.current) {
          reportRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }, 40);
      return () => clearTimeout(t);
    }
    if (hash) {
      const targetId = hash.slice(1);
      const faqIdx = FAQS.findIndex(
        (item) => item.id === targetId || (item.aliases && item.aliases.includes(targetId))
      );
      if (faqIdx !== -1) {
        setOpenIdx(faqIdx);
        const itemId = FAQS[faqIdx].id;
        setTimeout(() => {
          const el = document.getElementById(itemId);
          if (el) {
            el.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }
        }, 40);
      }
    }
  }, [hash]);

  const cleanSubject = subject.replace(/\s+/g, ' ').trim();
  const cleanMessage = message.trim();
  const cleanContext = context.replace(/\s+/g, ' ').trim();

  const subjectErr =
    cleanSubject.length < 3 || cleanSubject.length > 100
      ? 'Subject must be 3–100 characters.'
      : '';
  const messageErr =
    cleanMessage.length < 10 || cleanMessage.length > 1000
      ? 'Message must be 10–1000 characters.'
      : '';
  const contextErr =
    cleanContext.length > 200
      ? 'Related alert or IP must be at most 200 characters.'
      : '';

  async function onSubmit(e) {
    e.preventDefault();
    setTouched({ subject: true, message: true, context: true });
    setOkMsg('');
    setErrMsg('');

    if (subjectErr || messageErr || contextErr) return;

    if (collapseTimerRef.current) {
      clearTimeout(collapseTimerRef.current);
      collapseTimerRef.current = null;
    }

    setSending(true);
    try {
      await api('/report', {
        method: 'POST',
        token,
        body: {
          subject: cleanSubject,
          message: cleanMessage,
          context: cleanContext,
        },
      });
      setOkMsg('Sent. We will reply to your account email.');
      setSubject('');
      setMessage('');
      setContext('');
      setTouched({ subject: false, message: false, context: false });
      collapseTimerRef.current = setTimeout(() => {
        setReportOpen(false);
        setOkMsg('');
        collapseTimerRef.current = null;
      }, 2000);
    } catch (err) {
      setErrMsg(err.message || 'Could not send report. Please try again.');
      setReportOpen(true);
    } finally {
      setSending(false);
    }
  }

  return (
    <div className="st help-page">
      <div style={{ marginBottom: 16 }}>
        <h2>Help &amp; Support</h2>
      </div>

      <div className="st-cols">
        {/* 1) FAQ Accordion Card */}
        <section className="card" aria-labelledby="faq-heading">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
            <div id="faq-heading" className="stat-label">
              Frequently Asked Questions
            </div>
            <span className="badge mono">{FAQS.length} topics</span>
          </div>

          <div className="faq-list">
            {FAQS.map((item, idx) => {
              const isOpen = openIdx === idx;
              const btnId = `faq-btn-${idx}`;
              const panelId = `faq-panel-${idx}`;
              return (
                <div
                  key={item.q}
                  id={item.id}
                  style={{ scrollMarginTop: 80 }}
                  className={'faq-item' + (isOpen ? ' open' : '')}
                >
                  <button
                    id={btnId}
                    type="button"
                    className="faq-trigger"
                    aria-expanded={isOpen}
                    aria-controls={panelId}
                    onClick={() => setOpenIdx(isOpen ? -1 : idx)}
                  >
                    <span className="faq-q">{item.q}</span>
                    <span className={'faq-chev' + (isOpen ? ' open' : '')} aria-hidden="true">
                      ▾
                    </span>
                  </button>
                  <div
                    id={panelId}
                    role="region"
                    aria-labelledby={btnId}
                    hidden={!isOpen}
                    className="faq-panel"
                  >
                    <p>{item.a}</p>
                    {item.steps && (
                      <div className="dash-sensor-steps" style={{ marginTop: 10 }}>
                        {item.steps.map((step) => (
                          <div key={step.num} className="dash-sensor-step">
                            <span className="dash-step-num mono">{step.num}</span>
                            <div>
                              <b>{step.title}</b>
                              <p>{step.text}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* 2) Report a Problem Card (Collapsed by default, expandable on click) */}
        <section
          id="report"
          ref={reportRef}
          className={'card help-report-card' + (reportOpen ? ' open' : '')}
          aria-labelledby="report-heading"
        >
          <button
            id="report-trigger-btn"
            type="button"
            className="help-report-trigger"
            aria-expanded={reportOpen}
            aria-controls="report-form-region"
            onClick={() => {
              if (collapseTimerRef.current) {
                clearTimeout(collapseTimerRef.current);
                collapseTimerRef.current = null;
              }
              setReportOpen((o) => !o);
            }}
          >
            <span className="help-report-icon" aria-hidden="true">
              <svg
                width="17"
                height="17"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              >
                <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
              </svg>
            </span>
            <span className="help-report-head-text">
              <span id="report-heading" className="help-report-title">
                Report a problem
              </span>
            </span>
            <span className={'faq-chev' + (reportOpen ? ' open' : '')} aria-hidden="true">
              ▾
            </span>
          </button>

          <div
            id="report-form-region"
            role="region"
            aria-labelledby="report-heading"
            aria-hidden={!reportOpen}
            className={'help-report-collapse' + (reportOpen ? ' open' : '')}
          >
            <div className="help-report-inner">
              <form onSubmit={onSubmit} noValidate className="help-form">
                <div className="help-field">
                  <div className="help-label-row">
                    <label htmlFor="report-subject">Subject</label>
                    <span className="mono help-counter">{subject.length}/100</span>
                  </div>
                  <input
                    id="report-subject"
                    className="input"
                    type="text"
                    maxLength={100}
                    placeholder="e.g. Sensor stays offline after reboot"
                    value={subject}
                    disabled={sending}
                    onChange={(e) => {
                      setSubject(e.target.value);
                      if (okMsg) setOkMsg('');
                    }}
                    onBlur={() => setTouched((t) => ({ ...t, subject: true }))}
                    aria-invalid={touched.subject && !!subjectErr}
                  />
                  {touched.subject && subjectErr && (
                    <small className="help-inline-err" role="alert">{subjectErr}</small>
                  )}
                </div>

                <div className="help-field">
                  <div className="help-label-row">
                    <label htmlFor="report-message">Message</label>
                    <span className={'mono help-counter' + (message.length > 1000 ? ' over' : '')}>
                      {message.length}/1000
                    </span>
                  </div>
                  <textarea
                    id="report-message"
                    className="input help-textarea"
                    rows={5}
                    maxLength={1000}
                    placeholder="Tell us what you saw, which page you were on, and any steps you tried (10–1000 characters)..."
                    value={message}
                    disabled={sending}
                    onChange={(e) => {
                      setMessage(e.target.value);
                      if (okMsg) setOkMsg('');
                    }}
                    onBlur={() => setTouched((t) => ({ ...t, message: true }))}
                    aria-invalid={touched.message && !!messageErr}
                  />
                  {touched.message && messageErr && (
                    <small className="help-inline-err" role="alert">{messageErr}</small>
                  )}
                </div>

                <div className="help-field">
                  <div className="help-label-row">
                    <label htmlFor="report-context">
                      Related alert or IP <span style={{ color: 'var(--muted)', fontWeight: 400 }}>(optional)</span>
                    </label>
                    <span className="mono help-counter">{context.length}/200</span>
                  </div>
                  <input
                    id="report-context"
                    className="input mono"
                    type="text"
                    maxLength={200}
                    placeholder="e.g. Alert #42 or 10.129.51.85"
                    value={context}
                    disabled={sending}
                    onChange={(e) => {
                      setContext(e.target.value);
                      if (okMsg) setOkMsg('');
                    }}
                    onBlur={() => setTouched((t) => ({ ...t, context: true }))}
                    aria-invalid={touched.context && !!contextErr}
                  />
                  {touched.context && contextErr && (
                    <small className="help-inline-err" role="alert">{contextErr}</small>
                  )}
                </div>

                {okMsg && (
                  <div className="help-banner ok" role="status">
                    <span>✓</span>
                    <span>{okMsg}</span>
                  </div>
                )}

                {errMsg && (
                  <div className="help-banner err" role="alert">
                    <span>!</span>
                    <span>{errMsg}</span>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 4 }}>
                  <button type="submit" className="btn help-submit-btn" disabled={sending}>
                    {sending && <span className="help-spinner" aria-hidden="true" />}
                    <span>{sending ? 'Sending...' : 'Send report'}</span>
                  </button>
                </div>
              </form>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}

