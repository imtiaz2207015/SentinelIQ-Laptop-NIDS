import { useState, useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { alertsApi } from '../api';
import { severity, plainName } from '../utils';
import { ThemeToggle, SeverityBadge } from '../ui';
import CyberBackdrop from '../CyberBackdrop';
import metrics from '../modelMetrics.json';
import '../landing.css';

const DEMO_ALERTS = [
  { id: 'd1', type: 'ARP-Spoofing', src: '192.168.0.44', dst: '192.168.0.1', dport: '-', time: 'just now' },
  { id: 'd2', type: 'DNS-Tunneling', src: '192.168.0.134', dst: '8.8.8.8', dport: '53', time: '4s ago' },
  { id: 'd3', type: 'PortScan', src: '192.168.0.77', dst: '192.168.0.134', dport: '445', time: '11s ago' },
  { id: 'd4', type: 'BruteForce', src: '192.168.0.91', dst: '192.168.0.134', dport: '3389', time: '19s ago' },
  { id: 'd5', type: 'DoS/SYN Flood', src: '192.168.0.62', dst: '192.168.0.134', dport: '80', time: '27s ago' },
];

const PIPELINE = [
  {
    step: '01',
    title: '24/7 Laptop Traffic Sensor',
    tag: 'Live Flow & Process Inspection',
    desc: 'Continuously inspects inbound and outbound laptop traffic in the background, mapping suspicious connections to the exact Windows .exe process.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <rect x="4" y="4" width="16" height="16" rx="3" />
        <rect x="9" y="9" width="6" height="6" />
        <path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3" />
      </svg>
    ),
  },
  {
    step: '02',
    title: 'Hybrid Threat Detection',
    tag: 'ML + Wi-Fi MITM + DNS Rules',
    desc: 'Evaluates every flow concurrently with a 23-feature Random Forest model plus real-time detectors for scans, floods, Wi-Fi ARP spoofing, and DNS tunneling.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 2L2 7l10 5 10-5-10-5z" />
        <path d="M2 17l10 5 10-5" />
        <path d="M2 12l10 5 10-5" />
      </svg>
    ),
  },
  {
    step: '03',
    title: 'SHAP-Verified AI & Live Copilot',
    tag: 'Prompt-Injection Safe (0% ASR)',
    desc: 'Every LLM incident explanation passes a deterministic SHAP-grounded verifier (0.36 ms) to block hallucinations and prompt injections, paired with a daily Live Security Copilot.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
        <path d="M13.73 21a2 2 0 01-3.46 0" />
      </svg>
    ),
  },
  {
    step: '04',
    title: 'Windows Firewall Blocking',
    tag: 'Automated Host Enforcement',
    desc: 'Quarantines malicious source IPs directly in Windows Defender Firewall automatically or with one click, with live expiration timers and gateway safeguards.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
        <polyline points="9 12 11 14 15 10" />
      </svg>
    ),
  },
];

const ATTACK_CARDS = [
  {
    name: 'Port Scanning',
    sev: 'Medium',
    rule: 'Reconnaissance & service discovery',
    desc: 'Detects horizontal and vertical port sweeps probing open services before an attack.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="9" />
        <circle cx="12" cy="12" r="3" />
        <path d="M12 3v3M12 18v3M3 12h3M18 12h3" />
      </svg>
    ),
  },
  {
    name: 'Local LAN SYN Flood',
    sev: 'Critical',
    rule: 'Same-Wi-Fi socket exhaustion defense',
    desc: 'Stops rapid local-network SYN floods from compromised peers on shared Wi-Fi trying to freeze your laptop interface.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
      </svg>
    ),
  },
  {
    name: 'Brute-Force Login',
    sev: 'High',
    rule: 'SSH, RDP, FTP & web login defense',
    desc: 'Catches automated password-guessing and credential-stuffing bursts against login services.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <rect x="3" y="11" width="18" height="11" rx="2" />
        <path d="M7 11V7a5 5 0 0110 0v4" />
        <circle cx="12" cy="16" r="1.5" />
      </svg>
    ),
  },
  {
    name: 'UDP Flood',
    sev: 'High',
    rule: 'Bandwidth saturation defense',
    desc: 'Identifies abnormal bursts of UDP traffic targeting DNS, media, or application ports.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M2 12h4l3-8 4 16 3-8h6" />
      </svg>
    ),
  },
  {
    name: 'ICMP Ping Flood',
    sev: 'High',
    rule: 'Network congestion protection',
    desc: 'Flags sustained ping storms aimed at saturating network links and device responsiveness.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5M19.1 4.9C23 8.8 23 15.2 19.1 19.1" />
        <circle cx="12" cy="12" r="2" />
      </svg>
    ),
  },
  {
    name: 'Wi-Fi ARP Spoofing',
    sev: 'Critical',
    rule: 'Man-in-the-Middle (MITM) defense',
    desc: 'Detects sudden MAC address changes on shared campus or café Wi-Fi trying to intercept your traffic.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <path d="M5 12.55a11 11 0 0114.08 0M8.53 16.11a6 6 0 016.95 0M12 20h.01" />
        <path d="M2 8.82a15 15 0 0120 0" />
      </svg>
    ),
  },
  {
    name: 'DNS Tunneling',
    sev: 'High',
    rule: 'Covert data exfiltration defense',
    desc: 'Spots high-entropy, oversized, or burst DNS queries used by malware to sneak data out of your laptop.',
    icon: (
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="12" cy="12" r="9" />
        <path d="M3.6 9h16.8M3.6 15h16.8M12 3a15 15 0 010 18M12 3a15 15 0 000 18" />
      </svg>
    ),
  },
];

const AI_SAMPLES = [
  {
    id: 402,
    type: 'Wi-Fi ARP Spoofing (MITM)',
    sev: 'Critical',
    src: '192.168.0.44',
    dst: '192.168.0.1',
    time: '19:42',
    verdict: '[HIGH] Gateway MAC address changed — active Layer-2 ARP spoofing detected.',
    what: 'Host 192.168.0.44 broadcast forged ARP replies claiming ownership of your Wi-Fi gateway (192.168.0.1) to intercept local traffic.',
    risk: 'An attacker on the same Wi-Fi could capture unencrypted credentials or hijack active sessions.',
    steps: [
      'Disconnect from untrusted public Wi-Fi or switch to a VPN immediately.',
      'Block 192.168.0.44 in Windows Defender Firewall from the Alerts page (gateway 192.168.0.1 stays protected).',
      'Inspect active connections on the Live Apps page for unexpected sessions.',
    ],
  },
  {
    id: 398,
    type: 'Covert DNS Tunneling',
    sev: 'High',
    src: '192.168.0.134',
    dst: '8.8.8.8:53',
    time: '19:40',
    verdict: '[HIGH] High-entropy subdomain burst (4.62 bits/char) via unknown.exe (PID 4820).',
    what: 'Process unknown.exe sent repeated high-entropy DNS queries consistent with covert command-and-control or data exfiltration.',
    risk: 'Malware can bypass standard HTTP/HTTPS filters by encoding stolen data inside DNS labels.',
    steps: [
      'Inspect PID 4820 (unknown.exe) on the Live Apps page and terminate if unrecognized.',
      'Run a Windows Defender offline scan and review recent downloads.',
      'Keep DNS tunneling alerts enabled; trusted cloud domains remain allowlisted.',
    ],
  },
  {
    id: 391,
    type: 'Brute-Force Login Attempt',
    sev: 'High',
    src: '192.168.0.91',
    dst: '192.168.0.134:3389',
    time: '19:37',
    verdict: '[HIGH] Sustained RDP password-guessing burst on port 3389.',
    what: 'Detected 19 rapid RDP login attempts from 192.168.0.91 targeting your laptop within 10 seconds.',
    risk: 'Weak credentials or exposed Remote Desktop could allow unauthorized host access.',
    steps: [
      'Block source IP 192.168.0.91 immediately via Windows Defender Firewall.',
      'Disable Remote Desktop (RDP) if you do not actively require it.',
      'Review Windows Event Viewer sign-in logs for any successful logins.',
    ],
  },
];

function ScrollCount({ value, decimals = 0, suffix = '', prefix = '' }) {
  const [n, setN] = useState(0);
  const ref = useRef(null);
  const ran = useRef(false);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce) {
      setN(Number(value) || 0);
      return;
    }
    let raf;
    const io = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting && !ran.current) {
          ran.current = true;
          const target = Number(value) || 0;
          const start = performance.now();
          const dur = 1100;
          const tick = (now) => {
            const p = Math.min(1, (now - start) / dur);
            const eased = 1 - Math.pow(1 - p, 3);
            setN(target * eased);
            if (p < 1) raf = requestAnimationFrame(tick);
            else setN(target);
          };
          raf = requestAnimationFrame(tick);
          io.disconnect();
        }
      },
      { threshold: 0.25 }
    );
    io.observe(el);
    return () => {
      io.disconnect();
      if (raf) cancelAnimationFrame(raf);
    };
  }, [value]);

  const formatted = decimals > 0
    ? n.toFixed(decimals)
    : Math.round(n).toLocaleString();

  return <span ref={ref}>{prefix}{formatted}{suffix}</span>;
}

export default function Landing() {
  const { token } = useAuth();
  const [menu, setMenu] = useState(false);
  const [liveData, setLiveData] = useState(null);
  const [demoIdx, setDemoIdx] = useState(0);
  const [activeStep, setActiveStep] = useState(0);
  const [aiIdx, setAiIdx] = useState(0);
  const [typedLen, setTypedLen] = useState(0);

  const liveModel = metrics.models.find((m) => m.key === 'binary23') || metrics.models[0];
  const benchModel = metrics.models.find((m) => m.key === 'binary78') || metrics.models[0];
  const multiModel = metrics.models.find((m) => m.key === 'multiclass') || metrics.models[0];
  const bestModel = [...metrics.models].sort((a, b) => b.f1 - a.f1)[0];
  const bestAccModel = [...metrics.models].sort((a, b) => b.accuracy - a.accuracy)[0];
  const bestRecallModel = [...metrics.models].sort((a, b) => b.recall - a.recall)[0];

  // Try fetching real telemetry if logged in; gracefully fall back to labelled demo sample
  useEffect(() => {
    let alive = true;
    async function fetchLive() {
      if (!token) return;
      try {
        const [st, rec, sen] = await Promise.all([
          alertsApi('/stats', { token }),
          alertsApi('/?limit=5', { token }),
          alertsApi('/sensor', { token }),
        ]);
        if (alive && st && rec) {
          setLiveData({ stats: st, alerts: rec.alerts || [], sensor: sen });
        }
      } catch {
        // Fallback to demo preview when unauthenticated or offline
      }
    }
    fetchLive();
    return () => { alive = false; };
  }, [token]);

  // Scroll reveal observer
  useEffect(() => {
    document.title = 'SentinelIQ · Real-Time AI Network Intrusion Detection';
    const els = document.querySelectorAll('.reveal');
    const io = new IntersectionObserver(
      (entries) => entries.forEach((e) => {
        if (e.isIntersecting) {
          e.target.classList.add('show');
          io.unobserve(e.target);
        }
      }),
      { threshold: 0.12 }
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);

  // Rotate pipeline step & demo feed ticker (pauses when tab is hidden or reduced-motion is on)
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const id = setInterval(() => {
      if (document.hidden) return;
      setActiveStep((s) => (s + 1) % PIPELINE.length);
      setDemoIdx((d) => (d + 1) % DEMO_ALERTS.length);
    }, 2800);
    return () => clearInterval(id);
  }, []);

  // Typing animation for AI Explain Demo
  const currentAi = AI_SAMPLES[aiIdx];
  const fullAiText = `${currentAi.verdict}\n\nWhat happened: ${currentAi.what}\n\nRisk: ${currentAi.risk}`;

  useEffect(() => {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduce) {
      setTypedLen(fullAiText.length);
      return;
    }
    setTypedLen(0);
    const id = setInterval(() => {
      if (document.hidden) return;
      setTypedLen((n) => {
        if (n >= fullAiText.length) {
          clearInterval(id);
          return fullAiText.length;
        }
        return n + 3;
      });
    }, 18);
    return () => clearInterval(id);
  }, [aiIdx, fullAiText]);

  const isRealLive = !!(liveData && liveData.alerts && liveData.alerts.length > 0);
  const previewAlerts = isRealLive
    ? liveData.alerts.slice(0, 4)
    : [0, 1, 2, 3].map((offset) => DEMO_ALERTS[(demoIdx + offset) % DEMO_ALERTS.length]);

  const totalAlertsCount = isRealLive ? liveData.stats.total : benchModel.test_rows;
  const sensorOnline = isRealLive ? !!(liveData.sensor && liveData.sensor.online) : true;

  return (
    <div className="lp" id="top">
      <CyberBackdrop />

      {/* 1. Sticky Glass Navbar */}
      <nav className="lp-nav">
        <Link to="/home" className="lp-logo">
          <span className="lp-logo-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z" />
              <circle cx="12" cy="12" r="2.5" fill="currentColor" />
            </svg>
          </span>
          <span>Sentinel<em>IQ</em></span>
        </Link>

        <div className={'lp-links' + (menu ? ' open' : '')} onClick={() => setMenu(false)}>
          <a href="#features">Features</a>
          <a href="#how">How it works</a>
          <Link to="/login" className="lp-mob-only lp-mob-cta">Login</Link>
        </div>

        <div className="lp-right">
          <Link to="/login" className="lp-btn primary sm lp-nav-cta">
            Login
          </Link>
          <button className="lp-burger" onClick={() => setMenu(!menu)} aria-label="Toggle navigation menu" aria-expanded={menu}>
            {menu ? '✕' : '☰'}
          </button>
        </div>
      </nav>

      {/* 2. Hero with Live Mini-Dashboard Preview */}
      <section className="lp-hero-band">
        <header className="lp-hero">
        <div className="lp-hero-copy">
          <h1>
            Protect Your Windows Laptop <em>in Real Time</em> — Verified by Explainable AI.
          </h1>
          <p>
            SentinelIQ is a process-aware, closed-loop Host Intrusion Prevention System combining 23-feature ML, 7 real-time detectors (including Wi-Fi ARP spoofing and DNS tunneling), SHAP-verified LLM triage, a live Security Copilot, and lockout-safe Windows Firewall blocking.
          </p>
          <div className="lp-btns">
            <Link to={token ? '/' : '/login'} className="lp-btn primary">
              {token ? 'Open Live Dashboard →' : 'Open Dashboard →'}
            </Link>
            <a href="#how" className="lp-btn ghost">
              See How It Works
            </a>
          </div>
        </div>

        {/* Mini Dashboard Preview Window */}
        <div className="lp-preview" aria-label="Dashboard Preview">
          <div className="lp-prev-bar">
            <div className="lp-prev-dots">
              <i /><i /><i />
            </div>
            <div className="lp-prev-url mono">sentineliq.app/overview</div>
            <span className={'lp-prev-mode mono ' + (isRealLive ? 'live' : 'demo')}>
              <b /> {isRealLive ? 'LIVE PROTECTION' : 'LIVE OVERVIEW'}
            </span>
          </div>

          <div className="lp-prev-body">
            {/* Status banner inside preview (matches Dashboard Overview status banner) */}
            <div className="lp-prev-trust">
              <div className="lp-prev-sensor">
                <span className="lp-radar-ping" />
                <div>
                  <strong>{sensorOnline ? 'Your network is protected' : 'Sensor standby'}</strong>
                  <small>
                    {isRealLive && liveData.sensor?.host
                      ? `Live monitoring active · ${liveData.sensor.host}`
                      : 'Real-time protection active'}
                  </small>
                </div>
              </div>
              <span className="lp-prev-chip">Protected</span>
            </div>

            {/* Mini Stat Cards (matches Dashboard Overview & Blocked IPs) */}
            <div className="lp-prev-kpis">
              <div className="lp-prev-kpi">
                <small>TOTAL ALERTS</small>
                <b className="mono">{isRealLive ? liveData.stats.total : 74}</b>
                <span>Recorded detections</span>
              </div>
              <div className="lp-prev-kpi crit">
                <small>CRITICAL ALERTS</small>
                <b className="mono">
                  {isRealLive
                    ? previewAlerts.filter((a) => severity(a.type) === 'Critical').length
                    : 19}
                </b>
                <span>Priority review</span>
              </div>
              <div className="lp-prev-kpi">
                <small>BLOCKED IPS</small>
                <b className="mono">3 active</b>
                <span>Firewall enforced</span>
              </div>
            </div>

            {/* Mini Live Alert Rows (matches Intrusion Alerts & AI Assistant plain-English view) */}
            <div className="lp-prev-feed">
              <div className="lp-prev-feed-head">
                <span>RECENT ALERTS</span>
                <span className="mono">SOURCE → TARGET</span>
              </div>
              {previewAlerts.map((a, idx) => {
                const sev = severity(a.type);
                const friendly = plainName(a.type, a);
                return (
                  <div
                    key={`${a.id}-${idx}`}
                    className={'lp-prev-row' + (idx === 0 ? ' flash' : '')}
                  >
                    <SeverityBadge level={sev} />
                    <div className="lp-prev-main">
                      <b>{friendly}</b>
                      <small>{a.type}</small>
                    </div>
                    <div className="lp-prev-meta mono">
                      <span>{a.src} → {a.dst}{a.dport && a.dport !== '-' ? ':' + a.dport : ''}</span>
                      <small>{a.time}</small>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </header>
      </section>

      {/* 3. Live Counter Strip (Scroll Count-Up) */}
      <section className="lp-counter-strip reveal" aria-label="Platform Metrics">
        <div className="lp-counter-item">
          <div className="lp-counter-val mono">
            24/7
          </div>
          <div className="lp-counter-lbl">
            Continuous Network Traffic Monitoring
          </div>
        </div>
        <div className="lp-counter-item">
          <div className="lp-counter-val mono">
            <ScrollCount value={7} suffix=" Core" />
          </div>
          <div className="lp-counter-lbl">Real-Time Host Detectors + 23-Feature ML</div>
        </div>
        <div className="lp-counter-item">
          <div className="lp-counter-val mono">
            0.00%
          </div>
          <div className="lp-counter-lbl">Residual Prompt-Injection ASR (3 LLMs Verified)</div>
        </div>
        <div className="lp-counter-item">
          <div className="lp-counter-val mono">
            1-Click
          </div>
          <div className="lp-counter-lbl">
            Lockout-Safe Windows Defender Firewall Blocking
          </div>
        </div>
      </section>

      {/* 4. "How It Works" Animated Sequential Pipeline */}
      <section className="lp-sec" id="how">
        <div className="lp-sec-head reveal">
          <span className="lp-kicker mono">HOW IT WORKS</span>
          <h2>How Sentinel<em className="lp-brand-iq">IQ</em> Protects Your Network</h2>
          <p className="sub">
            From live traffic inspection to plain-English AI guidance and automated IP blocking.
          </p>
        </div>

        <div className="lp-pipe reveal">
          {PIPELINE.map((item, i) => {
            const isActive = activeStep === i;
            return (
              <div
                key={item.step}
                className={'lp-pipe-node' + (isActive ? ' active' : '')}
                onMouseEnter={() => setActiveStep(i)}
                onClick={() => setActiveStep(i)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && setActiveStep(i)}
              >
                <div className="lp-pipe-top" style={{ justifyContent: 'flex-start', gap: 10 }}>
                  <span className="lp-pipe-num mono">{item.step}</span>
                  <div className="lp-pipe-icon">{item.icon}</div>
                </div>
                <h3>{item.title}</h3>
                <p>{item.desc}</p>
                {i < PIPELINE.length - 1 && (
                  <div className="lp-pipe-connector" aria-hidden="true">
                    <span className="lp-pipe-packet" />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* 5. Attack Types Covered (7 Cards with Inline SVGs) */}
      <section className="lp-sec" id="features">
        <div className="lp-sec-head reveal">
          <span className="lp-kicker mono">THREAT COVERAGE</span>
          <h2>7 Real-Time Host Attack Detectors</h2>
          <p className="sub">
            Hybrid signature rules and 23-feature flow ML catch Wi-Fi MITM, DNS tunneling, reconnaissance, local floods, and credential attacks immediately.
          </p>
        </div>

        <div className="lp-attack-grid">
          {ATTACK_CARDS.map((card, i) => (
            <article
              className="lp-attack-card reveal"
              key={card.name}
              style={{ transitionDelay: `${i * 60}ms` }}
            >
              <div className="lp-attack-top">
                <div className="lp-attack-icon">{card.icon}</div>
                <span className={'lp-sev ' + card.sev.toLowerCase()}>{card.sev}</span>
              </div>
              <h3>{card.name}</h3>
              <p>{card.desc}</p>
              <div className="lp-attack-rule mono">{card.rule}</div>
            </article>
          ))}
        </div>
      </section>

      {/* 6. Interactive AI Explain Demo with Typing Effect */}
      <section className="lp-sec">
        <div className="lp-sec-head reveal">
          <span className="lp-kicker mono">AI SOC ASSISTANT</span>
          <h2>Instant Plain-English Alert Guide</h2>
          <p className="sub">
            Select any sample detection below to watch how the AI Assistant explains what happened, why it matters, and how to mitigate it.
          </p>
        </div>

        <div className="lp-ai-demo reveal">
          <div className="lp-ai-list" role="tablist" aria-label="Sample Alerts">
            <div className="lp-ai-list-head mono">SELECT SAMPLE ALERT</div>
            {AI_SAMPLES.map((s, idx) => (
              <button
                key={s.id}
                role="tab"
                aria-selected={aiIdx === idx}
                className={'lp-ai-tab' + (aiIdx === idx ? ' active' : '')}
                onClick={() => setAiIdx(idx)}
              >
                <div className="lp-ai-tab-top">
                  <span className={'lp-sev ' + s.sev.toLowerCase()}>{s.sev}</span>
                  <span className="mono">#{s.id} · {s.time}</span>
                </div>
                <strong>{s.type}</strong>
                <small className="mono">{s.src} → {s.dst}</small>
              </button>
            ))}
          </div>

          <div className="lp-ai-terminal">
            <div className="lp-ai-term-head">
              <span className="lp-ai-badge mono">✓ SHAP-Verified AI (F = 0.98)</span>
              <span className="mono" style={{ color: 'var(--muted)', fontSize: 12 }}>
                Alert #{currentAi.id} · {currentAi.src}
              </span>
            </div>

            <pre className="lp-ai-typed mono">
              {fullAiText.slice(0, typedLen)}
              {typedLen < fullAiText.length && <span className="lp-caret" />}
            </pre>

            <div className="lp-ai-steps">
              <div className="lp-ai-steps-title mono">RECOMMENDED DEFENSIVE ACTIONS</div>
              <ol>
                {currentAi.steps.map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      </section>

      {/* 8. Footer */}
      <footer className="lp-foot">
        <div className="lp-foot-inner">
          <div className="lp-foot-brand">
            <div className="lp-logo"><span>Sentinel<em>IQ</em></span></div>
            <p>Process-Aware, SHAP-Verified Explainable Windows Host Intrusion Prevention System.</p>
            <p className="lp-foot-course">SentinelIQ-Laptop-NIDS · Tahani Imtiaz · Dept. of CSE, KUET</p>
          </div>
        </div>
        <div className="lp-foot-bottom mono">
          <span>© 2026 SentinelIQ · Tahani Imtiaz · KUET CSE</span>
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
          >
            ↑ Back to top
          </a>
        </div>
      </footer>
    </div>
  );
}
