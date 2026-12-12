import { useState, useEffect, useRef } from 'react';
import { severity, sevColor } from '../utils';
import { useAuth } from '../AuthContext';
import { analyticsApi, downloadReport } from '../api';
import { CountUp, Skeleton, ErrorBox, Empty, SeverityBadge } from '../ui';

const RANGES = [
  [1, 'Last hour', '1h'],
  [6, 'Last 6 hours', '6h'],
  [24, 'Last 24 hours', '24h'],
  [168, 'Last 7 days', '7d'],
  [720, 'Last 30 days', '30d'],
];

function useSummary(hours) {
  const { token, logout } = useAuth();
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const lastJsonRef = useRef(null);
  useEffect(() => {
    let alive = true;
    lastJsonRef.current = null;
    setData(null);
    async function load() {
      if (typeof document !== 'undefined' && document.hidden) return;
      try {
        const d = await analyticsApi(`/summary?hours=${hours}`, { token });
        if (!alive) return;
        const serialized = JSON.stringify(d);
        if (serialized !== lastJsonRef.current) {
          lastJsonRef.current = serialized;
          setData(d);
        }
        setError((prev) => (prev ? '' : prev));
      } catch (e) {
        if (e.status === 401) logout();
        else if (alive) setError(e.message);
      }
    }
    load();
    const id = setInterval(load, 5000);
    return () => { alive = false; clearInterval(id); };
  }, [hours, token]);
  return { data, error };
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function tlLabel(key, bucket) {
  if (!key) return '';
  if (bucket === 'minute') return key.slice(11);
  if (bucket === 'hour') return key.slice(11) + ':00';
  const parts = key.slice(5).split('-');
  if (parts.length === 2) {
    const m = parseInt(parts[0], 10);
    const d = parseInt(parts[1], 10);
    if (!isNaN(m) && !isNaN(d) && MONTHS[m - 1]) {
      return `${MONTHS[m - 1]} ${d}`;
    }
  }
  return key.slice(5);
}

function tlFullLabel(key, bucket) {
  if (!key) return '';
  if (bucket === 'minute' || bucket === 'hour') {
    const datePart = key.slice(0, 10);
    const timePart = bucket === 'hour' ? key.slice(11) + ':00' : key.slice(11);
    const parts = datePart.slice(5).split('-');
    if (parts.length === 2) {
      const m = parseInt(parts[0], 10);
      const d = parseInt(parts[1], 10);
      if (!isNaN(m) && !isNaN(d) && MONTHS[m - 1]) {
        return `${MONTHS[m - 1]} ${d}, ${timePart}`;
      }
    }
    return `${datePart} ${timePart}`;
  }
  return tlLabel(key, bucket);
}

function Donut({ data }) {
  const total = data.reduce((s, d) => s + d.n, 0) || 1;
  const r = 68, c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <svg viewBox="0 0 190 190" style={{ width: 176, height: 176, flexShrink: 0 }}>
      <circle cx="95" cy="95" r={r} fill="none" stroke="var(--surface-2)" strokeWidth="24" />
      {data.map((d) => {
        const len = (d.n / total) * c;
        const el = (
          <circle
            key={d.label}
            cx="95"
            cy="95"
            r={r}
            fill="none"
            stroke={d.color}
            strokeWidth="24"
            strokeDasharray={`${len} ${c - len}`}
            strokeDashoffset={-offset}
            transform="rotate(-90 95 95)"
          >
            <title>{`${d.label}: ${d.n} (${((d.n / total) * 100).toFixed(1)}%)`}</title>
          </circle>
        );
        offset += len;
        return el;
      })}
      <text x="95" y="91" textAnchor="middle" fill="var(--text)" fontSize="26" fontWeight="700" className="mono">
        {data.length ? total : 0}
      </text>
      <text x="95" y="111" textAnchor="middle" fill="var(--muted)" fontSize="11">
        alerts
      </text>
    </svg>
  );
}

function BarList({ rows, prefix = '', suffixFn = null }) {
  const sum = rows.reduce((s, [, n]) => s + n, 0) || 1;
  if (!rows.length) {
    return <Empty title="No data in this window" note="Select a wider time range above." />;
  }
  return (
    <div className="an-table-list">
      {rows.map(([name, n], idx) => {
        const pct = Math.round((n / sum) * 100);
        const sub = suffixFn ? suffixFn(name) : '';
        return (
          <div key={name} className="an-table-row">
            <span className="an-row-rank mono">{idx + 1}</span>
            <div className="an-row-label">
              <span className="mono an-bar-name">{prefix}{name}</span>
              {sub && <span className="an-row-sub">{sub}</span>}
            </div>
            <div className="an-row-meter" aria-hidden="true">
              <div
                className="an-row-meter-fill"
                style={{ width: `${Math.max(4, pct)}%` }}
              />
            </div>
            <div className="an-row-metrics mono">
              <b className="an-row-val">{n.toLocaleString()}</b>
              <span className="an-row-pct">{pct}%</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}

const PORT_SERVICES = {
  '21': 'FTP',
  '22': 'SSH',
  '23': 'Telnet',
  '25': 'SMTP',
  '53': 'DNS',
  '80': 'HTTP Web',
  '443': 'HTTPS Web',
  '445': 'SMB',
  '3306': 'MySQL DB',
  '3389': 'RDP',
  '5432': 'PostgreSQL',
  '8080': 'HTTP Alt',
  '8088': 'Gateway HTTP',
};

export default function Analytics() {
  const { token } = useAuth();
  const [hours, setHours] = useState(() => Number(sessionStorage.getItem('an_hours')) || 24);
  const { data, error } = useSummary(hours);
  const [busy, setBusy] = useState(false);
  const [dlError, setDlError] = useState('');
  const [hoverIdx, setHoverIdx] = useState(null);

  function pickRange(h) {
    setHours(h);
    sessionStorage.setItem('an_hours', String(h));
  }

  async function onDownload() {
    setBusy(true);
    setDlError('');
    try {
      await downloadReport(token, hours);
    } catch (e) {
      setDlError(e.message);
    }
    setBusy(false);
  }

  const header = (
    <div className="an-header">
      <div>
        <h2>Security Analytics</h2>
      </div>
      <div className="an-controls">
        <div className="an-range-pills" role="group" aria-label="Time range">
          {RANGES.map(([h, l, shortLabel]) => (
            <button
              key={h}
              type="button"
              className={'an-pill' + (hours === h ? ' active' : '')}
              onClick={() => pickRange(h)}
              aria-label={l}
            >
              <span className="an-range-full">{l}</span>
              <span className="an-range-short">{shortLabel}</span>
            </button>
          ))}
        </div>
        <button className="btn sm" onClick={onDownload} disabled={busy}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
            <polyline points="7 10 12 15 17 10" />
            <line x1="12" y1="15" x2="12" y2="3" />
          </svg>
          <span>{busy ? 'Generating PDF...' : 'Download PDF Report'}</span>
        </button>
      </div>
      {dlError && <div style={{ color: 'var(--danger)', fontSize: 12, width: '100%' }}>{dlError}</div>}
    </div>
  );

  if (error) return <div style={{ display: 'grid', gap: 16 }}>{header}<ErrorBox message={error} /></div>;
  if (!data) {
    return (
      <div style={{ display: 'grid', gap: 16 }}>
        {header}
        <div className="grid">
          {[0, 1, 2, 3].map((i) => <Skeleton key={i} h={104} r={16} />)}
        </div>
        <Skeleton h={250} r={16} />
        <div className="dash-trend-grid">
          <Skeleton h={240} r={16} />
          <Skeleton h={240} r={16} />
        </div>
      </div>
    );
  }

  const types = Object.entries(data.by_type).sort((a, b) => b[1] - a[1]);
  const sevMap = {};
  types.forEach(([t, n]) => { const s = severity(t); sevMap[s] = (sevMap[s] || 0) + n; });
  const sevData = Object.entries(sevMap).map(([label, n]) => ({ label, n, color: sevColor[label] }));

  const bars = data.timeline.map((b) => ({
    raw: b.hour,
    label: tlLabel(b.hour, data.bucket),
    fullLabel: tlFullLabel(b.hour, data.bucket),
    n: b.count,
  }));
  const maxBar = Math.max(1, ...bars.map((b) => b.n));
  const yMax = maxBar <= 4 ? 4 : Math.ceil(maxBar / 4) * 4;
  const W = 720, H = 228;
  const padL = 44, padR = 24, padT = 26, padB = 38;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const baseY = padT + plotH;

  const pts = bars.map((b, i) => {
    const x = bars.length === 1
      ? padL + plotW / 2
      : padL + (i / (bars.length - 1)) * plotW;
    const y = baseY - (b.n / yMax) * plotH;
    return [x, y];
  });
  const line = pts.map((p) => p.join(',')).join(' ');
  const area = pts.length ? `${pts[0][0]},${baseY} ${line} ${pts[pts.length - 1][0]},${baseY}` : '';
  const labelStride = Math.max(1, Math.ceil(bars.length / 8));
  const avgPerBucket = bars.length ? Math.round((data.total / bars.length) * 10) / 10 : 0;

  return (
    <div style={{ display: 'grid', gap: 18 }}>
      {header}

      <div className="grid">
        <div className="card kpi-card">
          <div className="stat-label">Total Alerts</div>
          <div className="stat-value"><CountUp value={data.total} /></div>
        </div>
        <div className="card kpi-card">
          <div className="stat-label">Attack Signatures</div>
          <div className="stat-value"><CountUp value={types.length} /></div>
        </div>
        <div className="card kpi-card">
          <div className="stat-label">Unique Sources</div>
          <div className="stat-value" style={{ color: 'var(--danger)' }}><CountUp value={data.unique_sources} /></div>
        </div>
        <div className="card kpi-card">
          <div className="stat-label">Unique Targets</div>
          <div className="stat-value" style={{ color: 'var(--warn)' }}><CountUp value={data.unique_targets} /></div>
        </div>
      </div>

      <div className="card">
        <div className="band-head">
          <div className="stat-label">Alerts over time · selected range (per {data.bucket})</div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {hoverIdx !== null && bars[hoverIdx] ? (
              <span className="badge mono" style={{ color: 'var(--accent)', background: 'var(--accent-soft)' }}>
                {bars[hoverIdx].fullLabel} · {bars[hoverIdx].n} {bars[hoverIdx].n === 1 ? 'alert' : 'alerts'}
              </span>
            ) : (
              <>
                <span className="badge mono">Peak: {maxBar} / {data.bucket}</span>
                <span className="badge mono" style={{ color: 'var(--text-2)' }}>Avg: {avgPerBucket} / {data.bucket}</span>
              </>
            )}
          </div>
        </div>

        {bars.length ? (
          <div className="an-chart-scroll">
            <svg
              viewBox={`0 0 ${W} ${H}`}
              className="an-chart-svg"
              role="img"
              aria-label={`Alerts over time per ${data.bucket}`}
              onMouseLeave={() => setHoverIdx(null)}
            >
              <defs>
                <linearGradient id="ar" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0" stopColor="var(--accent)" stopOpacity=".30" />
                  <stop offset="1" stopColor="var(--accent)" stopOpacity="0.02" />
                </linearGradient>
              </defs>

              {/* Y-axis scale ticks & horizontal gridlines */}
              {[0, 0.25, 0.5, 0.75, 1].map((g) => {
                const y = baseY - g * plotH;
                const tickVal = Math.round(yMax * g);
                return (
                  <g key={g}>
                    <line
                      x1={padL}
                      x2={W - padR}
                      y1={y}
                      y2={y}
                      stroke={g === 0 ? 'var(--border)' : 'var(--divider)'}
                      strokeDasharray={g === 0 ? undefined : '4 4'}
                      strokeWidth="1"
                    />
                    <text
                      x={padL - 10}
                      y={y + 4}
                      textAnchor="end"
                      fill="var(--text-2)"
                      fontSize="11"
                      className="mono"
                    >
                      {tickVal}
                    </text>
                  </g>
                );
              })}

              {/* Vertical guide lines for each data point */}
              {pts.map(([x, y], i) => {
                const isHover = hoverIdx === i;
                return (
                  <line
                    key={`v-${i}`}
                    x1={x}
                    x2={x}
                    y1={isHover ? padT : y}
                    y2={baseY}
                    stroke={isHover ? 'var(--accent)' : 'var(--divider)'}
                    strokeDasharray={isHover ? undefined : '2 3'}
                    strokeWidth={isHover ? '1.5' : '1'}
                    opacity={isHover ? 0.75 : 0.6}
                  />
                );
              })}

              {/* Shaded area and trend line */}
              {pts.length > 1 && <polygon points={area} fill="url(#ar)" />}
              {pts.length > 1 && (
                <polyline
                  points={line}
                  fill="none"
                  stroke="var(--accent)"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              )}

              {/* Data points, value labels, X-axis dates, and interactive hover zones */}
              {pts.map(([x, y], i) => {
                const b = bars[i];
                const isHover = hoverIdx === i;
                const showXLabel = bars.length <= 10 || i % labelStride === 0 || i === bars.length - 1;
                const showValueLabel = bars.length <= 14 || isHover || b.n === maxBar;
                const hitW = bars.length > 1 ? Math.max(24, plotW / bars.length) : 80;
                return (
                  <g
                    key={i}
                    onMouseEnter={() => setHoverIdx(i)}
                    style={{ cursor: 'pointer' }}
                  >
                    <rect
                      x={x - hitW / 2}
                      y={padT - 10}
                      width={hitW}
                      height={plotH + padB}
                      fill="transparent"
                    />

                    {/* Subtle vertical bar column on hover */}
                    {isHover && (
                      <rect
                        x={x - 12}
                        y={y}
                        width="24"
                        height={Math.max(2, baseY - y)}
                        rx="4"
                        fill="var(--accent)"
                        opacity="0.14"
                      />
                    )}

                    {/* Outer glow ring on hover */}
                    {isHover && (
                      <circle
                        cx={x}
                        cy={y}
                        r="9"
                        fill="var(--accent)"
                        opacity="0.2"
                      />
                    )}

                    <circle
                      cx={x}
                      cy={y}
                      r={isHover ? 5.5 : 4}
                      fill={isHover ? 'var(--accent)' : 'var(--card)'}
                      stroke="var(--accent)"
                      strokeWidth="2.2"
                    />

                    {/* Exact alert count badge directly above point */}
                    {showValueLabel && (
                      <text
                        x={x}
                        y={Math.max(13, y - (isHover ? 12 : 9))}
                        textAnchor="middle"
                        fill={isHover ? 'var(--accent)' : 'var(--text)'}
                        fontSize={isHover ? '12' : '11'}
                        fontWeight="700"
                        className="mono"
                      >
                        {b.n}
                      </text>
                    )}

                    {/* X-axis label directly under point */}
                    {showXLabel && (
                      <text
                        x={x}
                        y={baseY + 22}
                        textAnchor="middle"
                        fill={isHover ? 'var(--accent)' : 'var(--text-2)'}
                        fontSize="11.5"
                        fontWeight={isHover ? '700' : '500'}
                        className="mono"
                      >
                        {b.label}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>
        ) : (
          <Empty title="No alerts in this range" note="Try selecting Last 7 days or Last 30 days above." />
        )}
      </div>

      <div className="an-stack">
        <div className="card">
          <div className="band-head" style={{ marginBottom: 16 }}>
            <div className="stat-label">Severity breakdown · selected range</div>
            <span className="badge mono">{data.total.toLocaleString()} total</span>
          </div>
          {sevData.length === 0 ? (
            <Empty title="No severity data" note="No alerts recorded in this time window." />
          ) : (
            <div className="an-sev-layout">
              <Donut data={sevData} />
              <div className="an-sev-list">
                {sevData.map((d) => {
                  const pct = Math.round((d.n / Math.max(1, data.total)) * 100);
                  return (
                    <div key={d.label} className="an-sev-item">
                      <div className="an-sev-item-head">
                        <SeverityBadge level={d.label} />
                        <div className="an-row-metrics mono">
                          <b className="an-row-val">{d.n.toLocaleString()}</b>
                          <span className="an-row-pct">{pct}%</span>
                        </div>
                      </div>
                      <div className="an-sev-track" aria-hidden="true">
                        <div
                          className="an-sev-fill"
                          style={{ width: `${Math.max(4, pct)}%`, background: d.color }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <div className="band-head" style={{ marginBottom: 12 }}>
            <div className="stat-label">Attack signatures · selected range</div>
            <span className="badge mono">{types.length} {types.length === 1 ? 'signature' : 'signatures'}</span>
          </div>
          <BarList rows={types} />
        </div>

        <div className="card">
          <div className="band-head" style={{ marginBottom: 12 }}>
            <div className="stat-label">Top attacker IPs · selected range</div>
            <span className="badge mono">{data.unique_sources} unique sources</span>
          </div>
          <BarList rows={data.sources} />
        </div>

        <div className="card">
          <div className="band-head" style={{ marginBottom: 12 }}>
            <div className="stat-label">Targeted ports · selected range</div>
            <span className="badge mono">{data.top_ports.length} top ports</span>
          </div>
          <BarList
            rows={data.top_ports}
            prefix="Port "
            suffixFn={(p) => PORT_SERVICES[String(p)] || ''}
          />
        </div>
      </div>
    </div>
  );
}
