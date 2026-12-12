import { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { useLocation } from 'react-router-dom';
import { useAuth } from '../AuthContext';
import { api, sensorsApi, alertsApi } from '../api';
import {
  humanAge,
  formatTimestamp,
  formatAbsoluteTime,
  getTimeFormat24h,
  setTimeFormat24h,
} from '../format';
import { useTheme } from '../theme';
import { UserAvatar } from '../ui';

const THEME_OPTIONS = [
  {
    value: 'dark',
    label: 'Dark',
    icon: (
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
      </svg>
    ),
  },
  {
    value: 'light',
    label: 'Light',
    icon: (
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
      </svg>
    ),
  },
  {
    value: 'system',
    label: 'System',
    icon: (
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <rect x="2" y="3" width="20" height="14" rx="2" />
        <path d="M8 21h8M12 17v4" />
      </svg>
    ),
  },
];

export default function Settings() {
  const { user, token, updateUser } = useAuth();
  const { hash } = useLocation();
  const themeBtnRefs = useRef([]);
  const avatarInputRef = useRef(null);
  const [theme, setTheme] = useTheme();

  // Account
  const [meInfo, setMeInfo] = useState(null);
  const [avatarBusy, setAvatarBusy] = useState(false);
  const [avatarErr, setAvatarErr] = useState('');
  const [avatarMsg, setAvatarMsg] = useState('');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwErrors, setPwErrors] = useState({});
  const [pwBusy, setPwBusy] = useState(false);
  const [pwSuccess, setPwSuccess] = useState('');

  // Sensor & Notifications
  const [sensor, setSensor] = useState(null);
  const [sensorLoading, setSensorLoading] = useState(true);
  const [sensorErr, setSensorErr] = useState('');
  const [freshKey, setFreshKey] = useState('');
  const [confirmRegen, setConfirmRegen] = useState(false);
  const [regenBusy, setRegenBusy] = useState(false);
  const [installBusy, setInstallBusy] = useState(false);
  const [installMsg, setInstallMsg] = useState('');
  const [savingEmailLevel, setSavingEmailLevel] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookBusy, setWebhookBusy] = useState(false);
  const [webhookTestMsg, setWebhookTestMsg] = useState('');
  const [webhookErr, setWebhookErr] = useState('');
  const [trustedIps, setTrustedIps] = useState([]);
  const [newTrustIp, setNewTrustIp] = useState('');
  const [newTrustLabel, setNewTrustLabel] = useState('');
  const [trustBusy, setTrustBusy] = useState(false);
  const [trustErr, setTrustErr] = useState('');
  const [notifSaved, setNotifSaved] = useState('');
  const [copiedField, setCopiedField] = useState('');

  // Protection
  const [prot, setProt] = useState({ mode: 'auto' });
  const [protLoading, setProtLoading] = useState(true);
  const [protSaving, setProtSaving] = useState(false);
  const [protMsg, setProtMsg] = useState('');
  const [protErr, setProtErr] = useState('');

  // Preferences
  const [time24h, setTime24hState] = useState(getTimeFormat24h);
  const [prefSaved, setPrefSaved] = useState('');

  const protMsgTimerRef = useRef(null);
  const notifTimerRef = useRef(null);
  const prefTimerRef = useRef(null);

  const username = meInfo?.username || user?.username || 'User';
  const email = meInfo?.email || user?.email || '';
  const avatarUrl = (meInfo?.avatar_url !== undefined ? meInfo?.avatar_url : user?.avatar_url) || '';
  const mergedUser = { ...user, ...meInfo, username, email, avatar_url: avatarUrl };
  const rawMemberSince = meInfo?.created_at || user?.created_at || user?.member_since || '';
  const memberSinceDate = (() => {
    if (!rawMemberSince) return '';
    const d = new Date(String(rawMemberSince).trim().replace(' ', 'T'));
    if (isNaN(d)) return String(rawMemberSince).slice(0, 10);
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  })();
  const originUrl = typeof window !== 'undefined' ? window.location.origin : 'https://your-server-address';

  function handleAvatarFileSelect(e) {
    const file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    setAvatarErr('');
    setAvatarMsg('');

    const allowed = ['image/jpeg', 'image/jpg', 'image/png', 'image/webp', 'image/gif'];
    if (!allowed.includes(String(file.type || '').toLowerCase())) {
      setAvatarErr('Please choose a JPG, PNG, WebP, or GIF image.');
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      setAvatarErr('Image is too large (maximum 2 MB).');
      return;
    }

    const reader = new FileReader();
    reader.onload = async () => {
      const dataUrl = String(reader.result || '');
      setAvatarBusy(true);
      try {
        const res = await api('/avatar', {
          method: 'PUT',
          token,
          body: { avatar: dataUrl },
        });
        const nextUrl = res.avatar_url || dataUrl;
        setMeInfo((prev) => ({ ...(prev || {}), avatar_url: nextUrl }));
        if (updateUser) updateUser({ avatar_url: nextUrl });
        setAvatarMsg('Photo updated');
        setTimeout(() => setAvatarMsg(''), 2500);
      } catch (err) {
        setAvatarErr(err.message || 'Could not upload photo.');
      } finally {
        setAvatarBusy(false);
      }
    };
    reader.onerror = () => setAvatarErr('Could not read the selected image file.');
    reader.readAsDataURL(file);
  }

  async function handleAvatarRemove() {
    setAvatarBusy(true);
    setAvatarErr('');
    setAvatarMsg('');
    try {
      await api('/avatar', { method: 'DELETE', token });
      setMeInfo((prev) => ({ ...(prev || {}), avatar_url: null }));
      if (updateUser) updateUser({ avatar_url: null });
      setAvatarMsg('Photo removed');
      setTimeout(() => setAvatarMsg(''), 2500);
    } catch (err) {
      setAvatarErr(err.message || 'Could not remove photo.');
    } finally {
      setAvatarBusy(false);
    }
  }

  useEffect(() => {
    if (hash === '#my-sensor') {
      document.getElementById('my-sensor')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [hash]);

  useEffect(() => {
    let alive = true;
    api('/me', { token })
      .then((d) => {
        if (alive && d) setMeInfo(d);
      })
      .catch(() => {});
    return () => { alive = false; };
  }, [token]);

  useEffect(() => {
    let alive = true;
    let lastJson = null;
    async function loadSensor(first = false) {
      try {
        const d = await sensorsApi('/me', { token });
        if (!alive) return;
        const serialized = JSON.stringify(d);
        if (serialized !== lastJson) {
          lastJson = serialized;
          setSensor(d);
          if (first) setWebhookUrl(d.webhook_url || '');
        }
        if (first) {
          setSensorLoading(false);
        }
        if (d.key) setFreshKey(d.key);
        setSensorErr((prev) => (prev ? '' : prev));
      } catch (e) {
        if (!alive) return;
        if (first) setSensorLoading(false);
        setSensorErr(e.message || 'Could not load sensor info.');
      }
    }
    loadSensor(true);
    const id = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      loadSensor(false);
    }, 5000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [token]);

  useEffect(() => {
    let alive = true;
    alertsApi('/trusted-ips', { token })
      .then((d) => {
        if (alive && d && Array.isArray(d.ips)) setTrustedIps(d.ips);
      })
      .catch(() => {});
    return () => { alive = false; };
  }, [token]);

  useEffect(() => {
    let alive = true;
    alertsApi('/protection', { token })
      .then((d) => {
        if (!alive || !d) return;
        setProt({ mode: d.mode === 'manual' ? 'manual' : 'auto' });
      })
      .catch((e) => {
        if (alive) setProtErr(e.message || 'Could not load protection settings.');
      })
      .finally(() => {
        if (alive) setProtLoading(false);
      });
    return () => { alive = false; };
  }, [token]);

  function flashSaved(setter, timerRef, msg = 'Saved') {
    setter(msg);
    if (timerRef.current) clearTimeout(timerRef.current);
    timerRef.current = setTimeout(() => setter(''), 2200);
  }

  async function handlePasswordSubmit(e) {
    e.preventDefault();
    setPwSuccess('');
    const nextErr = {};
    if (!currentPassword) nextErr.current = 'Current password is required.';
    if (!newPassword || newPassword.length < 8) {
      nextErr.new = 'New password must be at least 8 characters.';
    }
    if (confirmPassword !== newPassword) nextErr.confirm = 'Passwords do not match.';
    if (Object.keys(nextErr).length > 0) {
      setPwErrors(nextErr);
      return;
    }

    setPwErrors({});
    setPwBusy(true);
    try {
      await api('/password', {
        method: 'PUT',
        token,
        body: {
          current_password: currentPassword,
          new_password: newPassword,
        },
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPwSuccess('Password updated');
    } catch (err) {
      const msg = err.message || 'Could not update password.';
      if (msg.toLowerCase().includes('current password')) {
        setPwErrors({ current: msg });
      } else if (msg.toLowerCase().includes('new password') || msg.toLowerCase().includes('8 characters')) {
        setPwErrors({ new: msg });
      } else {
        setPwErrors({ form: msg });
      }
    } finally {
      setPwBusy(false);
    }
  }

  async function handleEmailLevelChange(nextLevel) {
    setSavingEmailLevel(true);
    setSensorErr('');
    try {
      const updated = await sensorsApi('/me', {
        method: 'PATCH',
        token,
        body: { alert_email_level: nextLevel },
      });
      setSensor(updated);
      flashSaved(setNotifSaved, notifTimerRef);
    } catch (e2) {
      setSensorErr(e2.message || 'Could not update email alert level.');
    } finally {
      setSavingEmailLevel(false);
    }
  }

  async function handleSaveWebhook(e) {
    e.preventDefault();
    setWebhookBusy(true);
    setWebhookErr('');
    setWebhookTestMsg('');
    try {
      const updated = await sensorsApi('/me', {
        method: 'PUT',
        token,
        body: { webhook_url: webhookUrl.trim() },
      });
      setSensor(updated);
      setWebhookUrl(updated.webhook_url || '');
      flashSaved(setNotifSaved, notifTimerRef, 'Webhook saved');
    } catch (e2) {
      setWebhookErr(e2.message || 'Could not save webhook URL.');
    } finally {
      setWebhookBusy(false);
    }
  }

  async function handleTestWebhook() {
    setWebhookBusy(true);
    setWebhookErr('');
    setWebhookTestMsg('');
    try {
      await sensorsApi('/me/test-webhook', {
        method: 'POST',
        token,
        body: { webhook_url: webhookUrl.trim() },
      });
      setWebhookTestMsg('Test notification sent! Check your channel.');
    } catch (e2) {
      setWebhookErr(e2.message || 'Webhook test failed.');
    } finally {
      setWebhookBusy(false);
    }
  }

  async function handleAddTrustedIp(e) {
    e.preventDefault();
    const ip = newTrustIp.trim();
    if (!ip) return;
    setTrustBusy(true);
    setTrustErr('');
    try {
      await alertsApi('/trusted-ips', {
        method: 'POST',
        token,
        body: { ip, label: newTrustLabel.trim() || 'Trusted device' },
      });
      const list = await alertsApi('/trusted-ips', { token });
      setTrustedIps(list?.ips || []);
      setNewTrustIp('');
      setNewTrustLabel('');
    } catch (e2) {
      setTrustErr(e2.message || 'Could not add trusted IP.');
    } finally {
      setTrustBusy(false);
    }
  }

  async function handleRemoveTrustedIp(ip) {
    setTrustBusy(true);
    setTrustErr('');
    try {
      await alertsApi(`/trusted-ips/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
        token,
      });
      setTrustedIps((prev) => prev.filter((item) => item.ip !== ip));
    } catch (e2) {
      setTrustErr(e2.message || 'Could not remove trusted IP.');
    } finally {
      setTrustBusy(false);
    }
  }

  async function handleRegenerateKey() {
    setRegenBusy(true);
    setSensorErr('');
    try {
      const updated = await sensorsApi('/me/regenerate', {
        method: 'POST',
        token,
      });
      setSensor(updated);
      if (updated.key) setFreshKey(updated.key);
      setConfirmRegen(false);
    } catch (e2) {
      setSensorErr(e2.message || 'Could not regenerate sensor key.');
    } finally {
      setRegenBusy(false);
    }
  }

  async function handleDownloadInstaller() {
    setInstallBusy(true);
    setSensorErr('');
    setInstallMsg('');
    try {
      let keyToUse = freshKey;
      if (!keyToUse) {
        const updated = await sensorsApi('/me/regenerate', {
          method: 'POST',
          token,
        });
        setSensor(updated);
        if (updated.key) {
          keyToUse = updated.key;
          setFreshKey(updated.key);
        }
      }
      if (!keyToUse) {
        throw new Error('Could not obtain a sensor key.');
      }

      const serverUrl =
        typeof window !== 'undefined' &&
        window.location.hostname !== 'localhost' &&
        window.location.hostname !== '127.0.0.1'
          ? window.location.origin
          : 'http://127.0.0.1:8088';

      const batLines = [
        '@echo off',
        'setlocal',
        'title SentinelIQ 24/7 Laptop Protection Installer',
        'net session >nul 2>&1',
        'if %errorlevel% neq 0 (',
        '    echo Requesting Administrator permission to install SentinelIQ Laptop Protection...',
        '    powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"',
        '    exit /b',
        ')',
        'set "SCRIPT="',
        'if exist "%~dp0install_laptop_service.ps1" set "SCRIPT=%~dp0install_laptop_service.ps1"',
        'if not defined SCRIPT if exist "%USERPROFILE%\\Downloads\\SentinelIQ-Laptop-NIDS\\MachineLearningCVE\\install_laptop_service.ps1" set "SCRIPT=%USERPROFILE%\\Downloads\\SentinelIQ-Laptop-NIDS\\MachineLearningCVE\\install_laptop_service.ps1"',
        'if not defined SCRIPT if exist "%USERPROFILE%\\SentinelIQ-Laptop-NIDS\\MachineLearningCVE\\install_laptop_service.ps1" set "SCRIPT=%USERPROFILE%\\SentinelIQ-Laptop-NIDS\\MachineLearningCVE\\install_laptop_service.ps1"',
        'if not defined SCRIPT if exist "%USERPROFILE%\\Desktop\\SentinelIQ-Laptop-NIDS\\MachineLearningCVE\\install_laptop_service.ps1" set "SCRIPT=%USERPROFILE%\\Desktop\\SentinelIQ-Laptop-NIDS\\MachineLearningCVE\\install_laptop_service.ps1"',
        'if not defined SCRIPT if exist "%USERPROFILE%\\Downloads\\MachineLearningCSV\\MachineLearningCVE\\install_laptop_service.ps1" set "SCRIPT=%USERPROFILE%\\Downloads\\MachineLearningCSV\\MachineLearningCVE\\install_laptop_service.ps1"',
        'if not defined SCRIPT (',
        '    echo [!] Could not locate install_laptop_service.ps1.',
        '    echo     Move this file into MachineLearningCVE and double-click it again.',
        '    pause',
        '    exit /b 1',
        ')',
        `powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -SensorKey "${keyToUse}" -ServerUrl "${serverUrl}"`,
        'echo.',
        'pause',
        '',
      ];

      const blob = new Blob([batLines.join('\r\n')], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'Install_SentinelIQ_Protection.bat';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setInstallMsg('Downloaded! Double-click Install_SentinelIQ_Protection.bat and click Yes to start 24/7 protection.');
    } catch (e2) {
      setSensorErr(e2.message || 'Could not generate installer.');
    } finally {
      setInstallBusy(false);
    }
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(label);
      setTimeout(() => setCopiedField(''), 2000);
    } catch {
      /* ignore */
    }
  }

  async function saveProtection(nextValues) {
    const nextMode = nextValues.mode === 'manual' ? 'manual' : 'auto';
    if (nextMode === prot.mode && !protErr) return;
    setProt({ mode: nextMode });
    setProtSaving(true);
    setProtErr('');
    setProtMsg('');
    try {
      const saved = await alertsApi('/protection', {
        method: 'PUT',
        token,
        body: { mode: nextMode },
      });
      setProt({ mode: saved.mode === 'manual' ? 'manual' : 'auto' });
      flashSaved(setProtMsg, protMsgTimerRef);
    } catch (e2) {
      setProtErr(e2.message || 'Could not save protection settings.');
    } finally {
      setProtSaving(false);
    }
  }

  function handleTimeFormatChange(use24h) {
    setTimeFormat24h(use24h);
    setTime24hState(use24h);
    flashSaved(setPrefSaved, prefTimerRef);
  }

  function handleThemeKeyDown(e, idx) {
    let nextIdx = -1;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextIdx = (idx + 1) % THEME_OPTIONS.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextIdx = (idx - 1 + THEME_OPTIONS.length) % THEME_OPTIONS.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = THEME_OPTIONS.length - 1;
    }
    if (nextIdx !== -1) {
      e.preventDefault();
      setTheme(THEME_OPTIONS[nextIdx].value);
      themeBtnRefs.current[nextIdx]?.focus();
    }
  }

  const isSensorOnline = !!(sensor && sensor.online);
  const lastSeenText = !sensor
    ? '—'
    : isSensorOnline
      ? 'Active now'
      : sensor.age !== null && sensor.age !== undefined
        ? humanAge(sensor.age)
        : sensor.last_seen_at
          ? formatTimestamp(sensor.last_seen_at)
          : 'Never connected';

  const regenModal = confirmRegen && (
    <div
      className="blk-modal-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget && !regenBusy) setConfirmRegen(false);
      }}
    >
      <div className="card blk-modal" role="dialog" aria-modal="true" aria-labelledby="regen-modal-title">
        <div className="blk-modal-head">
          <div>
            <span className="blk-modal-kicker">Sensor authentication</span>
            <h3 id="regen-modal-title">Regenerate sensor key?</h3>
          </div>
          <button
            type="button"
            className="btn ghost sm blk-close-btn"
            onClick={() => setConfirmRegen(false)}
            disabled={regenBusy}
            aria-label="Close dialog"
          >
            ✕
          </button>
        </div>
        <div className="blk-modal-body">
          <p className="blk-modal-note" style={{ borderLeftColor: 'var(--warn)' }}>
            Your current sensor key (<b className="mono">{sensor?.key_prefix}...</b>) will stop working immediately.
            Update <code className="mono">SENSOR_KEY</code> on your sensor with the new key.
          </p>
          <div className="blk-modal-actions">
            <button
              type="button"
              className="btn ghost sm"
              onClick={() => setConfirmRegen(false)}
              disabled={regenBusy}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn sm"
              onClick={handleRegenerateKey}
              disabled={regenBusy}
            >
              {regenBusy ? 'Regenerating...' : 'Regenerate key'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );

  return (
    <div className="st-page">
      {/* Page Header */}
      <div className="st-page-header">
        <div>
          <h2>Settings</h2>
        </div>
      </div>

      {/* Section 1: Sensor */}
      <section id="my-sensor" className="st-sec" aria-label="Sensor settings">
          <div className="st-sec-head-row">
            <h3 className="st-sec-title">Network Sensor</h3>
            {isSensorOnline ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="badge mono st-saved-pill">✓ Laptop Protected</span>
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={handleDownloadInstaller}
                  disabled={sensorLoading || installBusy}
                  title="Download installer again to update or set up another laptop"
                >
                  {installBusy ? 'Preparing...' : 'Reinstall'}
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn sm"
                onClick={handleDownloadInstaller}
                disabled={sensorLoading || installBusy}
              >
                {installBusy ? 'Preparing...' : 'Install Protection'}
              </button>
            )}
          </div>

          {installMsg && (
            <div className="help-banner ok" role="status">
              <span>✓</span>
              <span>{installMsg}</span>
            </div>
          )}

          {sensorErr && (
            <div className="help-banner err" role="alert">
              <span>!</span>
              <span>{sensorErr}</span>
            </div>
          )}

          <div className="st-sensor-grid">
            <div className="card st-sensor-tile">
              <span className="st-sensor-label">Status</span>
              <div className="st-sensor-value">
                <span
                  className={'st-status-dot ' + (isSensorOnline ? 'online' : 'offline')}
                  aria-hidden="true"
                />
                <span>{isSensorOnline ? 'Online' : 'Offline'}</span>
              </div>
            </div>

            <div className="card st-sensor-tile">
              <span className="st-sensor-label">Last seen</span>
              <div
                className="st-sensor-value"
                title={sensor?.last_seen_at ? formatAbsoluteTime(sensor.last_seen_at) : ''}
              >
                {lastSeenText}
              </div>
            </div>

            <div className="card st-sensor-tile">
              <span className="st-sensor-label">Sensor key</span>
              <div className="st-sensor-key-row">
                <code className="mono st-sensor-value">
                  {sensor?.key_prefix ? `${sensor.key_prefix}...` : '—'}
                </code>
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() => setConfirmRegen(true)}
                  disabled={sensorLoading}
                >
                  Regenerate
                </button>
              </div>
            </div>
          </div>

          {freshKey && (
            <div className="card st-sensor-key-box" role="region" aria-label="New sensor key">
              <div className="st-fresh-key-head">
                <strong style={{ color: 'var(--warn)', fontSize: 13 }}>
                  Copy this key now — it will not be shown again.
                </strong>
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => copyText(freshKey, 'key')}
                >
                  {copiedField === 'key' ? '✓ Copied key' : 'Copy key'}
                </button>
              </div>
              <div className="mono st-fresh-key-code">{freshKey}</div>
            </div>
          )}
        </section>

      {/* Section 2: Notifications */}
      <section className="st-sec" aria-label="Notification settings">
          <div className="st-sec-head-row">
            <h3 className="st-sec-title">Alert Notifications</h3>
            {notifSaved && (
              <span className="badge mono st-saved-pill">✓ {notifSaved}</span>
            )}
          </div>

          <div className="card st-equal-tile">
            <div className="st-tile-head">
              <label htmlFor="sensor-email-level" className="st-tile-title">
                Email alerts
              </label>
              <p className="st-tile-sub">
                Send email to <span className="mono">{email || 'your account'}</span> when threats are detected.
              </p>
            </div>
            <select
              id="sensor-email-level"
              className="input st-tile-select"
              value={sensor?.alert_email_level || 'critical'}
              disabled={sensorLoading || savingEmailLevel}
              onChange={(e) => handleEmailLevelChange(e.target.value)}
            >
              <option value="critical">Critical only</option>
              <option value="critical_high">Critical and High</option>
              <option value="off">Off</option>
            </select>
          </div>

          <form className="card st-prot-card" style={{ marginTop: 12 }} onSubmit={handleSaveWebhook}>
            <div className="st-tile-head" style={{ marginBottom: 10 }}>
              <label htmlFor="sensor-webhook-url" className="st-tile-title">
                Instant Webhook (Discord / Slack / Telegram)
              </label>
              <p className="st-tile-sub">
                Receive High &amp; Critical laptop intrusion alerts immediately in Discord, Slack, or Telegram.
              </p>
            </div>
            {webhookErr && (
              <div className="help-banner err" role="alert" style={{ marginBottom: 10 }}>
                <span>!</span>
                <span>{webhookErr}</span>
              </div>
            )}
            {webhookTestMsg && (
              <div className="help-banner ok" role="status" style={{ marginBottom: 10 }}>
                <span>✓</span>
                <span>{webhookTestMsg}</span>
              </div>
            )}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <input
                id="sensor-webhook-url"
                type="url"
                className="input mono"
                style={{ flex: '1 1 280px' }}
                placeholder="https://discord.com/api/webhooks/... or Slack / Telegram URL"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                disabled={webhookBusy}
              />
              <button type="submit" className="btn sm" disabled={webhookBusy}>
                Save
              </button>
              <button
                type="button"
                className="btn ghost sm"
                disabled={webhookBusy || !webhookUrl.trim()}
                onClick={handleTestWebhook}
              >
                Test
              </button>
            </div>
          </form>
        </section>

      {/* Section 3: Protection */}
      <section className="st-sec" aria-label="Protection settings">
          <div className="st-sec-head-row">
            <h3 id="protection-mode-heading" className="st-sec-title">Automatic Protection</h3>
            {protMsg && (
              <span className="badge mono st-saved-pill">✓ {protMsg}</span>
            )}
          </div>

          <div className="card st-prot-card">
            {protErr && (
              <div className="help-banner err" role="alert" style={{ marginBottom: 12 }}>
                <span>!</span>
                <span>{protErr}</span>
              </div>
            )}

            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap' }}>
              <div className="st-pref-info">
                <div className="st-appearance-label">Blocking mode</div>
              </div>
              <div
                className="st-pref-seg"
                role="radiogroup"
                aria-labelledby="protection-mode-heading"
                style={{ width: 'auto', gridAutoColumns: 'minmax(84px, auto)' }}
              >
                <button
                  type="button"
                  role="radio"
                  aria-checked={prot.mode === 'auto'}
                  disabled={protLoading || protSaving}
                  className={'st-pref-seg-btn' + (prot.mode === 'auto' ? ' active' : '')}
                  onClick={() => saveProtection({ mode: 'auto' })}
                >
                  Auto
                </button>
                <button
                  type="button"
                  role="radio"
                  aria-checked={prot.mode === 'manual'}
                  disabled={protLoading || protSaving}
                  className={'st-pref-seg-btn' + (prot.mode === 'manual' ? ' active' : '')}
                  onClick={() => saveProtection({ mode: 'manual' })}
                >
                  Manual
                </button>
              </div>
            </div>

            {prot.mode === 'auto' ? (
              <div className="st-prot-body" style={{ marginTop: 14, paddingTop: 12 }}>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  <span className="badge mono">1st offense · 1h</span>
                  <span className="badge mono">2nd offense · 24h</span>
                  <span className="badge mono">Repeat · 7d</span>
                </div>
                <p className="st-prot-note-line" style={{ paddingTop: 8 }}>
                  Own device, router/gateway, and loopback are always protected.
                </p>
              </div>
            ) : (
              <div className="st-prot-body" style={{ marginTop: 12, paddingTop: 10 }}>
                <p className="st-prot-manual-line" style={{ padding: 0 }}>
                  Automatic blocking is paused. Block suspicious IPs manually from Alerts.
                </p>
              </div>
            )}
          </div>
        </section>

      {/* Section 3b: Trusted IPs (Allowlist) */}
      <section className="st-sec" aria-label="Trusted IP allowlist">
          <div className="st-sec-head-row">
            <h3 className="st-sec-title">Trusted IPs (Allowlist)</h3>
            <span className="badge mono">{trustedIps.length} trusted</span>
          </div>

          <div className="card st-prot-card">
            <p className="st-tile-sub" style={{ marginBottom: 12 }}>
              Trusted IPs are never auto-blocked by Windows Defender Firewall.
            </p>
            {trustErr && (
              <div className="help-banner err" role="alert" style={{ marginBottom: 10 }}>
                <span>!</span>
                <span>{trustErr}</span>
              </div>
            )}
            <form onSubmit={handleAddTrustedIp} style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
              <input
                type="text"
                className="input mono"
                style={{ flex: '1 1 160px' }}
                placeholder="IPv4 (e.g. 192.168.0.50)"
                value={newTrustIp}
                onChange={(e) => setNewTrustIp(e.target.value)}
                disabled={trustBusy}
              />
              <input
                type="text"
                className="input"
                style={{ flex: '1 1 180px' }}
                placeholder="Note (e.g. My phone / Office server)"
                value={newTrustLabel}
                onChange={(e) => setNewTrustLabel(e.target.value)}
                disabled={trustBusy}
              />
              <button type="submit" className="btn sm" disabled={trustBusy || !newTrustIp.trim()}>
                Add Trusted IP
              </button>
            </form>
            {trustedIps.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {trustedIps.map((item) => (
                  <div
                    key={item.ip}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 10,
                      padding: '8px 10px',
                      borderRadius: 8,
                      background: 'var(--bg-2, rgba(255,255,255,0.03))',
                    }}
                  >
                    <div>
                      <strong className="mono" style={{ fontSize: 13 }}>{item.ip}</strong>
                      {item.label && (
                        <span style={{ marginLeft: 8, fontSize: 12, color: 'var(--text-2)' }}>
                          {item.label}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      className="btn ghost sm"
                      disabled={trustBusy}
                      onClick={() => handleRemoveTrustedIp(item.ip)}
                    >
                      Remove
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

      {/* Section 4: Preferences */}
      <section className="st-sec" aria-label="Display preferences">
          <div className="st-sec-head-row">
            <h3 className="st-sec-title">Display Preferences</h3>
            {prefSaved && (
              <span className="badge mono st-saved-pill">✓ {prefSaved}</span>
            )}
          </div>

          {/* Theme */}
          <div className="card st-pref-row">
            <div className="st-pref-info">
              <div id="st-theme-heading" className="st-appearance-label">Theme</div>
            </div>

            <div
              className="st-pref-seg"
              role="radiogroup"
              aria-labelledby="st-theme-heading"
            >
              {THEME_OPTIONS.map((opt, idx) => {
                const selected = theme === opt.value;
                return (
                  <button
                    key={opt.value}
                    ref={(el) => { themeBtnRefs.current[idx] = el; }}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    tabIndex={selected ? 0 : -1}
                    className={'st-pref-seg-btn' + (selected ? ' active' : '')}
                    onClick={() => setTheme(opt.value)}
                    onKeyDown={(e) => handleThemeKeyDown(e, idx)}
                  >
                    {opt.icon}
                    <span>{opt.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Time Format */}
          <div className="card st-pref-row">
            <div className="st-pref-info">
              <div className="st-appearance-label">Time format</div>
            </div>
            <div className="st-pref-seg" role="radiogroup" aria-label="Time format">
              <button
                type="button"
                role="radio"
                aria-checked={!time24h}
                className={'st-pref-seg-btn' + (!time24h ? ' active' : '')}
                onClick={() => handleTimeFormatChange(false)}
              >
                12-hour (06:51 PM)
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={time24h}
                className={'st-pref-seg-btn' + (time24h ? ' active' : '')}
                onClick={() => handleTimeFormatChange(true)}
              >
                24-hour (18:51)
              </button>
            </div>
          </div>
        </section>

      {/* Section 5: Account */}
      <section className="st-sec" aria-label="Account settings">
          <div className="st-sec-head-row">
            <h3 className="st-sec-title">Account &amp; Security</h3>
            {avatarMsg && (
              <span className="badge mono st-saved-pill">✓ {avatarMsg}</span>
            )}
          </div>

          <div className="card st-profile-summary-card">
            <div className="st-acc-profile-top">
              <div className="st-acc-left">
                <UserAvatar
                  user={mergedUser}
                  className="st-avatar"
                  onClick={() => !avatarBusy && avatarInputRef.current?.click()}
                  title="Click to change profile photo"
                />
                <div className="st-acc-summary">
                  <div className="st-acc-title-line">
                    <span className="st-acc-name">{username}</span>
                  </div>
                  <div className="st-acc-sub">{email || 'Signed in to SentinelIQ'}</div>
                  {memberSinceDate && (
                    <div className="st-acc-joined">Joined {memberSinceDate}</div>
                  )}
                </div>
              </div>

              <div className="st-avatar-right">
                <input
                  ref={avatarInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/gif"
                  style={{ display: 'none' }}
                  onChange={handleAvatarFileSelect}
                />
                <div className="st-avatar-btns">
                  <button
                    type="button"
                    className="btn ghost sm"
                    disabled={avatarBusy}
                    onClick={() => avatarInputRef.current?.click()}
                  >
                    {avatarBusy ? 'Saving...' : avatarUrl ? 'Change photo' : 'Upload photo'}
                  </button>
                  {avatarUrl && (
                    <button
                      type="button"
                      className="btn ghost sm"
                      disabled={avatarBusy}
                      onClick={handleAvatarRemove}
                    >
                      Remove
                    </button>
                  )}
                </div>
                <span className="st-avatar-hint">JPG, PNG, or WebP · Max 2 MB</span>
              </div>
            </div>

            {avatarErr && (
              <div className="help-banner err" role="alert">
                <span>!</span>
                <span>{avatarErr}</span>
              </div>
            )}
          </div>

          <div className="card st-pw-card">
            <div className="st-appearance-label" style={{ marginBottom: 14 }}>Change password</div>
            <form className="st-pw-form" onSubmit={handlePasswordSubmit} noValidate>
              <div className="st-pw-field">
                <label htmlFor="st-cur-pw">Current password</label>
                <input
                  id="st-cur-pw"
                  type="password"
                  className="input"
                  autoComplete="current-password"
                  value={currentPassword}
                  disabled={pwBusy}
                  onChange={(e) => {
                    setCurrentPassword(e.target.value);
                    setPwSuccess('');
                    if (pwErrors.current) setPwErrors((p) => ({ ...p, current: '' }));
                  }}
                />
                {pwErrors.current && (
                  <span className="st-field-err" role="alert">{pwErrors.current}</span>
                )}
              </div>

              <div className="st-pw-two">
                <div className="st-pw-field">
                  <label htmlFor="st-new-pw">New password</label>
                  <input
                    id="st-new-pw"
                    type="password"
                    className="input"
                    autoComplete="new-password"
                    value={newPassword}
                    disabled={pwBusy}
                    onChange={(e) => {
                      setNewPassword(e.target.value);
                      setPwSuccess('');
                      if (pwErrors.new) setPwErrors((p) => ({ ...p, new: '' }));
                    }}
                  />
                  {pwErrors.new && (
                    <span className="st-field-err" role="alert">{pwErrors.new}</span>
                  )}
                </div>

                <div className="st-pw-field">
                  <label htmlFor="st-confirm-pw">Confirm new password</label>
                  <input
                    id="st-confirm-pw"
                    type="password"
                    className="input"
                    autoComplete="new-password"
                    value={confirmPassword}
                    disabled={pwBusy}
                    onChange={(e) => {
                      setConfirmPassword(e.target.value);
                      setPwSuccess('');
                      if (pwErrors.confirm) setPwErrors((p) => ({ ...p, confirm: '' }));
                    }}
                  />
                  {pwErrors.confirm && (
                    <span className="st-field-err" role="alert">{pwErrors.confirm}</span>
                  )}
                </div>
              </div>

              {pwErrors.form && (
                <span className="st-field-err" role="alert">{pwErrors.form}</span>
              )}

              <div className="st-pw-actions">
                <button type="submit" className="btn sm" disabled={pwBusy}>
                  {pwBusy ? 'Updating...' : 'Update password'}
                </button>
                {pwSuccess && (
                  <span className="st-pw-success" role="status">
                    ✓ {pwSuccess}
                  </span>
                )}
              </div>
            </form>
          </div>
        </section>

      {regenModal && createPortal(regenModal, document.body)}
    </div>
  );
}
