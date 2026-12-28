import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';

function fmtBytes(n) {
  if (n === undefined || n === null || Number.isNaN(Number(n))) return '—';
  let v = Number(n);
  if (v <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  const digits = i === 0 ? 0 : v >= 100 ? 0 : v >= 10 ? 1 : 2;
  return `${v.toFixed(digits)} ${units[i]}`;
}

function fmtPct(n) {
  if (n === undefined || n === null || Number.isNaN(Number(n))) return '—';
  return `${Number(n).toFixed(1)}%`;
}

function fmtUptime(seconds) {
  if (!seconds || seconds <= 0) return '—';
  const total = Math.floor(seconds);
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

function fmtDateTime(value) {
  if (!value) return '';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString();
}

function clampPct(n) {
  const v = Number(n);
  if (Number.isNaN(v)) return 0;
  return Math.max(0, Math.min(100, v));
}

function levelForPct(p) {
  if (p >= 90) return 'bad';
  if (p >= 75) return 'warn';
  return 'ok';
}

function Meter({ label, value, sub, percent, footer }) {
  const pct = clampPct(percent);
  return (
    <div className="metric">
      <div className="stat-label">{label}</div>
      <div className="metric-value">{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
      <div
        className="meter"
        role="progressbar"
        aria-label={label}
        aria-valuenow={Math.round(pct)}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <span className={levelForPct(pct)} style={{ width: `${pct}%` }} />
      </div>
      {footer && <div className="metric-meta">{footer}</div>}
    </div>
  );
}

function KV({ label, children }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export default function Dashboard() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await api('/api/status'));
      setError('');
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function act(kind) {
    if (!confirm(`Are you sure you want to ${kind} the Caddy service?`)) return;
    setBusy(true);
    setMsg('');
    try {
      await api(`/api/service/${kind}`, { method: 'POST' });
      setMsg(`Caddy ${kind} OK.`);
      await load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  if (error && !data) return <div className="alert error">{error}</div>;
  if (!data) return <p className="muted">Loading…</p>;

  const c = data.caddy || {};
  const v = data.vhosts || {};
  const certs = data.certificates || {};
  const settings = data.settings || {};
  const rt = data.runtime || {};
  const sys = data.system || {};
  const proc = sys.caddy_process || {};
  const tlsModes = v.tls_modes || {};
  const tlsLabels = [
    ['auto', 'Auto'],
    ['internal', 'Internal'],
    ['off', 'Off'],
    ['custom', 'Custom'],
  ];
  const wafOff = Math.max(0, (v.total || 0) - (v.waf || 0));

  const warnings = [];
  if (!c.installed) warnings.push('Caddy is not installed yet. Go to the Service page to install it.');
  if (c.admin_api_exposed) warnings.push('WARNING: Caddyfile appears to expose the Admin API beyond localhost.');
  if (!c.admin_api_up && c.installed && c.service_active === 'active')
    warnings.push('Caddy service is active but its Admin API (localhost:2019) is not responding.');
  if (c.caddyfile_exists === false && c.installed)
    warnings.push('Managed Caddyfile does not exist yet — applying a vhost will create it.');
  if (certs.expired > 0) warnings.push(`${certs.expired} certificate(s) have expired.`);
  if (certs.expiring_soon > 0) warnings.push(`${certs.expiring_soon} certificate(s) expire within 30 days.`);

  return (
    <div>
      <h1>Dashboard</h1>
      <p className="subtitle">Local Caddy instance and host configuration on this server.</p>

      {error && <div className="alert error">{error}</div>}
      {msg && <div className="alert ok">{msg}</div>}
      {warnings.map((w, i) => (
        <div className="alert warn" key={i}>{w}</div>
      ))}

      <div className="grid">
        <div className="panel">
          <div className="stat-label">Service</div>
          <div className="stat-value">
            {c.service_active === 'active' ? (
              <span className="badge ok">active</span>
            ) : (
              <span className="badge bad">{c.service_active}</span>
            )}
          </div>
          <div className="stat-sub">{c.binary_path || 'binary not found'}</div>
        </div>
        <div className="panel">
          <div className="stat-label">Version</div>
          <div className="stat-value">{c.version || '—'}</div>
          <div className="stat-sub">{c.has_coraza ? 'Coraza WAF plugin: present' : 'Coraza WAF plugin: absent'}</div>
        </div>
        <div className="panel">
          <div className="stat-label">Vhosts</div>
          <div className="stat-value">{v.enabled || 0} / {v.total || 0}</div>
          <div className="stat-sub">enabled · {v.waf || 0} with WAF</div>
        </div>
        <div className="panel">
          <div className="stat-label">Admin API</div>
          <div className="stat-value">
            {c.admin_api_up ? <span className="badge ok">localhost:2019 up</span> : <span className="badge bad">down</span>}
          </div>
          <div className="stat-sub">{c.running_as_root ? 'caddy-gui running as root' : 'caddy-gui NOT running as root — installs/upgrades will fail'}</div>
        </div>
      </div>

      <div className="panel">
        <div className="row-between">
          <h2>System resources</h2>
          {sys.supported ? (
            <span className="badge info mono">{sys.hostname || 'linux'}{sys.kernel ? ` · ${sys.kernel}` : ''}</span>
          ) : (
            <span className="badge warn">Linux only</span>
          )}
        </div>
        {sys.supported ? (
          <div className="metric-grid">
            <Meter
              label="CPU"
              value={fmtPct(sys.cpu_usage_percent)}
              sub={`${sys.cpu_count || '—'} cores · load ${Number(sys.load1 || 0).toFixed(2)} / ${Number(sys.load5 || 0).toFixed(2)} / ${Number(sys.load15 || 0).toFixed(2)}`}
              percent={sys.cpu_usage_percent}
            />
            <Meter
              label="Memory"
              value={`${fmtBytes(sys.mem_used_bytes)} / ${fmtBytes(sys.mem_total_bytes)}`}
              sub={sys.swap_total_bytes > 0 ? `Swap ${fmtBytes(sys.swap_used_bytes)} / ${fmtBytes(sys.swap_total_bytes)}` : 'Swap not configured'}
              percent={sys.mem_used_percent}
              footer={`${fmtBytes(sys.mem_available_bytes)} available`}
            />
            <Meter
              label={`Disk ${sys.disk_path || '/'}`}
              value={`${fmtBytes(sys.disk_used_bytes)} / ${fmtBytes(sys.disk_total_bytes)}`}
              sub={`${fmtBytes(sys.disk_free_bytes)} free`}
              percent={sys.disk_used_percent}
            />
            <div className="metric">
              <div className="stat-label">Host &amp; Caddy process</div>
              <div className="metric-value">
                {fmtUptime(sys.uptime_seconds)} <span className="metric-unit">host uptime</span>
              </div>
              <div className="stat-sub mono">{sys.hostname || '—'}</div>
              <div className="proc-row">
                {proc.running ? (
                  <>
                    <span className="badge ok">PID {proc.pid}</span>
                    <span className="muted">RSS {fmtBytes(proc.memory_bytes)} · up {fmtUptime(proc.uptime_seconds)}</span>
                  </>
                ) : (
                  <span className="badge bad">Caddy process not found</span>
                )}
              </div>
            </div>
          </div>
        ) : (
          <p className="muted">CPU, memory, disk and process metrics are collected on Linux hosts.</p>
        )}
      </div>

      <div className="split-grid">
        <div className="panel">
          <h2>Vhosts &amp; TLS</h2>
          <div className="stat-pair">
            <div>
              <div className="stat-value">
                {v.enabled || 0} <span className="metric-unit">/ {v.total || 0}</span>
              </div>
              <div className="stat-label">enabled vhosts</div>
            </div>
            <div>
              <div className="stat-value">{v.disabled || 0}</div>
              <div className="stat-label">disabled</div>
            </div>
            <div>
              <div className="stat-value">{v.waf || 0}</div>
              <div className="stat-label">WAF enabled</div>
            </div>
          </div>
          <div className="breakdown">
            <div className="breakdown-row">
              <span className="breakdown-label">TLS</span>
              <div className="pill-row">
                {tlsLabels.map(([key, label]) => (
                  <span className="badge" key={key}>{label}: {tlsModes[key] || 0}</span>
                ))}
              </div>
            </div>
            <div className="breakdown-row">
              <span className="breakdown-label">WAF</span>
              <div className="pill-row">
                <span className="badge ok">Blocking: {v.waf_blocking || 0}</span>
                <span className="badge info">Detection: {v.waf_detection || 0}</span>
                <span className="badge">Off: {wafOff}</span>
              </div>
            </div>
            <div className="breakdown-row">
              <span className="breakdown-label">Content</span>
              <span className="muted">
                {v.domains || 0} domains · {v.upstreams || 0} upstreams · {v.headers || 0} headers
              </span>
            </div>
          </div>
        </div>

        <div className="panel">
          <h2>Certificates &amp; GUI settings</h2>
          <div className="pill-row">
            <span className="badge info">{certs.total || 0} certificates</span>
            <span className="badge">{certs.upload || 0} uploaded</span>
            <span className="badge">{certs.path || 0} path</span>
            {certs.expiring_soon > 0 && <span className="badge warn">{certs.expiring_soon} expiring ≤ 30d</span>}
            {certs.expired > 0 && <span className="badge bad">{certs.expired} expired</span>}
          </div>
          <dl className="kv-list mt">
            <KV label="TLS email">{settings.tls_email || <span className="muted">not set</span>}</KV>
            <KV label="Admin domain">{settings.admin_domain || <span className="muted">disabled</span>}</KV>
            <KV label="Basic Auth">
              {settings.admin_basic_auth ? <span className="badge ok">enabled</span> : <span className="badge warn">disabled</span>}
            </KV>
            <KV label="Admin account">
              {settings.admin_configured ? <span className="badge ok">configured</span> : <span className="badge bad">bootstrap needed</span>}
            </KV>
          </dl>
        </div>

        <div className="panel">
          <h2>Runtime configuration</h2>
          <dl className="kv-list">
            <KV label="Listen"><span className="mono">{rt.listen_addr || '—'}</span></KV>
            <KV label="Caddy binary"><span className="mono">{rt.caddy_binary || '—'}</span></KV>
            <KV label="Caddyfile">
              <span className="mono">{rt.caddyfile_path || '—'}</span>
              {rt.caddyfile_modified_at && (
                <div className="sub">
                  updated {fmtDateTime(rt.caddyfile_modified_at)}{rt.caddyfile_size ? ` · ${fmtBytes(rt.caddyfile_size)}` : ''}
                </div>
              )}
            </KV>
            <KV label="Log dir"><span className="mono">{rt.log_dir || 'disabled'}</span></KV>
            <KV label="Cert dir"><span className="mono">{rt.cert_dir || '—'}</span></KV>
            <KV label="Database"><span className="mono">{rt.db_path || '—'}</span></KV>
          </dl>
        </div>
      </div>

      <div className="panel">
        <h2>Service actions</h2>
        <div className="btn-row">
          <button className="btn" disabled={busy || !c.has_systemd} onClick={() => act('reload')}>Reload</button>
          <button className="btn" disabled={busy || !c.has_systemd} onClick={() => act('restart')}>Restart</button>
          <button className="btn" disabled={busy} onClick={load}>Refresh status</button>
        </div>
        <p className="muted mt">
          Reload applies the current Caddyfile without dropping connections. Use Restart after binary upgrades.
        </p>
      </div>
    </div>
  );
}
